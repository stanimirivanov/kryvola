//! Isolated local development worker. No request is accepted until the process
//! observes the intended namespace, resources and coordinator identity.
mod native;
use rustix::{
    net::{AddressFamily, SocketType, socket, sockopt},
    process::{Resource, geteuid, getrlimit},
};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
    },
    path::Path,
    process::ExitCode,
    time::Duration,
};

fn limits(values: [&str; 4]) -> bool {
    values.map(str::trim) == ["2147483648", "100000 100000", "32", "0"]
}

fn isolated(fds: &[u32], entries: &[&str]) -> bool {
    fds == [0, 1, 2]
        && entries.iter().all(|e| {
            matches!(
                *e,
                "worker"
                    | "proc"
                    | "sys"
                    | "dev"
                    | "ipc"
                    | "scratch"
                    | "daemon.uid"
                    | "run"
                    | "tmp"
                    | "var"
                    | "etc"
            )
        })
}

fn require(condition: bool) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

fn empty_directory(path: &Path) -> io::Result<bool> {
    Ok(fs::symlink_metadata(path)?.is_dir() && fs::read_dir(path)?.next().is_none())
}

fn check_files(code: &mut u8) -> io::Result<()> {
    // Enumerate the descriptor for this directory only while readdir is active.
    let mut fds = Vec::new();
    for entry in fs::read_dir("/proc/self/fd")? {
        let entry = entry?;
        let number = entry
            .file_name()
            .to_string_lossy()
            .parse::<u32>()
            .map_err(io::Error::other)?;
        fds.push(number);
    }
    // The single-threaded startup scan opens exactly one directory fd.
    fds.sort_unstable();
    require(fds.pop() == Some(3))?;
    for fd in 0..3 {
        *code = 30 + fd;
        let stat = fs::metadata(format!("/proc/self/fd/{fd}"))?;
        require(stat.file_type().is_char_device() && stat.rdev() == rustix::fs::makedev(1, 3))?;
    }
    *code = 33;
    let entries = fs::read_dir("/")?
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<io::Result<Vec<_>>>()?;
    // ProtectHome can create a masked /root mount point in an empty root.
    // Accept only an inaccessible directory, never a readable home.
    if entries.iter().any(|entry| entry == "root") {
        *code = 46;
        require(
            fs::symlink_metadata("/root")?.is_dir()
                && matches!(fs::read_dir("/root"),Err(e) if e.kind()==io::ErrorKind::PermissionDenied),
        )?;
    }
    // systemd may create /usr when setting up the read-only root.
    if entries.iter().any(|entry| entry == "usr") {
        *code = 47;
        require(empty_directory(Path::new("/usr"))?)?;
    }
    *code = 33;
    require(isolated(
        &fds,
        &entries
            .iter()
            .map(String::as_str)
            .filter(|name| !matches!(*name, "root" | "usr"))
            .collect::<Vec<_>>(),
    ))?;
    *code = 34;
    for name in [
        "/run/kryvola-owner",
        "/run/docker.sock",
        "/var/lib/kryvola",
        "/etc/kryvola",
        "/var/tmp",
        "/tmp",
        "/dev/shm",
    ] {
        *code += 1;
        match fs::metadata(name) {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) => {}
            Ok(m) if m.is_dir() && m.mode() & 0o777 == 0 => (),
            _ => return Err(io::ErrorKind::PermissionDenied.into()),
        }
    }
    *code = 42;
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    let mounted = |path: &str, flags: &[&str]| {
        mounts.lines().any(|line| {
            let mut parts = line.split_ascii_whitespace();
            parts.nth(4) == Some(path)
                && parts.next().is_some_and(|options| {
                    flags.iter().all(|f| options.split(',').any(|o| o == *f))
                })
        })
    };
    require(mounted("/", &["ro"]))?;
    *code = 43;
    require(mounted("/ipc", &["ro"]))?;
    *code = 44;
    require(mounted("/scratch", &["rw", "nosuid", "nodev", "noexec"]))?;
    *code = 45;
    let mut scratch = fs::File::create_new("/scratch/ready")?;
    scratch.write_all(b"ready")?;
    fs::remove_file("/scratch/ready")
}

fn check_process() -> io::Result<()> {
    require(geteuid().as_raw() != 0)?;
    let status = fs::read_to_string("/proc/self/status")?;
    for (field, expected) in [
        ("CapEff:", "0000000000000000"),
        ("CapBnd:", "0000000000000000"),
        ("NoNewPrivs:", "1"),
        ("Seccomp:", "2"),
    ] {
        require(
            status
                .lines()
                .find_map(|s| s.strip_prefix(field))
                .is_some_and(|v| v.trim() == expected),
        )?;
    }
    for (kind, max) in [
        (Resource::Nofile, 64),
        (Resource::Fsize, 67108864),
        (Resource::Core, 0),
    ] {
        let r = getrlimit(kind);
        require((r.current, r.maximum) == (Some(max), Some(max)))?;
    }
    for family in [AddressFamily::INET, AddressFamily::INET6] {
        require(socket(family, SocketType::STREAM, None).is_err())?;
    }
    let group = fs::read_to_string("/proc/self/cgroup")?;
    let path = group
        .trim()
        .strip_prefix("0::/")
        .ok_or(io::ErrorKind::InvalidData)?;
    require(!path.contains("..") && !path.starts_with('/'))?;
    let base = Path::new("/sys/fs/cgroup").join(path);
    let read = |name: &str| fs::read_to_string(base.join(name));
    require(limits([
        &read("memory.max")?,
        &read("cpu.max")?,
        &read("pids.max")?,
        &read("memory.swap.max")?,
    ]))
}

fn run() -> io::Result<()> {
    let expected = fs::read_to_string("/daemon.uid")?
        .trim()
        .parse::<u32>()
        .map_err(io::Error::other)?;
    let mut stream = UnixStream::connect("/ipc")?;
    require(
        expected != 0
            && expected != geteuid().as_raw()
            && sockopt::socket_peercred(&stream)?.uid.as_raw() == expected,
    )?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(b"WORKER_ISOLATED\n")?;
    let mut reply = [0; 2];
    stream.read_exact(&mut reply)?;
    match &reply {
        b"OK" => Ok(()),
        b"V1" => native::execute(&mut stream),
        _ => require(false),
    }
}

fn main() -> ExitCode {
    if check_process().is_err() {
        return ExitCode::from(20);
    }
    let mut code = 21;
    if check_files(&mut code).is_err() {
        return ExitCode::from(code);
    }
    let result = match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [] => run(),
        [arg] if arg == "--evaluate" => native::child(),
        _ => require(false),
    };
    if result.is_err() {
        return ExitCode::from(22);
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_controller_or_relaxed_limit_denies_startup() {
        let good = ["2147483648", "100000 100000", "32", "0"];
        assert!(limits(good));
        for i in 0..4 {
            for bad in ["", "max", "-1", "99999999999", "200000 100000"] {
                let mut values = good;
                values[i] = bad;
                assert!(!limits(values));
            }
        }
    }

    #[test]
    fn only_empty_system_directory_is_allowed() {
        let path = std::env::temp_dir().join(format!("worker-usr-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        assert!(empty_directory(&path).unwrap());
        std::os::unix::fs::symlink("/", path.join("link")).unwrap();
        assert!(!empty_directory(&path).unwrap());
        assert!(!empty_directory(&path.join("link")).unwrap());
        fs::remove_file(path.join("link")).unwrap();
        fs::remove_dir(path).unwrap();
    }

    #[test]
    fn unexpected_descriptors_or_exposed_owner_are_rejected() {
        assert!(isolated(
            &[0, 1, 2],
            &[
                "worker",
                "proc",
                "sys",
                "ipc",
                "scratch",
                "dev",
                "daemon.uid"
            ]
        ));
        assert!(!isolated(&[0, 1, 2, 4], &["worker"]));
        assert!(!isolated(&[0, 1, 2], &["worker", "owner"]));
        assert!(!isolated(&[0, 1, 2], &["worker", "home"]));
    }
}
