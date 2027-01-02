//! Offline, hash-pinned local installation. No publish or deployment action.
use super::contracts::{real, sha};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
};
const POLICY: &[u8] = include_bytes!("../../../deploy/local/policy.json");
const MANIFEST: &str = "manifest.json";
const TARGET: &str = "x86_64-unknown-linux-gnu";
pub(super) const BINARIES: [(&str, &str); 4] = [
    ("kryvola-owner", "owner/kryvola-owner"),
    ("kryvola-sdk", "owner/kryvola-sdk"),
    ("kryvola-daemon", "daemon/kryvola-daemon"),
    ("kryvola-worker", "worker/worker"),
];
pub(super) const FILES: [&str; 11] = [
    BINARIES[0].1,
    BINARIES[1].1,
    BINARIES[2].1,
    BINARIES[3].1,
    "worker/daemon.uid",
    "units/kryvola-worker@.service",
    "policy.json",
    "contracts/generated.json",
    "contracts/bindings.json",
    "rust-toolchain.toml",
    "Cargo.lock",
];
fn mode(name: &str) -> u32 {
    if name == "fixture" || BINARIES.iter().any(|(_, path)| *path == name) {
        0o555
    } else {
        0o444
    }
}
fn require(valid: bool) -> io::Result<()> {
    if valid {
        Ok(())
    } else {
        Err(io::Error::other("invalid local package"))
    }
}
fn install(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(data)?;
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    file.sync_all()
}
fn read(root: &Path, path: &str) -> io::Result<Vec<u8>> {
    let pathbuf = root.join(path);
    real(&pathbuf)?;
    let meta = pathbuf.symlink_metadata()?;
    require(
        meta.is_file()
            && meta.nlink() == 1
            && meta.mode() & 0o7777 == mode(path)
            && meta.len() > 0
            && meta.len()
                <= if mode(path) == 0o555 {
                    256 << 20
                } else {
                    2 << 20
                },
    )?;
    fs::read(pathbuf)
}
fn uid(value: &str) -> io::Result<()> {
    require(
        value
            .parse::<u32>()
            .is_ok_and(|n| n != 0 && n != u32::MAX && n.to_string() == value),
    )
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Local,
    Probe,
    Development,
}
fn manifest(
    kind: Kind,
    root: &Path,
    revision: &str,
    compiler: &str,
    daemon: &str,
) -> io::Result<Vec<u8>> {
    uid(daemon)?;
    require(
        revision.len() == if kind == Kind::Development { 64 } else { 40 }
            && revision.bytes().all(|b| b.is_ascii_hexdigit())
            && compiler.starts_with("rustc 1.98.1"),
    )?;
    let mut hashes = BTreeMap::new();
    for path in FILES {
        let data = read(root, path)?;
        if path == "worker/daemon.uid" {
            require(data == format!("{daemon}\n").as_bytes())?;
        }
        if path == "policy.json" {
            require(data == POLICY)?;
        }
        hashes.insert(path, sha(&data));
    }
    require(
        BINARIES
            .iter()
            .map(|(_, path)| &hashes[path])
            .collect::<BTreeSet<_>>()
            .len()
            == BINARIES.len(),
    )?;
    let schema = match kind {
        Kind::Local => "local-candidate-v1",
        Kind::Probe => "test-only-status-probe-v1",
        Kind::Development => {
            hashes.insert("fixture", sha(&read(root, "fixture")?));
            "working-development-v1"
        }
    };
    Ok(serde_json::to_vec(
        &json!({"schema":schema,"revision":revision,"compiler":compiler,
        "daemon_uid":daemon,"profile":"owner","target":TARGET,"files":hashes,"production":false,"distribution":false}),
    )?)
}
fn seal(
    kind: Kind,
    root: &Path,
    revision: &str,
    compiler: &str,
    daemon: &str,
) -> io::Result<String> {
    let bytes = manifest(kind, root, revision, compiler, daemon)?;
    install(&root.join(MANIFEST), &bytes, 0o444)?;
    Ok(sha(&bytes))
}
fn exact(root: &Path, prefix: &str, kind: Kind) -> io::Result<()> {
    real(root)?;
    let meta = root.symlink_metadata()?;
    require(meta.is_dir() && meta.mode() & 0o022 == 0)?;
    let expected = FILES
        .into_iter()
        .chain([MANIFEST])
        .chain((kind == Kind::Development).then_some("fixture"))
        .filter_map(|name| name.strip_prefix(prefix))
        .map(|name| name.split('/').next().unwrap())
        .collect::<BTreeSet<_>>();
    let mut seen = BTreeSet::new();
    for entry in fs::read_dir(root)? {
        let name = entry?
            .file_name()
            .into_string()
            .map_err(|_| io::Error::other("invalid package name"))?;
        require(expected.contains(name.as_str()))?;
        seen.insert(name);
    }
    require(expected.len() == seen.len())
}
pub(super) fn verify(root: &Path, pin: &str) -> io::Result<()> {
    verify_as(root, pin, Kind::Local)
}
pub(super) fn verify_as(root: &Path, pin: &str, kind: Kind) -> io::Result<()> {
    exact(root, "", kind)?;
    for dir in ["owner", "daemon", "worker", "units", "contracts"] {
        exact(&root.join(dir), &format!("{dir}/"), kind)?;
    }
    let bytes = read(root, MANIFEST)?;
    require(sha(&bytes) == pin)?;
    let v: Value = serde_json::from_slice(&bytes)?;
    let text = |k: &str| {
        v[k].as_str()
            .ok_or_else(|| io::Error::other("missing manifest field"))
    };
    require(
        bytes
            == manifest(
                kind,
                root,
                text("revision")?,
                text("compiler")?,
                text("daemon_uid")?,
            )?,
    )
}

fn output(cmd: &mut Command) -> io::Result<String> {
    let value = cmd.output()?;
    require(value.status.success())?;
    Ok(String::from_utf8(value.stdout)
        .map_err(io::Error::other)?
        .trim_end()
        .to_owned())
}
pub(super) fn source() -> io::Result<String> {
    let status =
        output(Command::new("git").args(["status", "--porcelain", "--untracked-files=all"]))?;
    require(status.lines().all(|line| line.starts_with("?? .codex/")))?;
    output(Command::new("git").args(["rev-parse", "HEAD"]))
}
struct Scratch(std::path::PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn layout(root: &Path) -> io::Result<()> {
    for name in ["", "owner", "daemon", "worker", "units", "contracts"] {
        let path = root.join(name);
        fs::DirBuilder::new().mode(0o755).create(&path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}
// Dependencies compile outside the checkout, where rustup would otherwise
// fall back to the host default instead of rust-toolchain.toml.
fn pinned_cargo(rustc: &Path) -> Command {
    let mut cargo = Command::new(env!("CARGO"));
    cargo
        .env("RUSTUP_TOOLCHAIN", "1.98.1")
        .env("RUSTC", rustc)
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER");
    cargo
}
pub(super) fn build(kind: Kind, root: &Path, daemon: &str) -> io::Result<()> {
    uid(daemon)?;
    real(root)?;
    require(!root.try_exists()?)?;
    let path = std::env::current_dir()?
        .join("target")
        .join(format!("package-{}", std::process::id()));
    real(&path)?;
    fs::DirBuilder::new().mode(0o700).create(&path)?;
    let scratch = Scratch(path);

    let dev = kind == Kind::Development;
    let src = if dev {
        scratch.0.join("snapshot")
    } else {
        std::env::current_dir()?
    };
    let revision = if dev {
        super::development::snapshot(Path::new("."), Some(&src))?
    } else {
        source()?
    };
    let sysroot = output(Command::new("rustc").args(["--print", "sysroot"]))?;
    let rustc = Path::new(&sysroot).join("bin/rustc");
    let compiler = output(Command::new(&rustc).arg("-Vv"))?;
    require(
        compiler
            .lines()
            .any(|line| line == format!("host: {TARGET}"))
            && compiler.contains("release: 1.98.1\n"),
    )?;
    let exe = std::env::current_exe()?;
    for check in ["roles", "contracts"] {
        require(
            Command::new(&exe)
                .current_dir(&src)
                .arg(check)
                .env("CARGO_NET_OFFLINE", "true")
                .env("RUSTUP_TOOLCHAIN", "1.98.1")
                .env("RUSTC", &rustc)
                .stdout(Stdio::null())
                .status()?
                .success(),
        )?;
    }
    // A fresh build directory prevents stale or replaced cache executables
    // from becoming the subject of a new manifest.
    let stage = scratch.0.join("install");
    layout(&stage)?;
    for (name, dest) in BINARIES {
        let mut cargo = pinned_cargo(&rustc);
        cargo.current_dir(&src);
        cargo
            .args([
                "build",
                "--frozen",
                "--profile",
                "owner",
                "-p",
                name,
                "--bin",
                name,
                "--target-dir",
            ])
            .arg(&scratch.0)
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env_remove("RUSTFLAGS");
        let mut out = scratch.0.clone();
        if kind == Kind::Probe && matches!(name, "kryvola-daemon" | "kryvola-sdk") {
            cargo
                .args(["--features", "status-probe"])
                .env("KRYVOLA_STATUS_REVISION", &revision);
        }
        if name == "kryvola-worker" {
            cargo
                .args(["--target", TARGET])
                .env("RUSTFLAGS", "-C target-feature=+crt-static");
            out.push(TARGET);
        }
        require(cargo.status()?.success())?;
        install(
            &stage.join(dest),
            &fs::read(out.join("owner").join(name))?,
            mode(dest),
        )?;
    }
    for (input, dest) in [
        ("rust-toolchain.toml", "rust-toolchain.toml"),
        ("Cargo.lock", "Cargo.lock"),
        ("deploy/local/policy.json", "policy.json"),
        (
            "deploy/local/kryvola-worker@.service",
            "units/kryvola-worker@.service",
        ),
        ("spec/generated/manifest.json", "contracts/generated.json"),
        ("spec/bindings/manifest.json", "contracts/bindings.json"),
    ] {
        let src = src.join(input);
        real(&src)?;
        install(&stage.join(dest), &fs::read(src)?, mode(dest))?;
    }
    install(
        &stage.join("worker/daemon.uid"),
        format!("{daemon}\n").as_bytes(),
        0o444,
    )?;
    if dev {
        let data = super::development::harness(&mut pinned_cargo(&rustc), &src, &scratch.0)?;
        install(&stage.join("fixture"), &data, mode("fixture"))?;
        super::development::unchanged(Path::new("."), &revision)?;
    } else {
        require(source()? == revision)?;
    }
    let pin = seal(kind, &stage, &revision, &compiler, daemon)?;
    verify_as(&stage, &pin, kind)?;
    fs::rename(&stage, root)?;
    println!("{pin}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn pinned_subprocess_toolchain() {
        let cmd = pinned_cargo(Path::new("/toolchain/bin/rustc"));
        let env: BTreeMap<_, _> = cmd.get_envs().collect();
        for (name, value) in [
            ("RUSTUP_TOOLCHAIN", "1.98.1"),
            ("RUSTC", "/toolchain/bin/rustc"),
        ] {
            assert_eq!(
                env[std::ffi::OsStr::new(name)],
                Some(std::ffi::OsStr::new(value))
            );
        }
    }

    #[test]
    fn exact_installed_inventory() {
        let dir = std::env::temp_dir().join(format!("package-{}", std::process::id()));
        layout(&dir).unwrap();
        for path in FILES {
            let dest = dir.join(path);

            let bytes = match path {
                "worker/daemon.uid" => b"1000\n".as_slice(),
                "policy.json" => POLICY,
                _ => path.as_bytes(),
            };
            install(&dest, bytes, mode(path)).unwrap();
        }
        let pin = seal(Kind::Local, &dir, &"a".repeat(40), "rustc 1.98.1", "1000").unwrap();
        verify(&dir, &pin).unwrap();
        assert!(verify_as(&dir, &pin, Kind::Probe).is_err());
        assert!(verify(&dir, &"0".repeat(64)).is_err());

        let owner = dir.join("owner/kryvola-owner");
        let worker = dir.join("worker/worker");
        let swap = dir.join("swap");
        let exchange = || {
            fs::rename(&worker, &swap).unwrap();
            fs::rename(&owner, &worker).unwrap();
            fs::rename(&swap, &owner).unwrap();
        };
        exchange();
        assert!(verify(&dir, &pin).is_err());
        exchange();
        fs::rename(&worker, &swap).unwrap();
        install(&worker, b"changed", 0o555).unwrap();
        assert!(verify(&dir, &pin).is_err());
        fs::remove_file(&worker).unwrap();
        symlink(&owner, &worker).unwrap();
        assert!(verify(&dir, &pin).is_err());
        fs::remove_file(&worker).unwrap();
        fs::rename(&swap, &worker).unwrap();
        let extra = dir.join("worker/secret");
        fs::write(&extra, b"x").unwrap();
        assert!(verify(&dir, &pin).is_err());
        fs::remove_file(extra).unwrap();
        verify(&dir, &pin).unwrap();
        fs::remove_file(dir.join("policy.json")).unwrap();
        assert!(verify(&dir, &pin).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn reject_stale_consumer_and_ignored_field() {
    let rev = "a".repeat(40);
    assert!(observed("CANCELLED\n", &rev).is_err());
    assert!(observed(&format!("operation-1 CANCELLED {}\n", "b".repeat(40)), &rev).is_err());
    assert!(observed(&format!("operation-1 CANCELLED {rev}\n"), &rev).is_ok());
}

fn observed(line: &str, rev: &str) -> io::Result<()> {
    require(
        rev.len() == 40
            && rev.bytes().all(|b| b.is_ascii_hexdigit())
            && line == format!("operation-1 CANCELLED {rev}\n"),
    )
}
pub(super) fn observation(revision: &str) -> io::Result<()> {
    use std::io::Read;
    let mut line = String::new();
    io::stdin().take(128).read_to_string(&mut line)?;
    observed(&line, revision)?;
    print!("{line}");
    Ok(())
}
