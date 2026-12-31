use rustix::{net::sockopt::socket_peercred, process::geteuid};
use std::{
    fs,
    io::{Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    process::Command,
    time::Duration,
};

const TEMPLATE: &str = include_str!("../../../deploy/local/kryvola-worker@.service");

#[test]
fn template_must_keep_external_runtime_bounds() {
    for required in [
        "RuntimeMaxSec=360s",
        "KillMode=control-group",
        "DynamicUser=yes",
        "PrivateNetwork=yes",
        "ProtectSystem=strict",
        "RestrictAddressFamilies=AF_UNIX",
        "LimitCORE=0",
        "TemporaryFileSystem=/dev/shm:ro,nosuid,nodev,noexec,size=4K,mode=000",
    ] {
        assert!(TEMPLATE.lines().any(|line| line == required), "{required}");
    }
}

#[test]
fn ordinary_process_cannot_start() {
    let result = Command::new(env!("CARGO_BIN_EXE_kryvola-worker"))
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(20));
    assert!(result.stdout.is_empty());
}

#[test]
#[ignore = "requires a disposable systemd runner with the staged template"]
fn isolated_service() {
    assert_eq!(
        std::env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted")
    );
    let socket = "/run/kryvola-ipc/qualify";
    let listener = UnixListener::bind(socket).unwrap();
    // Host socket lives inside the private 0700 coordinator directory.
    // The unit projects only this inode into its otherwise empty root.
    fs::set_permissions(socket, fs::Permissions::from_mode(0o666)).unwrap();
    let unit = "kryvola-worker@qualify.service";
    for _ in 0..3 {
        let start = std::time::Instant::now();
        let mut service = Command::new("sudo")
            .args(["-n", "systemctl", "--wait", "start", unit])
            .spawn()
            .unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut peer = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        service.try_wait().unwrap().is_none(),
                        "worker exited before handshake"
                    );
                    assert!(start.elapsed() < Duration::from_secs(15));
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("{e}"),
            }
        };
        let credentials = socket_peercred(&peer).unwrap();
        let uid = credentials.uid;
        assert_ne!(uid, geteuid());
        assert_ne!(uid.as_raw(), 0);
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut message = [0; 16];
        peer.read_exact(&mut message).unwrap();
        assert_eq!(&message, b"WORKER_ISOLATED\n");
        let status =
            fs::read_to_string(format!("/proc/{}/status", credentials.pid.as_raw_pid())).unwrap();
        let peak = status
            .lines()
            .find_map(|s| s.strip_prefix("VmHWM:"))
            .unwrap()
            .split_ascii_whitespace()
            .next()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!((1..=2 * 1024 * 1024).contains(&peak));
        peer.write_all(b"OK").unwrap();
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        assert!(service.wait().unwrap().success());
        println!(
            "worker containment verified in {} ms, peak {peak} KiB",
            start.elapsed().as_millis()
        );
    }
}
