use serde_json::json;
use std::{
    io::Write,
    os::unix::fs::PermissionsExt,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[test]
fn private_launcher_restores_the_same_registry_and_refuses_production() {
    let root = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let sockets = tempfile::tempdir().unwrap();
    let uid = rustix::process::geteuid().as_raw();
    let mut config = json!({"profile":"local-development",
        "tenant":"tenant-1","owner_uid":uid+1,"worker_uid":uid+2,"admin_uid":uid+3,
        "control":sockets.path(),"owner_public":"01".repeat(32),
        "release_public":"02".repeat(32),"engine_root":"03".repeat(32),"owner":"owner-1",
        "key_id":"key-1","key_epoch":"1","policy_digest":"04".repeat(32),
        "policy_epoch":"1","engine_digest":"05".repeat(32),"capability":"06".repeat(32)});
    let spawn = |value: &serde_json::Value| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_kryvola-daemon"))
            .arg("run-local")
            .arg(root.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(value).unwrap())
            .unwrap();
        child
    };
    for index in 0..2 {
        let control = sockets.path().join(index.to_string());
        std::fs::create_dir(&control).unwrap();
        std::fs::set_permissions(&control, std::fs::Permissions::from_mode(0o750)).unwrap();
        config["control"] = json!(control);
        if index == 1 {
            use ring::signature::{Ed25519KeyPair, KeyPair};
            let signer = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
            config["release_seed"] = json!("09".repeat(32));
            config["release_public"] = json!(
                blake3::Hash::from_bytes(signer.public_key().as_ref().try_into().unwrap())
                    .to_hex()
                    .as_str()
            );
        }
        let mut child = spawn(&config);
        let start = Instant::now();
        loop {
            assert!(child.try_wait().unwrap().is_none());
            if let Ok(db) = rusqlite::Connection::open_with_flags(
                root.path().join("registry.sqlite3"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            ) && db.prepare("SELECT instance FROM units").is_ok()
                && root.path().join("registry.sqlite3-shm").exists()
                && control.join("control.sock").exists()
                && start.elapsed() > Duration::from_millis(250)
            {
                break;
            }
            if start.elapsed() > Duration::from_secs(8) {
                let _ = child.kill();
                panic!("startup");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(control.join("control.sock").exists());
        child.kill().unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.stderr.is_empty() && out.stdout.is_empty());
    }
    let fresh = sockets.path().join("fresh");
    std::fs::create_dir(&fresh).unwrap();
    std::fs::set_permissions(&fresh, std::fs::Permissions::from_mode(0o750)).unwrap();
    config["control"] = json!(fresh);
    config["release_seed"] = json!("08".repeat(32));
    assert!(!spawn(&config).wait().unwrap().success());
    config.as_object_mut().unwrap().remove("release_seed");
    config["owner_uid"] = json!(uid);
    assert!(!spawn(&config).wait().unwrap().success());
    config["owner_uid"] = json!(uid + 1);
    config["profile"] = json!("production");
    assert!(!spawn(&config).wait().unwrap().success());
}

#[test]
#[ignore = "client of the disposable UID fixture"]
fn owner_cancel() {
    use std::{io::Read, net::Shutdown};
    let mut stream = kryvola_daemon::peer::connect("/tmp/controls".as_ref(), 1000).unwrap();
    stream
        .write_all(&[&[2, 11][..], b"operation-1", &0u64.to_le_bytes()].concat())
        .unwrap();
    let mut token = [0; 32];
    stream.read_exact(&mut token).unwrap();
    stream.write_all(&[2]).unwrap();
    stream.write_all(&token).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let reply: serde_json::Value = serde_json::from_reader(stream).unwrap();
    assert_eq!(
        reply,
        json!({"schema_version":"1","outcome":"CANCELLED","fence":"1"})
    );
}

#[test]
#[ignore = "disposable Linux UID fixture with private persistent /state"]
fn distinct_local_accounts() {
    use std::os::unix::{fs::chown, process::CommandExt};
    let socket = "/tmp/controls";
    std::fs::create_dir(socket).unwrap();
    chown(socket, Some(1000), Some(2000)).unwrap();
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o750)).unwrap();
    let mut server = Command::new("/daemon")
        .uid(1000)
        .gid(2000)
        .args(["run-local", "/state"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let config = json!({"profile":"local-development","tenant":"tenant-1","owner_uid":3003,
        "worker_uid":3002,"admin_uid":3004,"control":socket,"owner_public":"01".repeat(32),
        "release_public":"02".repeat(32),"engine_root":"03".repeat(32),"owner":"owner-1",
        "key_id":"key-1","key_epoch":"1","policy_digest":"04".repeat(32),
        "policy_epoch":"1","engine_digest":"05".repeat(32),"capability":"06".repeat(32)});
    server
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&config).unwrap())
        .unwrap();
    let start = Instant::now();
    loop {
        assert!(server.try_wait().unwrap().is_none());
        assert!(start.elapsed() < Duration::from_secs(10));
        if let Ok(db) = rusqlite::Connection::open_with_flags(
            "/state/registry.sqlite3",
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        ) && db.prepare("SELECT instance FROM units").is_ok()
        {
            db.execute_batch("BEGIN IMMEDIATE;
             INSERT INTO contexts VALUES('tenant-1','k','1','owner-1','ref',X'00');
             INSERT INTO operations VALUES('tenant-1','operation-1','i','owner-1','ref','a',
             CAST(json_object('operation',json_object('workflow_epoch','0','deadline_unix_ms','1')) AS BLOB));
             COMMIT;").unwrap();
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let status = Command::new(std::env::current_exe().unwrap())
        .uid(3003)
        .gid(2000)
        .args(["--ignored", "--exact", "owner_cancel"])
        .status()
        .unwrap();
    server.kill().unwrap();
    server.wait().unwrap();
    assert!(status.success());
}
