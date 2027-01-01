//! Disposable hosted fixture. No worker dispatch or admission is implied by
//! the seeded operation. Worker inference is checked separately from this tree.
use kryvola_daemon::{db::Database, store::inputs};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[test]
#[ignore = "installed status probe on disposable Linux host with sudo"]
fn installed_status() {
    let candidate = PathBuf::from(std::env::var_os("PROBE_ROOT").unwrap());
    let verifier = PathBuf::from(std::env::var_os("PROBE_VERIFIER").unwrap());
    let revision = std::env::var("GITHUB_SHA").unwrap();
    let pin = std::env::var("PROBE_PIN").unwrap();
    assert!(
        Command::new(&verifier)
            .arg("verify-probe")
            .arg(&candidate)
            .arg(&pin)
            .status()
            .unwrap()
            .success()
    );
    let root = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let controls = tempfile::tempdir_in("/var/tmp").unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(controls.path(), fs::Permissions::from_mode(0o750)).unwrap();
    let uid = rustix::process::geteuid().as_raw();
    let gid = rustix::process::getegid().as_raw();
    let mut db = Database::open(root.path()).unwrap();
    db.write(inputs::initialize).unwrap();
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../spec/generated/fixtures/control.json"
    ))
    .unwrap();
    let body = serde_json::to_vec(&json!({"operation":fixture["Operation"]})).unwrap();
    db.write(|tx|{
        tx.execute("INSERT INTO contexts VALUES('tenant-fixture','k','1','owner-1','ref',X'00')",[])?;
        tx.execute("INSERT INTO operations VALUES('tenant-fixture','operation-1','i','owner-1','ref','a',?1)",[&body])
    }).unwrap();
    drop(db);
    let config = json!({"profile":"local-development","tenant":"tenant-fixture","owner_uid":65534,
        "worker_uid":3002,"admin_uid":3004,"control":controls.path(),"owner_public":"01".repeat(32),
        "release_public":"02".repeat(32),"engine_root":"03".repeat(32),"owner":"owner-1",
        "key_id":"key-1","key_epoch":"1","policy_digest":"04".repeat(32),
        "policy_epoch":"1","engine_digest":"05".repeat(32),"capability":"06".repeat(32)});
    let mut server = Command::new(candidate.join("daemon/kryvola-daemon"))
        .arg("run-local")
        .arg(root.path())
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    server
        .stdin
        .take()
        .unwrap()
        .write_all(config.to_string().as_bytes())
        .unwrap();
    let socket = controls.path().join("control.sock");
    let client = |action: &str| {
        client_command(gid)
            .arg(candidate.join("owner/kryvola-sdk"))
            .arg(action)
            .arg(&socket)
            .args([&uid.to_string(), "tenant-fixture", "operation-1", "0"])
            .current_dir("/")
            .output()
            .unwrap()
    };
    let start = Instant::now();
    let mut last = None;
    loop {
        assert!(
            server.try_wait().unwrap().is_none(),
            "installed daemon exited"
        );
        if start.elapsed() >= Duration::from_secs(10) {
            let _ = server.kill();
            server.wait().unwrap();
            panic!("socket present={} last cancel={last:?}", socket.exists());
        }
        if socket.exists() {
            let output = client("cancel");
            if output.status.success() {
                break;
            }
            last = Some(output);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let old = client("status");
    let results = [client("status-probe"), client("status-probe")];
    server.kill().unwrap();
    server.wait().unwrap();
    assert!(old.status.success(), "{old:?}");
    assert_eq!(old.stdout, b"CANCELLED\n");
    for result in results {
        assert!(result.status.success(), "{result:?}");
        let mut observer = Command::new(&verifier)
            .args(["observe-probe", &revision])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        observer
            .stdin
            .take()
            .unwrap()
            .write_all(&result.stdout)
            .unwrap();
        assert!(observer.wait().unwrap().success());
    }
}

#[test]
fn isolated_client_sets_numeric_peer_and_drops_groups() {
    let cmd = client_command(2000);
    assert_eq!(
        cmd.get_args().collect::<Vec<_>>(),
        [
            "-n",
            "/usr/bin/setpriv",
            "--reuid=65534",
            "--regid=2000",
            "--clear-groups",
            "--no-new-privs",
            "--"
        ]
    );
}

fn client_command(gid: u32) -> Command {
    let mut cmd = Command::new("sudo");
    cmd.args([
        "-n",
        "/usr/bin/setpriv",
        "--reuid=65534",
        &format!("--regid={gid}"),
        "--clear-groups",
        "--no-new-privs",
        "--",
    ]);
    cmd
}
