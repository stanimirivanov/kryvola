//! Disposable hosted fixture. No worker dispatch or admission is implied by
//! the seeded operation. Worker inference is checked separately from this tree.
#[path = "../../xtask/tests/isolation.rs"]
mod isolation;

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
    let local = std::env::var("KRYVOLA_CLEAN_INSTALL").as_deref() == Ok("1");
    let candidate = PathBuf::from(std::env::var_os("PROBE_ROOT").unwrap());
    let verifier = PathBuf::from(std::env::var_os("PROBE_VERIFIER").unwrap());
    let revision = std::env::var("GITHUB_SHA").unwrap();
    let pin = std::env::var("PROBE_PIN").unwrap();
    assert!(
        Command::new(&verifier)
            .arg(if local {
                "verify-installed"
            } else {
                "verify-probe"
            })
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

    let config = json!({"profile":"local-development","tenant":"tenant-fixture","owner_uid":65534,
        "worker_uid":3002,"admin_uid":3004,"control":controls.path(),"owner_public":"01".repeat(32),
        "release_public":"02".repeat(32),"engine_root":"03".repeat(32),"owner":"owner-1",
        "key_id":"key-1","key_epoch":"1","policy_digest":"04".repeat(32),
        "policy_epoch":"1","engine_digest":"05".repeat(32),"capability":"06".repeat(32)});
    let mut server = Command::new(candidate.join("daemon/kryvola-daemon"))
        .arg("run-local")
        .env("KRYVOLA_LOCAL_DENIAL_AUDIT", "1")
        .arg(root.path())
        .stderr(Stdio::piped())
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
    let request = |peer: u32, tenant: &str, action: &str| {
        client_command(gid, peer)
            .arg(candidate.join("owner/kryvola-sdk"))
            .arg(action)
            .arg(&socket)
            .args([&uid.to_string(), tenant, "operation-1", "0"])
            .current_dir("/")
            .output()
            .unwrap()
    };
    let client = |action: &str| request(65534, "tenant-fixture", action);
    let start = Instant::now();
    while !socket.exists()
        || !db
            .write(|tx| {
                tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='units')",
                    [],
                    |r| r.get::<_, bool>(0),
                )
            })
            .unwrap()
    {
        assert!(
            server.try_wait().unwrap().is_none(),
            "installed daemon exited"
        );
        assert!(start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(25));
    }
    let initial = snapshot(&mut db);
    let mut denials = vec![];
    for (peer, tenant, role) in [
        (3002, "tenant-fixture", "Worker"),
        (65534, "tenant-foreign", "Owner"),
    ] {
        for action in ["cancel", "status"] {
            let before = snapshot(&mut db);
            assert_eq!(before, initial);
            let result = request(peer, tenant, action);
            let after = snapshot(&mut db);
            assert_eq!(result.status.code(), Some(1));
            assert!(result.stdout.is_empty());
            assert_eq!(
                kryvola_protocol::runtime::RuntimeCode::decode(&result.stderr).unwrap(),
                kryvola_protocol::runtime::RuntimeCode::Unavailable
            );
            denials.push((role, action, before, after));
        }
    }
    let cancel = client("cancel");
    assert!(cancel.status.success() && cancel.stdout == b"CANCELLED 1\n");
    assert_ne!(initial, snapshot(&mut db));
    let old = client("status");
    let results = (!local).then(|| [client("status-probe"), client("status-probe")]);
    server.kill().unwrap();
    let logs = server.wait_with_output().unwrap().stderr;
    assert!(old.status.success(), "{old:?}");
    assert_eq!(old.stdout, b"CANCELLED\n");
    let logs = String::from_utf8(logs).unwrap();
    let mut events = logs.lines();
    for (role, action, before, after) in denials {
        let class = events
            .next()
            .expect("missing server denial")
            .strip_prefix(&format!("ISOLATION {role} "))
            .unwrap();
        let control = match action {
            "cancel" if cancel.status.success() => Some("cancel"),
            "status" if old.status.success() => Some("status"),
            _ => None,
        };
        assert!(isolation::accepted(action, control, class, before, after));
        println!(
            "isolation role={role} action={action} class={class} state=unchanged control=passed"
        );
    }
    assert!(events.next().is_none());
    for result in results.into_iter().flatten() {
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
    let cmd = client_command(2000, 65534);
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

fn client_command(gid: u32, uid: u32) -> Command {
    let mut cmd = Command::new("sudo");
    cmd.args([
        "-n",
        "/usr/bin/setpriv",
        &format!("--reuid={uid}"),
        &format!("--regid={gid}"),
        "--clear-groups",
        "--no-new-privs",
        "--",
    ]);
    cmd
}

// One persistent connection observes every external commit, including a write
// followed by a compensating write. Also compare the actual durable operation.
fn snapshot(db: &mut Database) -> [u8; 32] {
    db.write(|tx| {
        let version: i64 = tx.query_row("PRAGMA data_version", [], |r| r.get(0))?;
        let mut hash = blake3::Hasher::new();
        hash.update(&version.to_le_bytes());
        for table in [
            "operations",
            "attempts",
            "selected",
            "disclosures",
            "barriers",
            "workflow_claims",
            "checkpoints",
            "units",
        ] {
            hash.update(table.as_bytes());
            let mut query = tx.prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))?;
            let columns = query.column_count();
            let mut rows = query.query([])?;
            while let Some(row) = rows.next()? {
                for col in 0..columns {
                    let bytes = format!("{:?}", row.get::<_, rusqlite::types::Value>(col)?);
                    hash.update(&bytes.len().to_le_bytes());
                    hash.update(bytes.as_bytes());
                }
            }
        }
        Ok(*hash.finalize().as_bytes())
    })
    .unwrap()
}
