use super::recovery_start::{prepare, rows};
use super::*;
use crate::{
    peer::{Action, Scope},
    pending::Scanner,
    supervisor::{self, Identity, Service, Systemd, Unit},
};
use std::{
    fs,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

#[test]
#[ignore = "disposable control subprocess only"]
fn client() {
    let root = std::env::var_os("CANCEL_ROOT").unwrap();
    let mode = std::env::var("CANCEL_MODE").unwrap();
    let result = Database::open(Path::new(&root));
    if mode == "offline" {
        assert!(result.is_err());
        println!("RESULT OFFLINE");
        return;
    }
    let mut db = result.unwrap();
    let mut g = Grants::default();
    let (role, action, code) = if std::env::var_os("TEST_RECOVER").is_some() {
        (Role::Admin, Action::Recover, 3)
    } else {
        (Role::Owner, Action::Cancel, 2)
    };
    let expiry = clock().unwrap() + if mode == "expire" { 100 } else { 10000 };
    let token = g
        .issue(
            Scope {
                tenant: "tenant-1".into(),
                operation: "operation-1".into(),
                workflow: 0,
                action,
            },
            expiry,
        )
        .unwrap();
    let (peer, mut client) = Peer::fixture(role);
    client.write_all(&[code]).unwrap();
    client.write_all(&token).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    if mode == "expire" {
        std::thread::sleep(Duration::from_millis(120));
    }
    if mode == "drop" {
        drop(client);
        assert!(crate::serve_control(&mut db, &mut g, peer).is_err());
        println!("RESULT LOST");
    } else {
        crate::serve_control(&mut db, &mut g, peer).unwrap();
        let body: Value = serde_json::from_reader(client).unwrap();
        println!("RESULT {body}");
    }
}

fn request_control(root: &Path, admin: bool, mode: &str) -> String {
    let mut cmd = Command::new("/usr/bin/timeout");
    cmd.arg("8")
        .arg(std::env::current_exe().unwrap())
        .args(["cancel_cases::client", "--ignored", "--nocapture"])
        .env("CANCEL_ROOT", root)
        .env("CANCEL_MODE", mode)
        .env_remove("TEST_RECOVER");
    if admin {
        cmd.env("TEST_RECOVER", "1");
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .find_map(|s| s.split_once("RESULT ").map(|(_, r)| r.to_owned()))
        .unwrap()
}

// Lose one stop request while observing the real manager on both sides.
struct Cleanup(u8);
impl Service for Cleanup {
    fn inspect(&mut self, unit: &str) -> Result<Option<Identity>> {
        Systemd::UserProbe.inspect(unit)
    }
    fn start(&mut self, _: &str) -> Result<()> {
        panic!("unexpected restart")
    }
    fn stop(&mut self, unit: &str) -> Result<()> {
        self.0 += 1;
        if self.0 == 1 {
            Ok(())
        } else {
            Systemd::UserProbe.stop(unit)
        }
    }
}

fn run(name: &str) {
    let admin = name == "admin-terminate";
    let (root, mut db, store, _) = pending_fixture();
    db.write(supervisor::initialize).unwrap();
    let data = Race::register(&mut db);
    assert_eq!(
        Scanner::default()
            .poll(&mut db, Instant::now(), clock)
            .unwrap(),
        1
    );
    let lease = prepare(&mut db);
    let unit = Unit::reserve(&mut db, operation(), &lease, "run-1").unwrap();
    let service = unit.name().unwrap();
    let original = unit.attach(&mut db, &mut Systemd::UserProbe).unwrap();
    let mut race = Race::complete(root, db, store, lease, &["run-1"], data);
    let mut events = vec![];
    let target = if admin || name == "cancel-after" {
        let selected = race.choose(0).unwrap();
        assert_eq!(selected.execution, "run-1");
        events.push(("select:0:1-1", "SELECTED"));
        selected
    } else {
        race.candidates[0].clone()
    };
    let mut c = Case::with_target(race, target);
    let root = c.race.root.path();
    let db = &mut c.race.db;
    let blocked = match name {
        "cancel-transaction" => db
            .write(|_| {
                let reply = request_control(root, false, "call");
                Ok(serde_json::from_str::<Value>(&reply).unwrap()["code"].clone())
            })
            .unwrap(),
        "registry-outage" => {
            let marker = root.join(".offline");
            fs::File::create_new(&marker).unwrap();
            let response = request_control(root, false, "offline");
            fs::remove_file(marker).unwrap();
            assert_eq!(response, "OFFLINE");
            json!(response)
        }
        "cancel-before" => serde_json::from_str::<Value>(&request_control(root, false, "expire"))
            .unwrap()["code"]
            .clone(),
        _ => Value::Null,
    };
    let before = rows(db, "barriers");
    assert_eq!(before, 0);
    if !admin {
        events.push(("cancel-request", "CANCEL_PENDING"));
    }
    let lost = request_control(root, admin, "drop");
    *db = Database::open(root).unwrap();
    let (fence,retired,next):(i64,bool,Option<String>)=db.write(|tx|tx.query_row(
        "SELECT b.fence,retired,successor FROM barriers b JOIN attempts USING(tenant,operation_id)",[],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))).unwrap();
    assert!(retired && fence == 2);
    assert_eq!(next.as_deref(), admin.then_some("1"));
    events.push(if admin {
        ("recover", "RECOVERING")
    } else {
        ("cancel-commit", "CANCEL_COMMITTED")
    });
    let reply: Value = serde_json::from_str(&request_control(root, admin, "retry")).unwrap();
    let retry: u64 = reply["fence"].as_str().unwrap().parse().unwrap();
    let ack = reply["outcome"].as_str().unwrap();
    if !admin {
        events.push(("cancel-ack", ack));
    }
    let stale_denied = !db
        .write(|tx| operation().current(tx, &c.race.lease.attempt, clock().unwrap()))
        .unwrap()
        && operation().claim(db, "lease-1", clock).is_err();
    let mut manager = Cleanup(0);
    assert!(unit.cleanup(db, &mut manager).is_err());
    let survived = manager.inspect(&service).unwrap() == Some(original);
    *db = Database::open(root).unwrap();
    let retry_unit = Unit::pending_cleanup(db).unwrap().unwrap();
    assert_eq!(retry_unit.instance, unit.instance);
    retry_unit.cleanup(db, &mut manager).unwrap();
    let live = manager.inspect(&service).unwrap().is_some();
    assert!(!live && Unit::pending_cleanup(db).unwrap().is_none());
    if admin {
        events.push(("reconcile", "RECONCILED"));
    }
    assert!(c.race.choose(0).is_err());
    assert!(c.commit().is_err());
    events.push(("release:0", "REJECTED"));
    Model::Release.check_events(&events).unwrap();
    let db = &mut c.race.db;
    assert_eq!(rows(db, "receipts"), 1);
    assert_eq!(rows(db, "barriers"), 1);
    let report = json!({"case":name,"blocked":blocked,"before":before,"fence":fence,"ack":ack,
        "selected":rows(db,"selected"),"disclosures":rows(db,"disclosures"),
        "attempts":manager.0,"survived_first":survived,"live":live,"lost_reply":lost=="LOST",
        "retry_fence":retry,"stale_denied":stale_denied,"events":events});
    println!("CANCEL_CASE {report}");
}

#[test]
#[ignore = "disposable systemd manager and registry clients"]
fn campaign() {
    for name in [
        "cancel-before",
        "cancel-after",
        "cancel-transaction",
        "registry-outage",
        "admin-terminate",
    ] {
        run(name)
    }
}
