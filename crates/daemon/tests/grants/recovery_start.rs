//! Test process barriers only. The bounded user unit witnesses dispatch.
//! Signed result bytes come from the registry fixture, not a native evaluation.
use super::*;
use crate::{
    pending::Scanner,
    runner::drive,
    supervisor::{self, Service, Systemd, Unit},
};
use std::{
    fs,
    os::unix::process::ExitStatusExt,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

fn poll(db: &mut Database, s: &mut Scanner) -> usize {
    s.poll(db, Instant::now(), clock).unwrap()
}

pub(super) fn rows(db: &mut Database, table: &str) -> i64 {
    db.write(|tx| tx.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)))
        .unwrap()
}

pub(super) fn prepare(db: &mut Database) -> Lease {
    operation().advance(db, None, clock).unwrap();
    let lease = operation().claim(db, "lease-1", clock).unwrap();
    operation().advance(db, None, clock).unwrap();
    lease
}

fn interrupt(root: &Path, case: &str) {
    let mut db = Database::open(root).unwrap();
    let after = case.ends_with("-after");
    let mut scan = Scanner::default();
    if after || case.starts_with("bridge") {
        assert_eq!(poll(&mut db, &mut scan), 1);
    }
    if case.starts_with("bridge") {
        let lease = prepare(&mut db);
        let unit = Unit::reserve(&mut db, operation(), &lease, "run-1").unwrap();
        if after {
            unit.attach(&mut db, &mut Systemd::UserProbe).unwrap();
        }
    }
    fs::write(root.join("ready.tmp"), case).unwrap();
    fs::rename(root.join("ready.tmp"), root.join("ready")).unwrap();
    std::thread::sleep(Duration::from_secs(15));
    panic!("fault never arrived")
}

pub(super) fn kill_at(root: &Path, case: &str, test: &str) -> (String, i32) {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([test, "--ignored", "--nocapture"])
        .env("RECOVERY_FIXTURE", root)
        .env("RECOVERY_CASE", case)
        .spawn()
        .unwrap();
    let start = Instant::now();
    while !root.join("ready").exists() {
        assert!(child.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(10));
    }
    let marker = fs::read_to_string(root.join("ready")).unwrap();
    child.kill().unwrap();
    let signal = child.wait().unwrap().signal().unwrap();
    assert_eq!(signal, 9);
    (marker, signal)
}

fn run(name: &str) {
    let (root, mut db, store, _) = pending_fixture();
    db.write(supervisor::initialize).unwrap();
    let data = Race::register(&mut db);
    let mut scan = Scanner::default();
    let mut manager = Systemd::UserProbe;
    let mut barrier = String::new();
    if name.starts_with("lost") || name.starts_with("bridge") {
        drop(db);
        barrier = kill_at(root.path(), name, "recovery_start::campaign").0;
        db = Database::open(root.path()).unwrap();
        assert_eq!(rows(&mut db, "pending"), i64::from(name == "lost-before"));
        assert_eq!(
            rows(&mut db, "workflow_claims"),
            i64::from(name != "lost-before")
        );
    }
    if name == "duplicate-before" {
        assert_eq!(rows(&mut db, "pending"), 1);
        scan.hint();
        scan.hint();
        barrier = name.into();
    }
    let ready = poll(&mut db, &mut scan);
    let lease = if name.starts_with("bridge") {
        assert_eq!(ready, 0);
        operation().claim(&mut db, "lease-1", clock).unwrap()
    } else {
        assert_eq!(ready, usize::from(name != "lost-after"));
        prepare(&mut db)
    };
    let unit = Unit::reserve(&mut db, operation(), &lease, "run-1").unwrap();
    let service = unit.name().unwrap();
    let before = manager.inspect(&service).unwrap();
    assert_eq!(before.is_some(), name == "bridge-after");
    let first = unit.attach(&mut db, &mut manager).unwrap();
    if let Some(live) = before {
        assert_eq!(live, first);
    }
    drop(db);
    let mut db = Database::open(root.path()).unwrap();
    drive(&mut db, &store, &mut manager, |_, _, _, _, _, _| {
        panic!("second dispatch")
    })
    .unwrap();
    assert_eq!(manager.inspect(&service).unwrap(), Some(first.clone()));
    let cgroup = fs::read_to_string(format!("/proc/{}/cgroup", first.pid)).unwrap();
    let path = cgroup.trim().strip_prefix("0::/").unwrap();
    assert!(path.ends_with(&format!("/{service}")));
    let processes = fs::read_to_string(Path::new("/sys/fs/cgroup").join(path).join("cgroup.procs"))
        .unwrap()
        .lines()
        .map(|p| p.parse::<u32>().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(processes, [first.pid]);
    let mut c = Case::for_race(Race::complete(root, db, store, lease, &["run-1"], data));
    let mut starts = 0;
    let mut replay = |c: &mut Case| {
        let db = &mut c.race.db;
        assert_eq!(rows(db, "selected"), 1);
        // Hints have no payload. Deliver the selection wakeup before replaying
        // the older admission wakeup, with durable pending input on replay.
        if name.starts_with("reordered") {
            scan.hint();
            assert_eq!(poll(db, &mut scan), 0);
        }
        db.write(|tx| {
            tx.execute(
                "INSERT INTO pending SELECT tenant,operation_id FROM operations",
                [],
            )
        })
        .unwrap();
        scan.hint();
        assert_eq!(poll(db, &mut scan), 0);
        assert_eq!(rows(db, "pending"), 0);
        for _ in 0..2 {
            drive(db, &c.race.store, &mut manager, |_, _, _, _, _, _| {
                starts += 1;
                Err(rusqlite::Error::InvalidQuery)
            })
            .unwrap();
        }
        barrier = name.into();
    };
    if name == "reordered-before" {
        assert_eq!(c.count(), 0);
        replay(&mut c);
    }
    let decision = c.commit().unwrap();
    if matches!(name, "reordered-after" | "duplicate-after") {
        assert_eq!(c.count(), 1);
        replay(&mut c);
    }
    assert_eq!(decision, c.commit().unwrap());
    let db = &mut c.race.db;
    operation().advance(db, None, clock).unwrap();
    for _ in 0..2 {
        drive(db, &c.race.store, &mut manager, |_, _, _, _, _, _| {
            starts += 1;
            Err(rusqlite::Error::InvalidQuery)
        })
        .unwrap();
    }
    assert!(manager.inspect(&service).unwrap().is_none());
    let (invocation, pid, state): (String, u32, String) = db
        .write(|tx| {
            tx.query_row(
        "SELECT invocation,pid,state FROM units JOIN selected ON selected.execution=units.run
         JOIN workflow_claims USING(tenant,operation_id) WHERE phase='DONE'",[],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))
        })
        .unwrap();
    assert_eq!((&invocation, pid), (&first.invocation, first.pid));
    for table in [
        "operations",
        "attempts",
        "claim_audit",
        "executions",
        "units",
    ] {
        assert_eq!(rows(db, table), 1);
    }
    let report = json!({"case":name,"barrier":barrier,"invocation":invocation,"pid":pid,"state":state,
        "processes":processes,"starts_after_selection":starts,"claims":rows(db,"workflow_claims"),
        "receipts":rows(db,"receipts"),"selections":rows(db,"selected"),"disclosures":rows(db,"disclosures")});
    println!("RECOVERY_START {report}");
}

#[test]
#[ignore = "live disposable user systemd manager"]
fn campaign() {
    if let Some(root) = std::env::var_os("RECOVERY_FIXTURE") {
        interrupt(Path::new(&root), &std::env::var("RECOVERY_CASE").unwrap());
        return;
    }
    for kind in ["duplicate", "lost", "reordered", "bridge"] {
        for side in ["before", "after"] {
            run(&format!("{kind}-{side}"));
        }
    }
}
