use super::*;
use crate::{
    attempt::Operation,
    pending::{BATCH, Failure, Scanner},
};
use std::{
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

fn setup() -> (tempfile::TempDir, Database, Value) {
    let (root, mut db, registration, request) = fixture();
    owner().register(&mut db, &bytes(&registration)).unwrap();
    db.write(crate::pending::initialize).unwrap();
    (root, db, request)
}

fn enqueue(db: &mut Database, request: &Value, n: usize) {
    let mut body = request.clone();
    body["operation"]["operation_id"] = json!(format!("operation-{n}"));
    body["operation"]["idempotency_key"] = json!(format!("request-{n}"));
    owner().admit(db, &bytes(&body)).unwrap();
}

fn totals(db: &mut Database) -> (usize, usize, usize) {
    db.write(|tx| {
        tx.query_row(
            "SELECT (SELECT count(*) FROM pending),
        (SELECT count(*) FROM workflow_claims WHERE state='PREPARE'),
        (SELECT count(*) FROM claim_audit)",
            [],
            |r| {
                Ok((
                    r.get::<_, u32>(0)? as usize,
                    r.get::<_, u32>(1)? as usize,
                    r.get::<_, u32>(2)? as usize,
                ))
            },
        )
    })
    .unwrap()
}

#[test]
fn crash_before_wakeup_recovers_once() {
    const CHILD: &str = "KRYVOLA_PENDING_CHILD";
    if let Some(path) = std::env::var_os(CHILD) {
        let mut db = Database::open(std::path::Path::new(&path)).unwrap();
        let body: Value = serde_json::from_reader(std::io::stdin()).unwrap();
        enqueue(&mut db, &body, 1);
        println!("COMMITTED");
        std::thread::sleep(Duration::from_secs(15));
        return;
    }
    let (root, db, request) = setup();
    drop(db);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "admission::tests::pending::crash_before_wakeup_recovers_once",
            "--nocapture",
        ])
        .env(CHILD, root.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    serde_json::to_writer(child.stdin.take().unwrap(), &request).unwrap();
    assert!(
        BufReader::new(child.stdout.take().unwrap())
            .lines()
            .any(|line| line.unwrap() == "COMMITTED")
    );
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    let mut db = Database::open(root.path()).unwrap();
    assert_eq!(totals(&mut db), (1, 0, 0));
    let mut scanner = Scanner::default();
    assert_eq!(
        scanner.poll(&mut db, Instant::now(), || Some(1)).unwrap(),
        1
    );
    drop(db);
    let mut db = Database::open(root.path()).unwrap();
    enqueue(&mut db, &request, 1);
    assert_eq!(
        Scanner::default()
            .poll(&mut db, Instant::now(), || Some(2))
            .unwrap(),
        0
    );
    assert_eq!(totals(&mut db), (0, 1, 1));
}

#[test]
fn silent_periodic_scan_and_reordered_duplicate_hints() {
    let (_root, mut db, request) = setup();
    let now = Instant::now();
    let mut scanner = Scanner::default();
    let poll = |scanner: &mut Scanner, db: &mut Database, time| {
        scanner.poll(db, time, || Some(1)).unwrap()
    };
    assert_eq!(poll(&mut scanner, &mut db, now), 0);
    enqueue(&mut db, &request, 1);
    assert_eq!(poll(&mut scanner, &mut db, now), 0);
    let later = now + Duration::from_secs(1);
    assert_eq!(poll(&mut scanner, &mut db, later), 1);
    enqueue(&mut db, &request, 2);
    enqueue(&mut db, &request, 3);
    for _ in [3, 2, 2, 1] {
        scanner.hint();
    }
    assert_eq!(poll(&mut scanner, &mut db, later), 2);
    scanner.hint();
    assert_eq!(poll(&mut scanner, &mut db, later), 0);
    assert_eq!(totals(&mut db), (0, 3, 3));
    db.write(|tx| tx.execute("DELETE FROM claim_audit", []))
        .unwrap();
    assert_eq!(
        poll(&mut scanner, &mut db, later + Duration::from_secs(1)),
        0
    );
    assert_eq!(totals(&mut db), (0, 3, 0));
}

#[test]
fn interrupted_claim_redacts_and_retries_the_whole_transaction() {
    let (_root, mut db, request) = setup();
    enqueue(&mut db, &request, 1);
    db.write(|tx| {
        tx.execute_batch(
            "CREATE TRIGGER interrupt AFTER DELETE ON pending
        BEGIN SELECT RAISE(ABORT,'sensitive detail'); END",
        )
    })
    .unwrap();
    let mut scanner = Scanner::default();
    let now = Instant::now();
    let err = scanner.poll(&mut db, now, || Some(1)).unwrap_err();
    assert_eq!(err, Failure::Unavailable);
    assert_eq!(format!("{err:?}"), "Unavailable");
    assert_eq!(totals(&mut db), (1, 0, 0));
    db.write(|tx| tx.execute_batch("DROP TRIGGER interrupt"))
        .unwrap();
    assert_eq!(
        scanner
            .poll(&mut db, now + Duration::from_secs(1), || Some(2))
            .unwrap(),
        1
    );
    assert_eq!(totals(&mut db), (0, 1, 1));
}

#[test]
fn bounded_pages_do_not_starve_later_work() {
    let (_root, mut db, request) = setup();
    for n in 0..BATCH + 2 {
        enqueue(&mut db, &request, n);
    }
    let mut scanner = Scanner::default();
    let now = Instant::now();
    assert_eq!(scanner.poll(&mut db, now, || Some(1)).unwrap(), BATCH);
    assert_eq!(totals(&mut db), (2, BATCH, BATCH));
    assert_eq!(scanner.poll(&mut db, now, || Some(2)).unwrap(), 2);
    assert_eq!(totals(&mut db), (0, BATCH + 2, BATCH + 2));
}

#[test]
fn competing_scanners_claim_once_and_skip_cancelled_or_expired_work() {
    let (root, mut db, mut request) = setup();
    enqueue(&mut db, &request, 1);
    enqueue(&mut db, &request, 2);
    Operation {
        tenant: "tenant-1",
        id: "operation-2",
        workflow: 0,
    }
    .cancel(&mut db, "cancel")
    .unwrap();
    request["operation"]["deadline_unix_ms"] = json!("2");
    enqueue(&mut db, &request, 3);
    let mut other = Database::open(root.path()).unwrap();
    let gate = std::sync::Barrier::new(2);
    let run = |db: &mut Database| {
        gate.wait();
        let mut scanner = Scanner::default();
        scanner.poll(db, Instant::now(), || Some(2))
    };
    let results = std::thread::scope(|s| {
        let a = s.spawn(|| run(&mut other));
        [run(&mut db), a.join().unwrap()]
    });
    let mut total = 0;
    for r in results {
        match r {
            Ok(n) => total += n,
            Err(Failure::Busy) => (),
            Err(e) => panic!("{e:?}"),
        }
    }
    assert_eq!(total, 1);
    assert_eq!(totals(&mut db), (0, 1, 2));
    let id: String = db
        .write(|tx| {
            tx.query_row(
                "SELECT operation_id FROM workflow_claims WHERE state='PREPARE'",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert_eq!(id, "operation-1");
}
