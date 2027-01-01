use super::*;
use crate::{admission::tests::admitted, pending::Scanner};
use std::time::Instant;

fn op() -> Operation<'static> {
    Operation {
        tenant: "tenant-1",
        id: "operation-1",
        workflow: 0,
    }
}

fn fixture() -> (tempfile::TempDir, Database) {
    let (root, mut db) = admitted();
    db.write(initialize).unwrap();
    assert_eq!(
        Scanner::default()
            .poll(&mut db, Instant::now(), || Some(1))
            .unwrap(),
        1
    );
    (root, db)
}

fn step(db: &mut Database, report: Option<(i64, Report)>) -> Step {
    op().advance(db, report, || Some(10)).unwrap()
}

// Recorded effects exercise durable observations. Signature validation and
// selection races have separate tests against the live registry methods.
fn record(db: &mut Database, sql: &str) {
    db.write(|tx| tx.execute_batch(sql)).unwrap()
}
const RECEIPT:&str="INSERT INTO executions VALUES('run-1','tenant-1','operation-1','lease-1','upload','manifest',X'00');
 INSERT INTO receipts VALUES('run-1','receipt',X'00');";
const SELECT: &str =
    "INSERT INTO selected VALUES('tenant-1','operation-1','run-1','upload','manifest','receipt')";
const RELEASE: &str = "INSERT INTO disclosures VALUES('decision','run-1',X'00',X'00',X'00')";

fn exercise(restart: bool) -> Vec<Step> {
    let (root, mut db) = fixture();
    let mut trace = vec![];
    let mut next = |db: &mut Database, report| {
        if restart {
            *db = Database::open(root.path()).unwrap();
        }
        let effect = step(db, report);
        trace.push(effect.clone());
        effect
    };
    let prepare = next(&mut db, None);
    assert_eq!(prepare.effect, Effect::Prepare("lease-1".into()));
    op().claim(&mut db, "lease-1", || Some(10)).unwrap();
    let dispatch = next(&mut db, None);
    assert_eq!(dispatch.effect, Effect::Dispatch("run-1".into()));
    let lost = next(&mut db, None);
    assert_eq!(lost.effect, Effect::Reconcile("run-1".into()));
    let waiting = next(&mut db, Some((lost.version, Report::Running)));
    assert_eq!(waiting.effect, Effect::Wait("run-1".into()));
    assert!(
        op().advance(&mut db, Some((dispatch.version, Report::Failed)), || Some(
            10
        ))
        .is_err()
    );
    record(&mut db, RECEIPT);
    let select = next(&mut db, Some((waiting.version, Report::Failed)));
    assert!(
        matches!(select.effect,Effect::Select(ref s) if s.execution=="run-1" && s.receipt=="receipt")
    );
    record(&mut db, SELECT);
    let release = next(&mut db, None);
    assert!(matches!(release.effect,Effect::Release(ref s) if s.digest=="manifest"));
    record(&mut db, RELEASE);
    let done = next(&mut db, None);
    assert_eq!(done.effect, Effect::Released);
    assert_eq!(next(&mut db, None), done);
    trace
}

#[test]
fn restart_every_transition_preserves_identity_and_outcome() {
    assert_eq!(exercise(false), exercise(true));
}

#[test]
fn retries_exhaust_without_reissuing_a_dispatch() {
    let (_root, mut db) = fixture();
    let mut prior = step(&mut db, None);
    for _ in 0..3 {
        prior = step(&mut db, Some((prior.version, Report::Retry)));
    }
    assert_eq!(prior.effect, Effect::Failed);
    assert_eq!(step(&mut db, None), prior);
    let count: i64 = db
        .write(|tx| tx.query_row("SELECT count(*) FROM attempts", [], |r| r.get(0)))
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn expired_waits_for_explicit_recovery_but_selected_never_relaunches() {
    for selected in [true, false] {
        let (root, mut db) = fixture();
        step(&mut db, None);
        let lease = op().claim(&mut db, "lease-1", || Some(10)).unwrap();
        step(&mut db, None);
        if selected {
            record(&mut db, RECEIPT);
            record(&mut db, SELECT);
        }
        let now = || Some(lease.expires);
        let due = op().advance(&mut db, None, now).unwrap();
        let mut db = Database::open(root.path()).unwrap();
        let status = op().status(&mut db).unwrap();
        if selected {
            assert!(matches!(due.effect, Effect::Release(_)));
            assert_eq!(status.waiting_attempt, None);
            assert_eq!(status.result, Some("COMPUTE_SELECTED"));
        } else {
            assert_eq!(due.effect, Effect::Expired(1));
            assert_eq!(status.waiting_attempt, Some(1));
            assert_eq!(op().advance(&mut db, None, now).unwrap(), due);
        }
    }
}

#[test]
fn rollover_bounds_history_and_rejects_clock_or_identity_drift() {
    let (root, mut db) = fixture();
    step(&mut db, None);
    op().claim(&mut db, "lease-1", || Some(10)).unwrap();
    let mut prior = step(&mut db, None);
    for _ in 0..(2 * WINDOW + 1) {
        prior = step(&mut db, Some((prior.version, Report::Running)));
        assert!(matches!(prior.effect, Effect::Wait(_)));
    }
    drop(db);
    let mut db = Database::open(root.path()).unwrap();
    let rows: i64 = db
        .write(|tx| tx.query_row("SELECT count(*) FROM workflow_history", [], |r| r.get(0)))
        .unwrap();
    assert_eq!(rows, WINDOW);
    assert!(op().advance(&mut db, None, || Some(9)).is_err());
    assert!(op().advance(&mut db, None, || Some(u64::MAX)).is_err());
    assert!(
        Operation {
            workflow: 1,
            ..op()
        }
        .status(&mut db)
        .is_err()
    );
    record(&mut db, "UPDATE operations SET request_key='different'");
    assert!(op().advance(&mut db, None, || Some(10)).is_err());
}

#[test]
fn failure_fences_late_preparation_and_worker_effects() {
    for started in [false, true] {
        let (_root, mut db) = fixture();
        let mut current = step(&mut db, None);
        if started {
            op().claim(&mut db, "lease-1", || Some(10)).unwrap();
            current = step(&mut db, None);
        }
        let failed = step(&mut db, Some((current.version, Report::Failed)));
        assert_eq!(failed.effect, Effect::Failed);
        assert_eq!(op().status(&mut db).unwrap().state, "FAILED");
        assert!(op().claim(&mut db, "lease-1", || Some(11)).is_err());
    }
}
