use super::*;
use crate::admission::tests::admitted;
fn fixture() -> (tempfile::TempDir, Database) {
    let (root, mut db) = admitted();
    db.write(initialize).unwrap();
    (root, db)
}
const KEY: Operation<'static> = Operation {
    tenant: "tenant-1",
    id: "operation-1",
    workflow: 0,
};

#[test]
fn blocked_cancel_cannot_acknowledge_and_committed_cancel_survives() {
    let (dir, mut a) = fixture();
    let mut b = Database::open(dir.path()).unwrap();
    let lease = KEY.claim(&mut a, "execution-a", || Some(10)).unwrap();
    a.write(|tx| {
        let err = KEY.cancel(&mut b, "request").unwrap_err();
        assert_eq!(
            err.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DatabaseBusy)
        );
        assert!(KEY.current(tx, &lease.attempt, 11)?);
        Ok(())
    })
    .unwrap();
    assert_eq!(KEY.cancel(&mut b, "request").unwrap(), 2);
    assert!(!a.write(|tx| KEY.current(tx, &lease.attempt, 12)).unwrap());
    drop(a);
    drop(b);
    let mut db = Database::open(dir.path()).unwrap();
    assert_eq!(KEY.cancel(&mut db, "request").unwrap(), 2);
    assert!(KEY.cancel(&mut db, "different").is_err());
    assert!(KEY.recover(&mut db).is_err());
    assert!(KEY.claim(&mut db, "execution-a", || Some(13)).is_err());
}
#[test]
fn explicit_recovery_only_and_old_epoch_cannot_fence() {
    let (dir, mut db) = fixture();
    let lease = KEY.claim(&mut db, "execution-a", || Some(20)).unwrap();
    assert_eq!(lease.expires, 30020);
    assert_eq!(
        KEY.claim(&mut db, "execution-a", || Some(21))
            .unwrap()
            .expires,
        30020
    );
    assert!(KEY.claim(&mut db, "execution-b", || Some(22)).is_err());
    assert!(KEY.claim(&mut db, "execution-b", || Some(30020)).is_err());
    drop(db);
    let mut db = Database::open(dir.path()).unwrap();
    assert!(KEY.claim(&mut db, "execution-a", || Some(23)).is_err());
    let wrong = Operation { workflow: 1, ..KEY };
    assert!(wrong.recover(&mut db).is_err());
    assert_eq!(KEY.recover(&mut db).unwrap(), (2, 1));
    assert_eq!(KEY.recover(&mut db).unwrap(), (2, 1));
    assert!(wrong.claim(&mut db, "execution-b", || Some(30021)).is_err());
    assert_eq!(KEY.cancel(&mut db, "late").unwrap(), 3);
    assert!(KEY.recover(&mut db).is_err());
}
#[test]
fn authority_checks_bind_physical_identity_and_clock() {
    let (_root, mut db) = fixture();
    assert!(KEY.claim(&mut db, "execution", || None).is_err());
    let mut lease = KEY.claim(&mut db, "execution", || Some(50)).unwrap();
    assert!(!db.write(|tx| KEY.current(tx, &lease.attempt, 49)).unwrap());
    lease.attempt.execution = "other".into();
    assert!(!db.write(|tx| KEY.current(tx, &lease.attempt, 51)).unwrap());
    assert!(
        Operation {
            tenant: "foreign",
            ..KEY
        }
        .cancel(&mut db, "request")
        .is_err()
    );
}
#[test]
fn cancellation_before_claim_and_recovery_before_claim() {
    for cancel in [true, false] {
        let (_root, mut db) = fixture();
        if cancel {
            assert_eq!(KEY.cancel(&mut db, "request").unwrap(), 1);
        } else {
            assert_eq!(KEY.recover(&mut db).unwrap(), (1, 1));
        }
        assert!(KEY.claim(&mut db, "execution", || Some(100)).is_err());
    }
}

#[test]
fn failed_cancel_keeps_work_and_wrong_fence_is_denied() {
    let (_root, mut db) = fixture();
    let mut lease = KEY
        .claim(&mut db, "execution", || Some(1793059199999))
        .unwrap();
    assert_eq!(lease.expires, 1793059200000);
    db.write(|tx| {
        tx.execute_batch(
            "CREATE TRIGGER fail BEFORE DELETE ON pending BEGIN SELECT RAISE(ABORT,'test'); END",
        )
    })
    .unwrap();
    assert!(KEY.cancel(&mut db, "cancel").is_err());
    assert!(
        db.write(|tx| KEY.current(tx, &lease.attempt, 1793059199999))
            .unwrap()
    );
    lease.attempt.fence += 1;
    assert!(
        !db.write(|tx| KEY.current(tx, &lease.attempt, 1793059199999))
            .unwrap()
    );
    db.write(|tx| tx.execute_batch("DROP TRIGGER fail"))
        .unwrap();
    assert_eq!(KEY.cancel(&mut db, "cancel").unwrap(), 2);
    assert_eq!(
        db.write(
            |tx| tx.query_row("SELECT count(*) FROM pending", [], |row| row
                .get::<_, i64>(0))
        )
        .unwrap(),
        0
    );
}
