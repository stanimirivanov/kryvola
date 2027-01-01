use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;

fn fixture() -> (tempfile::TempDir, Database, Value, Value) {
    let root = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut db = Database::open(root.path()).unwrap();
    db.write(initialize).unwrap();
    let controls: Value = serde_json::from_str(include_str!(
        "../../../../spec/generated/fixtures/control.json"
    ))
    .unwrap();
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../../spec/fixtures/canonical/corpus.json"
    ))
    .unwrap();
    let mut op = controls["Operation"].clone();
    let context = corpus["objects"][3]["value"].clone();
    let mut reference = op["key_context_ref"].clone();
    for key in ["tenant_scope", "key_context_id", "key_epoch"] {
        reference[key] = context[key].clone();
    }
    reference["key_context_digest"] = corpus["objects"][3]["digest"].clone();
    op["key_context_ref"] = reference.clone();
    op["tenant_scope"] = context["tenant_scope"].clone();
    op["plan_ref"]["tenant_scope"] = context["tenant_scope"].clone();
    op["disclosure_identity"]["tenant_scope"] = context["tenant_scope"].clone();
    let registration = json!({"schema_version":"1","key_context_ref":reference,"key_context_base64url":B64.encode(bytes(&context))});
    let request = json!({"schema_version":"1","operation":op,"approval_digest":"a".repeat(64),"input_manifest_digests":["b".repeat(64)],"evaluation_key_manifest_digest":"c".repeat(64)});
    (root, db, registration, request)
}
fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}
fn owner() -> Principal<'static> {
    Principal {
        tenant: "tenant-1",
        identity: "owner-1",
    }
}
fn counts(db: &mut Database) -> (i64, i64, i64) {
    db.write(|tx|tx.query_row("SELECT (SELECT count(*) FROM contexts),(SELECT count(*) FROM operations),(SELECT count(*) FROM pending)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))).unwrap()
}
#[test]
fn retry_after_restart_returns_one_operation() {
    let (root, mut db, registration, request) = fixture();
    assert!(owner().admit(&mut db, &bytes(&request)).is_err());
    owner().register(&mut db, &bytes(&registration)).unwrap();
    let id = owner().admit(&mut db, &bytes(&request)).unwrap();
    assert_eq!(id, "operation-1");
    drop(db);
    let mut db = Database::open(root.path()).unwrap();
    db.write(initialize).unwrap();
    owner().register(&mut db, &bytes(&registration)).unwrap();
    assert_eq!(owner().admit(&mut db, &bytes(&request)).unwrap(), id);
    assert_eq!(counts(&mut db), (1, 1, 1));
}
#[test]
fn changed_principal_intent_or_context_cannot_reuse_key() {
    let (_root, mut db, mut registration, request) = fixture();
    owner().register(&mut db, &bytes(&registration)).unwrap();
    owner().admit(&mut db, &bytes(&request)).unwrap();
    for other in [
        Principal {
            identity: "owner-2",
            ..owner()
        },
        Principal {
            tenant: "foreign",
            ..owner()
        },
    ] {
        assert!(other.register(&mut db, &bytes(&registration)).is_err());
        assert!(other.admit(&mut db, &bytes(&request)).is_err());
    }
    for (field, new) in [
        ("/approval_digest", "f".repeat(64)),
        ("/operation/idempotency_key", "other".into()),
        ("/operation/operation_id", "other".into()),
        ("/input_manifest_digests/0", "f".repeat(64)),
    ] {
        let mut changed = request.clone();
        *changed.pointer_mut(field).unwrap() = json!(new);
        assert!(owner().admit(&mut db, &bytes(&changed)).is_err(), "{field}");
    }
    registration["key_context_ref"]["key_epoch"] = json!("0");
    assert!(owner().register(&mut db, &bytes(&registration)).is_err());
    assert_eq!(counts(&mut db), (1, 1, 1));
}
#[test]
fn interrupted_insert_rolls_back_operation() {
    let (_root, mut db, registration, request) = fixture();
    owner().register(&mut db, &bytes(&registration)).unwrap();
    db.write(|tx| {
        tx.execute_batch(
            "CREATE TRIGGER fail BEFORE INSERT ON pending BEGIN SELECT RAISE(ABORT,'test'); END",
        )
    })
    .unwrap();
    assert!(owner().admit(&mut db, &bytes(&request)).is_err());
    assert_eq!(counts(&mut db), (1, 0, 0));
    db.write(|tx| tx.execute_batch("DROP TRIGGER fail"))
        .unwrap();
    owner().admit(&mut db, &bytes(&request)).unwrap();
    assert_eq!(counts(&mut db), (1, 1, 1));
}

#[test]
fn simultaneous_retries_cannot_duplicate_or_requeue_consumed_work() {
    let (root, mut a, registration, request) = fixture();
    owner().register(&mut a, &bytes(&registration)).unwrap();
    let mut b = Database::open(root.path()).unwrap();
    let start = std::sync::Barrier::new(2);
    let (left, right) = std::thread::scope(|s| {
        let other = s.spawn(|| {
            start.wait();
            owner().admit(&mut b, &bytes(&request))
        });
        start.wait();
        (
            owner().admit(&mut a, &bytes(&request)),
            other.join().unwrap(),
        )
    });
    // The losing writer may exhaust its 100 ms budget on a slow sync.
    // Require one immediate winner and retry only BUSY after both return.
    assert!(left.is_ok() || right.is_ok());
    for (db, result) in [(&mut a, left), (&mut b, right)] {
        let id = result.unwrap_or_else(|err| {
            assert_eq!(
                err.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy)
            );
            owner().admit(db, &bytes(&request)).unwrap()
        });
        assert_eq!(id, "operation-1");
    }
    assert_eq!(counts(&mut a), (1, 1, 1));
    b.write(|tx| tx.execute("DELETE FROM pending", [])).unwrap();
    owner().admit(&mut a, &bytes(&request)).unwrap();
    assert_eq!(counts(&mut b), (1, 1, 0));
}

pub(crate) fn admitted() -> (tempfile::TempDir, Database) {
    let (root, mut db, registration, request) = fixture();
    owner().register(&mut db, &bytes(&registration)).unwrap();
    owner().admit(&mut db, &bytes(&request)).unwrap();
    (root, db)
}

#[path = "pending.rs"]
mod pending;
