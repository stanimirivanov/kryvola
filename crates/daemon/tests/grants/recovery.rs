use super::*;
use crate::db::recovery::{Authority, restore};
use std::os::unix::fs::{MetadataExt, PermissionsExt};

fn directory() -> tempfile::TempDir {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn offline() -> (tempfile::TempDir, String) {
    let mut case = Case::new();
    case.commit().unwrap();
    let root = case.race.root;
    let path = root.path();
    case.race
        .db
        .write(|tx| {
            tx.execute(
                "INSERT INTO input_root VALUES(1,?1,?2)",
                params![
                    path.as_os_str().as_encoded_bytes(),
                    path.metadata().unwrap().ino().to_string()
                ],
            )
        })
        .unwrap();
    assert!(Authority::quiesce(path).is_err());
    (root, case.target.digest)
}

#[test]
fn current_inventory_reopens_with_pinned_bytes_and_disclosure() {
    let (source, id) = offline();
    let backup = directory();
    let copy = directory();
    let authority = Authority::quiesce(source.path()).unwrap();
    assert!(Database::open(source.path()).is_err());
    let inventory = authority.backup(backup.path()).unwrap();
    assert_eq!(inventory.files, 2);
    assert_eq!(inventory.bytes, 8);
    assert!(Database::open(backup.path()).is_err());
    assert!(restore(backup.path(), copy.path(), None).is_err());
    assert_eq!(
        restore(backup.path(), copy.path(), Some(&authority)).unwrap(),
        inventory
    );
    assert!(restore(backup.path(), copy.path(), Some(&authority)).is_err());
    let mut db = Database::open(copy.path()).unwrap();
    let selected = db.write(|tx| operation().selected(tx)).unwrap().unwrap();
    assert_eq!(selected.digest, id);
    let count: i64 = db
        .write(|tx| tx.query_row("SELECT count(*) FROM disclosures", [], |r| r.get(0)))
        .unwrap();
    assert_eq!(count, 1);
    let store = Store::open(copy.path(), 64).unwrap();
    inputs::reconcile(&mut db, &store, 0).unwrap();
    assert_eq!(std::fs::read(copy.path().join(id)).unwrap(), b"data");
}

#[test]
fn old_snapshot_cannot_undo_cancellation_or_revocation() {
    for cancel in [true, false] {
        let (source, _) = offline();
        let backup = directory();
        Authority::quiesce(source.path())
            .unwrap()
            .backup(backup.path())
            .unwrap();
        let mut db = Database::open(source.path()).unwrap();
        if cancel {
            operation().cancel(&mut db, "stop").unwrap();
        } else {
            ReleasePolicy::revoke(&mut db, &"f".repeat(64)).unwrap();
        }
        drop(db);
        let current = Authority::quiesce(source.path()).unwrap();
        let copy = directory();
        assert!(restore(backup.path(), copy.path(), Some(&current)).is_err());
        assert!(Database::open(copy.path()).is_err());
        let fresh = directory();
        current.backup(fresh.path()).unwrap();
        let good = directory();
        restore(fresh.path(), good.path(), Some(&current)).unwrap();
        let mut db = Database::open(good.path()).unwrap();
        let n: i64 = db
            .write(|tx| {
                tx.query_row(
                    "SELECT (SELECT count(*) FROM barriers)+(SELECT count(*) FROM revoked)",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(n, 1);
    }
}

#[test]
fn missing_or_damaged_output_stays_in_quarantine() {
    let (source, id) = offline();
    let authority = Authority::quiesce(source.path()).unwrap();
    for missing in [true, false] {
        let backup = directory();
        authority.backup(backup.path()).unwrap();
        let file = backup.path().join(&id);
        if missing {
            std::fs::remove_file(file).unwrap();
        } else {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::write(&file, b"fake").unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o400)).unwrap();
        }
        let copy = directory();
        assert!(restore(backup.path(), copy.path(), Some(&authority)).is_err());
        assert!(Database::open(copy.path()).is_err());
    }
}

#[test]
fn missing_pinned_input_blocks_backup() {
    let (source, _) = offline();
    let mut db = Database::open(source.path()).unwrap();
    let id: String = db
        .write(|tx| tx.query_row("SELECT digest FROM pins", [], |r| r.get(0)))
        .unwrap();
    drop(db);
    std::fs::remove_file(source.path().join(id)).unwrap();
    let backup = directory();
    let authority = Authority::quiesce(source.path()).unwrap();
    assert!(authority.backup(backup.path()).is_err());
    assert!(Database::open(backup.path()).is_err());
}

#[test]
fn unchanged_authority_survives_restart_but_grants_do_not() {
    let (source, _) = offline();
    let archive = directory();
    let target = directory();
    let scope = Scope {
        tenant: "tenant-1".into(),
        operation: "operation-1".into(),
        workflow: 0,
        action: Action::Status,
    };
    let old = Grants::default()
        .issue(scope.clone(), clock().unwrap() + 10000)
        .unwrap();
    let inventory = Authority::quiesce(source.path())
        .unwrap()
        .backup(archive.path())
        .unwrap();
    assert!(Authority::quiesce(archive.path()).is_err());
    let current = Authority::quiesce(source.path()).unwrap();
    assert_eq!(
        restore(archive.path(), target.path(), Some(&current)).unwrap(),
        inventory
    );
    assert!(!Grants::default().redeem(&Peer::fixture(Role::Owner).0, &old, &scope));
}

#[test]
fn uncertain_revocation_history_and_busy_registry_refuse_backup() {
    let (source, _) = offline();
    let mut db = Database::open(source.path()).unwrap();
    db.write(|tx| {
        assert!(Authority::quiesce(source.path()).is_err());
        tx.execute_batch("DROP TABLE revoked")
    })
    .unwrap();
    drop(db);
    assert!(Authority::quiesce(source.path()).is_err());
}
