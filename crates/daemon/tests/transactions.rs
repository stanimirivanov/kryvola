use kryvola_daemon::db::Database;
use rusqlite::{Connection, ErrorCode};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    time::{Duration, Instant},
};

fn root() -> tempfile::TempDir {
    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    root
}
const FIXTURE: &str = "
CREATE TABLE operation(id INTEGER PRIMARY KEY,fence INTEGER NOT NULL);
CREATE TABLE selection(id INTEGER PRIMARY KEY REFERENCES operation);
CREATE TABLE disclosure(id INTEGER PRIMARY KEY REFERENCES selection DEFERRABLE INITIALLY DEFERRED);
INSERT INTO operation VALUES (1,0);";
const SELECT: &str = "INSERT OR IGNORE INTO selection SELECT id FROM operation WHERE fence=0";
const CANCEL: &str = "UPDATE operation SET fence=2 WHERE fence=0";
const RELEASE: &str = "INSERT OR IGNORE INTO disclosure SELECT id FROM selection JOIN operation USING(id) WHERE fence=0";
fn state(c: &Connection) -> (i64, i64, i64) {
    c.query_row("SELECT fence,(SELECT count(*) FROM selection),(SELECT count(*) FROM disclosure) FROM operation",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap()
}
#[test]
fn contention_is_bounded_and_failed_commit_rolls_back() {
    let root = root();
    let mut a = Database::open(root.path()).unwrap();
    let mut b = Database::open(root.path()).unwrap();
    a.write(|tx| tx.execute_batch(FIXTURE)).unwrap();
    a.write(|tx| {
        tx.execute(SELECT, [])?;
        let start = Instant::now();
        let e = b.write(|tx| tx.execute(CANCEL, [])).unwrap_err();
        assert_eq!(e.sqlite_error_code(), Some(ErrorCode::DatabaseBusy));
        assert!(start.elapsed() < Duration::from_secs(2));
        Ok(())
    })
    .unwrap();
    let error = b
        .write(|tx| {
            tx.execute(CANCEL, [])?;
            tx.execute("INSERT INTO disclosure VALUES(2)", [])
        })
        .unwrap_err();
    assert_eq!(
        error.sqlite_error_code(),
        Some(ErrorCode::ConstraintViolation)
    );
    assert_eq!(b.write(|tx| Ok(state(tx))).unwrap(), (0, 1, 0));
}

// Installed PostgreSQL disclosure campaign, candidate pinned by PR07.
#[test]
fn both_serializations_match_postgres() {
    let reference: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/m15_cases.json")).unwrap();
    for (name, selected, first, second, expected) in [
        ("cancel-before", false, CANCEL, SELECT, (2, 0, 0)),
        ("cancel-after", false, SELECT, CANCEL, (2, 1, 0)),
        ("cancel-after", true, CANCEL, RELEASE, (2, 1, 0)),
        ("release-before-cancel", true, RELEASE, CANCEL, (2, 1, 1)),
    ] {
        let dir = root();
        let mut a = Database::open(dir.path()).unwrap();
        let mut b = Database::open(dir.path()).unwrap();
        a.write(|tx| tx.execute_batch(FIXTURE)).unwrap();
        if selected {
            a.write(|tx| tx.execute(SELECT, [])).unwrap();
        }
        a.write(|tx| {
            tx.execute(first, [])?;
            let e = b.write(|tx| tx.execute(second, [])).unwrap_err();
            assert_eq!(e.sqlite_error_code(), Some(ErrorCode::DatabaseBusy));
            Ok(())
        })
        .unwrap();
        b.write(|tx| tx.execute(second, [])).unwrap();
        for statement in [first, second, RELEASE] {
            assert_eq!(a.write(|tx| tx.execute(statement, [])).unwrap(), 0);
        }
        let observed = b.write(|tx| Ok(state(tx))).unwrap();
        assert_eq!(observed, expected);
        let case = reference["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == format!("disclosure/{name}"))
            .unwrap();
        assert_eq!(case["outcome"]["disclosures"], observed.2);
    }
}

#[test]
fn killed_writer_recovers_only_acknowledged_results() {
    const CHILD: &str = "KRYVOLA_TRANSACTION_CHILD";
    if let Some(path) = std::env::var_os(CHILD) {
        let mut db = Database::open(std::path::Path::new(&path)).unwrap();
        db.write(|tx| tx.execute(SELECT, [])).unwrap();
        db.write(|tx| {
            tx.execute(RELEASE, [])?;
            println!("SELECTION_COMMITTED");
            std::thread::sleep(Duration::from_secs(10));
            Ok(())
        })
        .unwrap();
        return;
    }
    use std::{
        io::{BufRead, BufReader},
        process::{Command, Stdio},
    };
    let dir = root();
    let mut db = Database::open(dir.path()).unwrap();
    db.write(|tx| tx.execute_batch(FIXTURE)).unwrap();
    drop(db);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "killed_writer_recovers_only_acknowledged_results",
            "--nocapture",
        ])
        .env(CHILD, dir.path())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(
        BufReader::new(child.stdout.take().unwrap())
            .lines()
            .any(|line| line.unwrap() == "SELECTION_COMMITTED")
    );
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    let mut db = Database::open(dir.path()).unwrap();
    assert_eq!(db.write(|tx| Ok(state(tx))).unwrap(), (0, 1, 0));
    assert_eq!(db.write(|tx| tx.execute(RELEASE, [])).unwrap(), 1);
    drop(db);
    let mut db = Database::open(dir.path()).unwrap();
    assert_eq!(db.write(|tx| Ok(state(tx))).unwrap(), (0, 1, 1));
}

#[test]
fn stale_snapshot_cannot_write() {
    let dir = root();
    let mut db = Database::open(dir.path()).unwrap();
    db.write(|tx| tx.execute_batch(FIXTURE)).unwrap();
    let mut other = Connection::open(dir.path().join("registry.sqlite3")).unwrap();
    let old = other.transaction().unwrap();
    assert_eq!(state(&old), (0, 0, 0));
    db.write(|tx| tx.execute(CANCEL, [])).unwrap();
    assert_eq!(state(&old), (0, 0, 0));
    assert!(
        matches!(old.execute(SELECT,[]),Err(rusqlite::Error::SqliteFailure(e,_)) if e.extended_code.get()==rusqlite::ffi::SQLITE_BUSY_SNAPSHOT)
    );
    drop(old);
    assert_eq!(state(&other), (2, 0, 0));
}

#[test]
fn unsafe_storage_fails_closed() {
    let dir = root();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Database::open(dir.path()).is_err());
    let dir = root();
    std::os::unix::fs::symlink("other", dir.path().join("registry.sqlite3")).unwrap();
    assert!(Database::open(dir.path()).is_err());
    assert!(!dir.path().join("other").exists());
}

#[test]
fn full_database_rolls_back_the_decision() {
    let dir = root();
    let mut db = Database::open(dir.path()).unwrap();
    db.write(|tx| tx.execute_batch(FIXTURE)).unwrap();
    let failure = db
        .write(|tx| {
            let count: i64 = tx.query_row("PRAGMA page_count", [], |row| row.get(0))?;
            tx.pragma_update(None, "max_page_count", count)?;
            tx.execute(CANCEL, [])?;
            tx.execute_batch("CREATE TABLE overflow(payload BLOB)")
        })
        .unwrap_err();
    assert_eq!(failure.sqlite_error_code(), Some(ErrorCode::DiskFull));
    drop(db);
    let mut db = Database::open(dir.path()).unwrap();
    assert_eq!(db.write(|tx| Ok(state(tx))).unwrap(), (0, 0, 0));
}
