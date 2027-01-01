//! Private local registry. Service-managed ancestors must remain stable.
//! All decisions are read under the write lock on a fresh transaction.
use rusqlite::{Connection, Error, OpenFlags, Result, Transaction, TransactionBehavior};
use rustix::process::geteuid;
use std::{os::unix::fs::MetadataExt, path::Path, time::Duration};

pub mod recovery;

pub struct Database(Connection);
impl Database {
    pub fn open(root: &Path) -> Result<Self> {
        recovery::require_active(root)?;
        let dir = crate::store::directory(root).map_err(|_| Error::InvalidPath(root.to_owned()))?;
        let path = root.join("registry.sqlite3");
        let db = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let meta = path
            .symlink_metadata()
            .map_err(|_| Error::InvalidPath(path.clone()))?;
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.uid() != geteuid().as_raw()
            || meta.dev() != dir.metadata().map_err(|_| Error::InvalidQuery)?.dev()
            || db.is_readonly(rusqlite::MAIN_DB)?
        {
            return Err(Error::InvalidPath(path));
        }
        db.busy_timeout(Duration::from_millis(100))?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")?;
        let mode: String = db.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
        let integer = |sql| db.query_row(sql, [], |row| row.get::<_, i64>(0));
        if mode != "wal"
            || integer("PRAGMA foreign_keys")? != 1
            || integer("PRAGMA synchronous")? != 2
            || integer("PRAGMA busy_timeout")? != 100
            || integer("PRAGMA trusted_schema")? != 0
        {
            return Err(Error::InvalidQuery);
        }
        dir.sync_all().map_err(|_| Error::InvalidQuery)?;
        Ok(Self(db))
    }

    /// Only trusted registry statements belong inside this closure. Retry
    /// a busy decision from the beginning, never from a cached snapshot.
    pub fn write<T>(&mut self, operation: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = operation(&tx)?;
        tx.commit()?;
        Ok(result)
    }
}
