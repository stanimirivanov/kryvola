//! Offline, single-host copies only. Never infer freshness from the archive.
//! A current authority holds both live storage locks until validation finishes.
use crate::store::{Store, directory};
use rusqlite::{Connection, Error, OpenFlags, Result, params};
use rustix::fs::{CWD, Mode, OFlags, openat};
use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Read, Seek},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

const REGISTRY: &str = "registry.sqlite3";
const MARKER: &str = ".offline";

pub(super) fn require_active(root: &Path) -> Result<()> {
    match root.join(MARKER).symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(Error::InvalidQuery),
    }
}

fn checked<T, E>(v: std::result::Result<T, E>) -> Result<T> {
    v.map_err(|_| Error::InvalidQuery)
}

fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(Error::InvalidQuery)
}

fn source(path: &Path) -> Result<File> {
    let file = File::from(checked(openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ))?);
    let meta = checked(file.metadata())?;
    require(
        meta.is_file() && meta.nlink() == 1 && meta.uid() == rustix::process::geteuid().as_raw(),
    )?;
    Ok(file)
}

fn quarantine(root: &Path) -> Result<Store> {
    let store = checked(Store::open(root, 0))?;
    require(checked(fs::read_dir(root))?.next().is_none())?;
    checked(checked(File::create_new(root.join(MARKER)))?.sync_all())?;
    checked(checked(directory(root))?.sync_all())?;
    Ok(store)
}

fn copy(mut from: impl Read, to: &Path, mode: u32) -> Result<u64> {
    let mut file = checked(
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(to),
    )?;
    let size = checked(io::copy(&mut from, &mut file))?;
    checked(file.set_permissions(Permissions::from_mode(mode)))?;
    checked(file.sync_all())?;
    Ok(size)
}

fn fingerprint(mut file: &File) -> Result<blake3::Hash> {
    checked(file.rewind())?;
    let mut h = blake3::Hasher::new();
    h.update(b"kryvola/registry/v1\0");
    checked(io::copy(&mut file, &mut h))?;
    Ok(h.finalize())
}

fn exclusive(root: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(
        root.join(REGISTRY),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(std::time::Duration::from_millis(100))?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;
        PRAGMA synchronous=FULL; PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE; COMMIT;",
    )?;
    let mode: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    require(mode == "wal")?;
    let checkpoint: i64 = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
    require(checkpoint == 0)?;
    let ok: bool = db.query_row(
        "SELECT (SELECT integrity_check FROM pragma_integrity_check LIMIT 1)='ok'
        AND NOT EXISTS(SELECT 1 FROM pragma_foreign_key_check)
        AND NOT EXISTS(SELECT 1 FROM tombstones)
        AND NOT EXISTS(SELECT 1 FROM inputs WHERE ready<>1)
        AND NOT EXISTS(SELECT 1 FROM executions WHERE digest IS NOT NULL AND manifest IS NULL)
        AND EXISTS(SELECT 1 FROM sqlite_schema WHERE name='revoked' AND type='table')
        AND EXISTS(SELECT 1 FROM sqlite_schema WHERE name='barriers' AND type='table')",
        [],
        |r| r.get(0),
    )?;
    require(ok)?;
    Ok(db)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Inventory {
    pub registry: blake3::Hash,
    pub files: u64,
    pub bytes: u64,
}

pub struct Authority {
    // Close SQLite before the second descriptor for the same inode.
    db: Connection,
    registry: File,
    store: Store,
    identity: blake3::Hash,
}

impl Authority {
    /// Only call on the independently trusted, stopped current service root.
    pub fn quiesce(root: &Path) -> Result<Self> {
        require_active(root)?;
        let store = checked(Store::open(root, 0))?;
        // Acquire SQLite's lock before opening another descriptor. Closing
        // a separate descriptor during a failed lock attempt could drop
        // another connection's process-wide POSIX locks.
        let meta = checked(root.join(REGISTRY).symlink_metadata())?;
        require(
            meta.is_file()
                && meta.nlink() == 1
                && meta.uid() == rustix::process::geteuid().as_raw(),
        )?;
        let db = exclusive(root)?;
        let registry = source(&root.join(REGISTRY))?;
        let binding: bool = db.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM inputs) OR EXISTS(
            SELECT 1 FROM input_root WHERE path=?1 AND inode=?2)",
            params![
                root.as_os_str().as_encoded_bytes(),
                checked(checked(directory(root))?.metadata())?
                    .ino()
                    .to_string()
            ],
            |r| r.get(0),
        )?;
        require(binding)?;
        let identity = fingerprint(&registry)?;
        Ok(Self {
            db,
            registry,
            store,
            identity,
        })
    }

    pub fn backup(&self, archive: &Path) -> Result<Inventory> {
        let target = quarantine(archive)?;
        let mut file = &self.registry;
        checked(file.rewind())?;
        let path = archive.join(REGISTRY);
        copy(file, &path, 0o400)?;
        require(fingerprint(&source(&path)?)? == self.identity)?;
        self.transfer(&self.store, &target, archive)
    }

    fn transfer(&self, from: &Store, to: &Store, dest: &Path) -> Result<Inventory> {
        let mut inventory = Inventory {
            registry: self.identity,
            files: 0,
            bytes: 0,
        };
        // The authenticated registry is the inventory. Include even unselected
        // candidates and ready, not-yet-admitted inputs. Stream one file at a time.
        let mut q = self.db.prepare(
            "SELECT digest,manifest FROM inputs
            UNION SELECT digest,manifest FROM executions WHERE digest IS NOT NULL",
        )?;
        let mut rows = q.query([])?;
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let raw: Vec<u8> = row.get(1)?;
            let verified = checked(from.recover(&id, &raw))?;
            let n = copy(verified, &dest.join(&id), 0o400)?;
            checked(to.recover(&id, &raw))?;
            inventory.files += 1;
            inventory.bytes = inventory.bytes.checked_add(n).ok_or(Error::InvalidQuery)?;
        }
        checked(checked(directory(dest))?.sync_all())?;
        Ok(inventory)
    }
}

/// Restore only to a new empty private directory, never over the authority.
/// On failure leave the directory marked offline for inspection.
pub fn restore(archive: &Path, dest: &Path, current: Option<&Authority>) -> Result<Inventory> {
    let authority = current.ok_or(Error::InvalidQuery)?;
    let input = checked(Store::open(archive, 0))?;
    let output = quarantine(dest)?;
    let file = source(&archive.join(REGISTRY))?;
    require(checked(file.metadata())?.len() == checked(authority.registry.metadata())?.len())?;
    let path = dest.join(REGISTRY);
    copy(file, &path, 0o600)?;
    // Authenticate before SQLite interprets any archived data.
    require(fingerprint(&source(&path)?)? == authority.identity)?;
    let inventory = authority.transfer(&input, &output, dest)?;
    let dir = checked(directory(dest))?;
    let db = exclusive(dest)?;
    db.execute(
        "UPDATE input_root SET path=?1,inode=?2 WHERE singleton=1",
        params![
            dest.as_os_str().as_encoded_bytes(),
            checked(dir.metadata())?.ino().to_string()
        ],
    )?;
    db.close().map_err(|(_, err)| err)?;
    checked(dir.sync_all())?;
    checked(fs::remove_file(dest.join(MARKER)))?;
    checked(dir.sync_all())?;
    Ok(inventory)
}
