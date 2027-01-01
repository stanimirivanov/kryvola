//! Only an explicit owner abandonment enters the sweep queue. An expired
//! deadline alone never removes a pin or grants permission to delete.
use super::{Store, inputs::Principal};
use crate::db::Database;
use rusqlite::{Error, Result, Transaction, params};
use rustix::fs::{AtFlags, unlinkat};
use std::os::unix::fs::MetadataExt;

pub(super) fn initialize(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "
 CREATE TABLE IF NOT EXISTS input_root(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), path BLOB NOT NULL, inode TEXT NOT NULL
 ) STRICT;
 CREATE TABLE IF NOT EXISTS abandoned(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, digest TEXT NOT NULL UNIQUE
 ) STRICT;
 CREATE TABLE IF NOT EXISTS tombstones(
 seq INTEGER PRIMARY KEY REFERENCES abandoned(seq), digest TEXT NOT NULL UNIQUE
 ) STRICT;
 CREATE INDEX IF NOT EXISTS pin_lookup ON pins(digest);",
    )
}

pub(super) fn check_store(tx: &Transaction<'_>, store: &Store, register: bool) -> Result<()> {
    store.check_root().map_err(|_| Error::InvalidQuery)?;
    let path = store.path.as_os_str().as_encoded_bytes();
    let inode = store
        .root
        .metadata()
        .map_err(|_| Error::InvalidQuery)?
        .ino()
        .to_string();
    if register {
        tx.execute(
            "INSERT INTO input_root VALUES(1,?1,?2) ON CONFLICT DO NOTHING",
            params![path, inode],
        )?;
    }
    tx.query_row(
        "SELECT 1 FROM input_root WHERE path=?1 AND inode=?2",
        params![path, inode],
        |_| Ok(()),
    )
}

impl Principal<'_> {
    pub fn abandon(&self, db: &mut Database, id: &str) -> Result<()> {
        db.write(|tx| {
            tx.query_row(
                "SELECT 1 FROM inputs WHERE tenant=?1 AND principal=?2 AND digest=?3 AND ready=1",
                params![self.tenant, self.identity, id],
                |_| Ok(()),
            )?;
            tx.execute(
                "INSERT INTO abandoned(digest) VALUES(?1) ON CONFLICT DO NOTHING",
                [id],
            )?;
            Ok(())
        })
    }
}

#[derive(Default, Clone, Copy)]
pub enum Mode {
    #[default]
    Report,
    /// Only the trusted administrative path may request deletion.
    Authorized,
}

pub struct Batch {
    cursor: i64,
    candidates: Vec<(i64, String)>,
}

pub fn scan(db: &mut Database, after: i64) -> Result<Batch> {
    db.write(|tx| {
        let mut query = tx.prepare(
            "SELECT a.seq,a.digest,NOT EXISTS(SELECT 1 FROM pins p WHERE p.digest=a.digest)
 FROM abandoned a WHERE seq>?1 ORDER BY seq LIMIT 4",
        )?;
        let mut rows = query.query([after])?;
        let mut batch = Batch {
            cursor: after,
            candidates: vec![],
        };
        while let Some(row) = rows.next()? {
            batch.cursor = row.get(0)?;
            if row.get(2)? {
                batch.candidates.push((batch.cursor, row.get(1)?))
            }
        }
        Ok(batch)
    })
}

impl Batch {
    pub fn eligible(&self) -> usize {
        self.candidates.len()
    }
    pub fn cursor(&self) -> i64 {
        self.cursor
    }

    pub fn apply(&self, db: &mut Database, store: &Store, mode: Mode) -> Result<usize> {
        if matches!(mode, Mode::Report) {
            return Ok(0);
        }
        let mut removed = 0;
        for (seq, id) in &self.candidates {
            // A stale scan must not match a later abandonment of the same bytes.
            let marked = db.write(|tx| {
                check_store(tx, store, false)?;
                let eligible: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM abandoned WHERE seq=?1 AND digest=?2)
 AND NOT EXISTS(SELECT 1 FROM pins WHERE digest=?2)",
                    params![seq, id],
                    |r| r.get(0),
                )?;
                if !eligible {
                    return Ok(false);
                }
                if tx.execute("DELETE FROM inputs WHERE digest=?1 AND ready=1", [id])? == 1 {
                    tx.execute("INSERT INTO tombstones VALUES(?1,?2)", params![seq, id])?;
                }
                tx.query_row(
                    "SELECT 1 FROM tombstones WHERE seq=?1 AND digest=?2",
                    params![seq, id],
                    |_| Ok(true),
                )
            })?;
            if !marked {
                continue;
            }
            // The tombstone FK prevents a retry from reviving this digest between
            // commit and unlink. Pin insertion requires a live input row.
            let swept = db.write(|tx| {
                let due: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM tombstones WHERE seq=?1 AND digest=?2)
 AND NOT EXISTS(SELECT 1 FROM inputs WHERE digest=?2)
 AND NOT EXISTS(SELECT 1 FROM pins WHERE digest=?2)",
                    params![seq, id],
                    |r| r.get(0),
                )?;
                if !due {
                    return Ok(false);
                }
                check_store(tx, store, false)?;
                if id.len() != 64
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
                {
                    return Err(Error::InvalidQuery);
                }
                match unlinkat(&store.root, id.as_str(), AtFlags::empty()) {
                    Ok(()) | Err(rustix::io::Errno::NOENT) => (),
                    Err(_) => return Err(Error::InvalidQuery),
                }
                store.root.sync_all().map_err(|_| Error::InvalidQuery)?;
                tx.execute("DELETE FROM tombstones WHERE seq=?1", [seq])?;
                tx.execute("DELETE FROM abandoned WHERE seq=?1", [seq])?;
                Ok(true)
            })?;
            removed += usize::from(swept);
        }
        Ok(removed)
    }
}
