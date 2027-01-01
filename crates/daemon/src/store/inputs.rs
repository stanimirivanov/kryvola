//! Pre-admission publication. Only trusted daemon code constructs Principal.
//! An upload does not imply authorization to start or disclose a computation.
use super::{Staged, Store};
pub use crate::admission::{ComputePolicy, Principal};
use crate::db::Database;
use rusqlite::{Error, Result, Transaction, params};
use serde_json::Value;

pub fn initialize(tx: &Transaction<'_>) -> Result<()> {
    crate::admission::initialize(tx)?;
    super::retention::initialize(tx)?;
    tx.execute_batch(
        "
 CREATE TABLE IF NOT EXISTS inputs(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, digest TEXT NOT NULL UNIQUE,
 tenant TEXT NOT NULL, principal TEXT NOT NULL, reference TEXT NOT NULL,
 manifest BLOB NOT NULL, ready INTEGER NOT NULL DEFAULT 0 CHECK(ready IN (0,1)),
 FOREIGN KEY(tenant,principal,reference) REFERENCES contexts(tenant,principal,reference)
 ) STRICT;
 CREATE INDEX IF NOT EXISTS unfinished_inputs ON inputs(seq) WHERE ready=0;",
    )
}

impl Principal<'_> {
    /// Persist the exact intent before the first durable link. A crash can
    /// leave a pending row with or without bytes. Neither is usable as input.
    pub fn upload(
        &self,
        db: &mut Database,
        staged: Staged<'_>,
        reference: &Value,
        bytes: &[u8],
    ) -> Result<String> {
        let manifest = kryvola_protocol::parse_manifest(bytes).map_err(|_| Error::InvalidQuery)?;
        let id = blake3::Hasher::new()
            .update(b"kryvola/manifest/v2\0")
            .update(bytes)
            .finalize()
            .to_hex()
            .to_string();
        let mut reference = reference.clone();
        reference.sort_all_objects();
        let key = reference.to_string();
        db.write(|tx| {
            let raw: Vec<u8> = tx.query_row(
                "SELECT canonical FROM contexts WHERE tenant=?1 AND principal=?2 AND reference=?3",
                params![self.tenant, self.identity, key],
                |row| row.get(0),
            )?;
            let context: Value = serde_json::from_slice(&raw).map_err(|_| Error::InvalidQuery)?;
            if manifest["tenant_scope"] != self.tenant
                || manifest["producer_identity"] != self.identity
                || manifest["key_context_digest"] != reference["key_context_digest"]
                || manifest["parameters"] != context["parameters"]
                || manifest["native_codec_version"] != context["native_codec_version"]
                || (manifest["artifact_kind"] == "EVALUATION_KEY"
                    && manifest["full_blob_digest"] != context["evaluation_key_blob_digest"])
            {
                return Err(Error::InvalidQuery);
            }
            super::retention::check_store(tx, staged.upload.reservation.store, true)?;
            // Reclaiming a live, owner-retried upload must be impossible.
            tx.execute("DELETE FROM abandoned WHERE digest=?1", [&id])?;
            tx.execute(
                "INSERT INTO inputs(digest,tenant,principal,reference,manifest)
 VALUES(?1,?2,?3,?4,?5) ON CONFLICT(digest) DO NOTHING",
                params![id, self.tenant, self.identity, key, bytes],
            )?;
            tx.query_row(
                "SELECT 1 FROM inputs WHERE digest=?1 AND tenant=?2 AND principal=?3
 AND reference=?4 AND manifest=?5",
                params![id, self.tenant, self.identity, key, bytes],
                |_| Ok(()),
            )
        })?;
        staged
            .publish(&id, bytes)
            .map_err(|_| Error::InvalidQuery)?;
        ready(db, &id, bytes)?;
        Ok(id)
    }
}

fn ready(db: &mut Database, id: &str, bytes: &[u8]) -> Result<()> {
    db.write(|tx| {
        if tx.execute(
            "UPDATE inputs SET ready=1 WHERE digest=?1 AND manifest=?2",
            params![id, bytes],
        )? != 1
        {
            return Err(Error::QueryReturnedNoRows);
        }
        Ok(())
    })
}

pub struct Progress {
    pub last_sequence: i64,
    pub restored: usize,
    pub unresolved: usize,
}

/// Process at most eight intents. Continue from last_sequence so one
/// incomplete file cannot starve the rest. Never delete on a failed read.
pub fn reconcile(db: &mut Database, store: &Store, after: i64) -> Result<Progress> {
    let entries = db.write(|tx| {
        let mut query = tx.prepare(
            "SELECT seq,digest,manifest FROM inputs WHERE ready=0 AND seq>?1 ORDER BY seq LIMIT 8",
        )?;
        query
            .query_map([after], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>>>()
    })?;
    let mut progress = Progress {
        last_sequence: after,
        restored: 0,
        unresolved: 0,
    };
    for (seq, id, bytes) in entries {
        progress.last_sequence = seq;
        db.write(|tx| super::retention::check_store(tx, store, false))?;
        if store.recover(&id, &bytes).is_err() {
            progress.unresolved += 1;
            continue;
        }
        ready(db, &id, &bytes)?;
        progress.restored += 1;
    }
    Ok(progress)
}
