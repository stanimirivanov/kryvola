//! Only the coordinator registers physical executions. Worker requests can
//! never choose the lease, authenticated socket or output namespace.
use crate::{
    attempt::{self, Lease, Operation},
    db::Database,
    peer::{Action, Attempt, Grants, Peer, Role, Scope, clock, identifier},
    store::{Store, Verified},
};
use rusqlite::{Error, Result, Transaction, params};
use std::{
    io::{self, Read},
    time::Duration,
};

#[path = "exchange.rs"]
mod exchange;
#[path = "receipt.rs"]
pub(crate) mod receipt;

pub(crate) fn initialize(tx: &Transaction<'_>) -> Result<()> {
    attempt::initialize(tx)?;
    tx.execute_batch(
        "
 CREATE TABLE IF NOT EXISTS executions(
 execution TEXT PRIMARY KEY, tenant TEXT NOT NULL, operation_id TEXT NOT NULL,
 parent TEXT NOT NULL REFERENCES attempts(execution),
 upload TEXT UNIQUE NOT NULL, digest TEXT, manifest BLOB,
 FOREIGN KEY(tenant,operation_id) REFERENCES attempts
 ) STRICT;
 CREATE INDEX IF NOT EXISTS output_digest ON executions(digest);
 CREATE TABLE IF NOT EXISTS receipts(
 execution TEXT PRIMARY KEY REFERENCES executions(execution),
 digest TEXT UNIQUE NOT NULL, wire BLOB NOT NULL
 ) STRICT;
 CREATE TRIGGER IF NOT EXISTS private_outputs BEFORE INSERT ON inputs
 WHEN EXISTS(SELECT 1 FROM executions WHERE digest=NEW.digest)
 BEGIN SELECT RAISE(ABORT,'output namespace'); END;",
    )
}

fn manifest_id(raw: &[u8]) -> String {
    blake3::Hasher::new()
        .update(b"kryvola/manifest/v2\0")
        .update(raw)
        .finalize()
        .to_hex()
        .to_string()
}

pub(crate) struct Execution<'a> {
    op: Operation<'a>,
    lease: &'a Lease,
    physical: Attempt,
    peer: &'a Peer,
    upload: String,
}

impl<'a> Execution<'a> {
    pub fn bind(
        db: &mut Database,
        op: Operation<'a>,
        lease: &'a Lease,
        id: &str,
        peer: &'a Peer,
    ) -> Result<Self> {
        if peer.role() != Role::Worker || !identifier(id) {
            return Err(Error::InvalidQuery);
        }
        let upload = db
            .write(|tx| {
                if !op.current(tx, &lease.attempt, clock().ok_or(Error::InvalidQuery)?)? {
                    return Ok(None);
                }
                tx.execute(
                    "INSERT INTO executions(execution,tenant,operation_id,parent,upload)
 VALUES(?1,?2,?3,?4,lower(hex(randomblob(16)))) ON CONFLICT(execution) DO NOTHING",
                    params![id, op.tenant, op.id, lease.attempt.execution],
                )?;
                tx.query_row(
                    "SELECT upload FROM executions WHERE execution=?1 AND tenant=?2
                     AND operation_id=?3 AND parent=?4",
                    params![id, op.tenant, op.id, lease.attempt.execution],
                    |r| r.get(0),
                )
            })?
            .ok_or(Error::InvalidQuery)?;
        Ok(Self {
            op,
            lease,
            peer,
            physical: Attempt {
                execution: id.into(),
                ..lease.attempt.clone()
            },
            upload,
        })
    }
    fn scope(&self, action: Action) -> Scope {
        Scope {
            tenant: self.op.tenant.into(),
            operation: self.op.id.into(),
            workflow: self.op.workflow,
            action,
        }
    }
    pub fn read_scope(&self, manifest: [u8; 32]) -> Scope {
        self.scope(Action::ComputeRead {
            attempt: self.physical.clone(),
            manifest,
        })
    }
    pub fn write_scope(&self) -> Scope {
        self.scope(Action::ComputeWrite {
            attempt: self.physical.clone(),
            upload: self.upload.clone(),
        })
    }
    fn check(&self, tx: &Transaction<'_>, expires: u64) -> Result<Option<Duration>> {
        let now = clock().ok_or(Error::InvalidQuery)?;
        if !self.op.current(tx, &self.lease.attempt, now)? || now >= expires.min(self.lease.expires)
        {
            return Ok(None);
        }
        tx.query_row(
            "SELECT 1 FROM executions WHERE execution=?1 AND upload=?2 AND parent=?3",
            params![
                self.physical.execution,
                self.upload,
                self.lease.attempt.execution
            ],
            |_| Ok(()),
        )?;
        Ok(Some(Duration::from_millis(
            expires.min(self.lease.expires) - now,
        )))
    }

    pub fn read(
        &self,
        db: &mut Database,
        store: &Store,
        grants: &mut Grants,
        token: &[u8; 32],
        manifest: [u8; 32],
    ) -> Result<Input<'_>> {
        let expires = grants
            .consume(self.peer, token, &self.read_scope(manifest))
            .ok_or(Error::InvalidQuery)?;
        let id = blake3::Hash::from_bytes(manifest).to_hex().to_string();
        let raw = db
            .write(|tx| {
                if self.check(tx, expires)?.is_none() {
                    return Ok(None);
                }
                tx.query_row(
                    "SELECT i.manifest FROM inputs i
                     JOIN pins p ON p.digest=i.digest AND p.tenant=i.tenant
                     JOIN operations o ON o.tenant=p.tenant AND o.operation_id=p.operation_id
                     WHERE p.tenant=?1 AND p.operation_id=?2 AND p.kind='workflow'
                     AND i.ready=1 AND i.digest=?3 AND i.reference=o.reference
                     AND i.principal=o.principal AND ?3 IN (
                      json_extract(CAST(o.intent AS TEXT),'$.evaluation_key_manifest_digest'),
                      json_extract(CAST(o.intent AS TEXT),'$.input_manifest_digests[0]'))",
                    params![self.op.tenant, self.op.id, id],
                    |row| row.get::<_, Option<Vec<u8>>>(0),
                )
            })?
            .ok_or(Error::InvalidQuery)?;
        let file = store.recover(&id, &raw).map_err(|_| Error::InvalidQuery)?;
        Ok(Input {
            execution: self,
            expires,
            file,
            raw,
            id,
        })
    }

    pub fn receive(
        &self,
        db: &mut Database,
        store: &Store,
        grants: &mut Grants,
        token: &[u8; 32],
        raw: &[u8],
    ) -> Result<String> {
        let expires = grants
            .consume(self.peer, token, &self.write_scope())
            .ok_or(Error::InvalidQuery)?;
        let m = kryvola_protocol::parse_manifest(raw).map_err(|_| Error::InvalidQuery)?;
        if m["tenant_scope"] != self.op.tenant || m["artifact_kind"] != "CIPHERTEXT" {
            return Err(Error::InvalidQuery);
        }
        let id = manifest_id(raw);
        db.write(|tx| {
            tx.query_row(
                "SELECT 1 FROM operations WHERE tenant=?1 AND operation_id=?2
             AND json_extract(reference,'$.key_context_digest')=?3",
                params![self.op.tenant, self.op.id, m["key_context_digest"].as_str()],
                |_| Ok(()),
            )
        })?;
        let number = |v: &serde_json::Value| {
            v.as_str()
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or(Error::InvalidQuery)
        };
        let mut upload = store
            .reserve(number(&m["serialized_bytes"])?)
            .map_err(|_| Error::InvalidQuery)?;
        let chunks = m["ordered_chunk_entries"]
            .as_array()
            .ok_or(Error::InvalidQuery)?;
        for (i, c) in chunks.iter().enumerate() {
            let digest =
                blake3::Hash::from_hex(c["chunk_digest"].as_str().ok_or(Error::InvalidQuery)?)
                    .map_err(|_| Error::InvalidQuery)?;
            let body = self
                .peer
                .stream()
                .try_clone()
                .map_err(|_| Error::InvalidQuery)?;
            upload = upload
                .checked_chunk(
                    number(&c["byte_length"])?,
                    *digest.as_bytes(),
                    body,
                    i + 1 == chunks.len(),
                    || {
                        db.write(|tx| self.check(tx, expires))
                            .ok()
                            .flatten()
                            .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
                    },
                )
                .map_err(|_| Error::InvalidQuery)?;
        }
        let staged = upload.finish().map_err(|_| Error::InvalidQuery)?;
        let done = db.write(|tx| {
            if self.check(tx, expires)?.is_none() {
                return Ok(false);
            }
            let available: bool = tx.query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM inputs WHERE digest=?1)
 AND NOT EXISTS(SELECT 1 FROM tombstones WHERE digest=?1)
 AND EXISTS(SELECT 1 FROM executions WHERE upload=?2 AND (digest IS NULL OR digest=?1))",
                [&id, &self.upload],
                |r| r.get(0),
            )?;
            if !available {
                return Err(Error::InvalidQuery);
            }
            staged.publish(&id, raw).map_err(|_| Error::InvalidQuery)?;
            if self.check(tx, expires)?.is_none() {
                return Ok(false);
            }
            Ok(tx.execute(
                "UPDATE executions SET digest=?1,manifest=?2 WHERE execution=?3 AND upload=?4
 AND (digest IS NULL OR digest=?1)",
                params![id, raw, self.physical.execution, self.upload],
            )? == 1)
        })?;
        done.then_some(id).ok_or(Error::InvalidQuery)
    }
}

pub(crate) struct Input<'a> {
    execution: &'a Execution<'a>,
    expires: u64,
    file: Verified,
    raw: Vec<u8>,
    id: String,
}
impl Input<'_> {
    /// Read at most one bounded block. No descriptor escapes the daemon.
    pub fn block(&mut self, db: &mut Database) -> Result<Vec<u8>> {
        let mut bytes = vec![0; 65536];
        let n = self
            .file
            .read(&mut bytes)
            .map_err(|_| Error::InvalidQuery)?;
        bytes.truncate(n);
        let allowed = db.write(|tx| {
            if self.execution.check(tx, self.expires)?.is_none() {
                return Ok(false);
            }
            tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM pins WHERE tenant=?1 AND operation_id=?2
 AND digest=?3 AND kind='workflow')",
                params![self.execution.op.tenant, self.execution.op.id, self.id],
                |r| r.get::<_, bool>(0),
            )
        })?;
        allowed.then_some(bytes).ok_or(Error::InvalidQuery)
    }
}

#[cfg(test)]
#[path = "../tests/grants/mod.rs"]
mod tests;
