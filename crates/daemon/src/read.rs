//! A single owner fetch. No path, descriptor or reusable grant leaves the daemon.
use super::{Operation, ReleasePolicy, bytes, current};
use crate::{
    admission::Principal,
    db::Database,
    peer::{Action, Grants, Peer, Scope, clock},
    store::{Store, Verified},
};
use kryvola_protocol::{runtime::Envelope, verify_release};
use rusqlite::{Error, Result, Transaction, params};
use serde_json::Value;

/// The listener and daemon configuration supply the peer and principal.
/// The request cannot choose the principal, operation, keys or policy.
pub(crate) struct Consumer<'a> {
    pub op: Operation<'a>,
    pub principal: Principal<'a>,
    pub peer: &'a Peer,
    pub policy: ReleasePolicy<'a>,
}

struct Access<'a> {
    consumer: Consumer<'a>,
    disclosure: String,
    digest: String,
    expires: u64,
}

pub(crate) struct Fetch<'a> {
    db: &'a mut Database,
    access: Access<'a>,
    raw: Vec<u8>,
    manifest: Value,
    file: Verified,
    index: usize,
    failed: bool,
}

fn hash(value: &Value) -> Result<blake3::Hash> {
    blake3::Hash::from_hex(value.as_str().ok_or(Error::InvalidQuery)?)
        .map_err(|_| Error::InvalidQuery)
}

impl<'a> Consumer<'a> {
    pub(crate) fn fetch(
        self,
        db: &'a mut Database,
        store: &Store,
        grants: &mut Grants,
        token: &[u8; 32],
        wire: &[u8],
    ) -> Result<Fetch<'a>> {
        let request = Envelope::ReadReleasedOutputRequest
            .decode(wire)
            .map_err(|_| Error::InvalidQuery)?;
        if request["tenant_scope"] != self.op.tenant
            || self.principal.tenant != self.op.tenant
            || request["recipient"] != self.principal.identity
        {
            return Err(Error::InvalidQuery);
        }
        let disclosure = hash(&request["disclosure_id"])?;
        let digest = hash(&request["output_manifest_digest"])?;
        let scope = Scope {
            tenant: self.op.tenant.into(),
            operation: self.op.id.into(),
            workflow: self.op.workflow,
            action: Action::ReadResult {
                recipient: self.principal.identity.into(),
                disclosure: *disclosure.as_bytes(),
                manifest: *digest.as_bytes(),
            },
        };
        let expires = grants
            .consume(self.peer, token, &scope)
            .ok_or(Error::InvalidQuery)?;
        let access = Access {
            consumer: self,
            disclosure: disclosure.to_hex().to_string(),
            digest: digest.to_hex().to_string(),
            expires,
        };
        let raw = db.write(|tx| access.check(tx))?;
        let file = store
            .recover(&access.digest, &raw)
            .map_err(|_| Error::InvalidQuery)?;
        let manifest = kryvola_protocol::parse_manifest(&raw).map_err(|_| Error::InvalidQuery)?;
        // Do not hold the registry lock while verifying a potentially large file.
        access.recheck(db, &raw)?;
        Ok(Fetch {
            db,
            access,
            raw,
            manifest,
            file,
            index: 0,
            failed: false,
        })
    }
}

impl Access<'_> {
    fn check(&self, tx: &Transaction<'_>) -> Result<Vec<u8>> {
        let op = &self.consumer.op;
        let policy = &self.consumer.policy;
        let target = op.selected(tx)?.ok_or(Error::InvalidQuery)?;
        if target.digest != self.digest {
            return Err(Error::InvalidQuery);
        }
        let (approval, payload, signature, manifest): (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) = tx
            .query_row(
                "SELECT d.approval,d.payload,d.signature,e.manifest
                FROM disclosures d JOIN executions e USING(execution)
                WHERE d.id=?1 AND d.execution=?2 AND e.digest=?3",
                params![self.disclosure, target.execution, self.digest],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
        let released = verify_release(&payload, &signature, op.tenant, &policy.release)
            .map_err(|_| Error::InvalidQuery)?;
        let expected = policy.authorize(tx, op, &target, &approval)?;
        if released.disclosure_id != self.disclosure
            || bytes(&expected)? != payload
            || expected["recipient"] != self.consumer.principal.identity
        {
            return Err(Error::InvalidQuery);
        }
        let now = clock().ok_or(Error::InvalidQuery)?;
        current(&expected, now)?;
        if now >= self.expires {
            return Err(Error::InvalidQuery);
        }
        Ok(manifest)
    }
    fn recheck(&self, db: &mut Database, raw: &[u8]) -> Result<()> {
        db.write(|tx| {
            if self.check(tx)? != raw {
                return Err(Error::InvalidQuery);
            }
            Ok(())
        })
    }
}

impl Fetch<'_> {
    pub(crate) fn manifest(&mut self) -> Result<&[u8]> {
        if self.failed {
            return Err(Error::InvalidQuery);
        }
        self.failed = true;
        self.access.recheck(self.db, &self.raw)?;
        self.failed = false;
        Ok(&self.raw)
    }
    pub(crate) fn chunk(&mut self) -> Result<Option<Vec<u8>>> {
        if self.failed {
            return Err(Error::InvalidQuery);
        }
        // Never skip over a chunk on a failed read or authorization check.
        self.failed = true;
        let chunk = self
            .file
            .checked_chunk(&self.manifest, self.index)
            .map_err(|_| Error::InvalidQuery)?;
        self.access.recheck(self.db, &self.raw)?;
        self.index += usize::from(chunk.is_some());
        self.failed = false;
        Ok(chunk)
    }
}
