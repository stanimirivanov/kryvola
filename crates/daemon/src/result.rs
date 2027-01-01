//! One connection per owner challenge. Command 9 returns a framed manifest
//! and ciphertext. Command 10 returns only the live manifest to open-result.
use super::{Database, Operation, Principal, Request, Runtime, Store, clock};
use crate::{
    attempt::release::read::Consumer,
    peer::{Action, Grants, Peer, Scope},
};
use kryvola_protocol::runtime::Envelope;
use std::{
    io::{self, Write},
    time::{Duration, Instant},
};

fn denied<T>(_: T) -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

impl Request {
    fn send(&mut self, mut part: &[u8]) -> io::Result<()> {
        while !part.is_empty() {
            let left = self
                .deadline
                .checked_duration_since(Instant::now())
                .ok_or(io::ErrorKind::TimedOut)?;
            self.stream.set_write_timeout(Some(left))?;
            let n = self.stream.write(part)?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            part = &part[n..];
        }
        Ok(())
    }
}

impl Runtime<'_> {
    pub(crate) fn read_result(
        &self,
        db: &mut Database,
        store: &Store,
        peer: &Peer,
        tenant: &str,
        manifest_only: bool,
    ) -> io::Result<()> {
        let mut req = Request {
            stream: peer.stream().try_clone()?,
            deadline: Instant::now() + Duration::from_secs(10),
        };
        let wire = req.frame().map_err(denied)?;
        let v = Envelope::ReadReleasedOutputRequest
            .decode(&wire)
            .map_err(denied)?;
        let identity = self.compute.trust.signer;
        if v["tenant_scope"] != tenant
            || v["recipient"] != identity
            || v.to_string().as_bytes() != wire
        {
            return Err(denied(()));
        }
        let string = |key: &str| v[key].as_str().ok_or_else(|| denied(()));
        let disclosure = string("disclosure_id")?;
        let digest = string("output_manifest_digest")?;
        let (operation, epoch): (String, String) = db
            .write(|tx| {
                tx.query_row(
            "SELECT s.operation_id,json_extract(CAST(o.intent AS TEXT),'$.operation.workflow_epoch')
             FROM disclosures d JOIN selected s USING(execution)
             JOIN operations o USING(tenant,operation_id)
             WHERE d.id=?1 AND s.digest=?2 AND s.tenant=?3 AND o.principal=?4",
             [disclosure,digest,tenant,identity],|r|Ok((r.get(0)?,r.get(1)?)))
            })
            .map_err(denied)?;
        let op = Operation {
            tenant,
            id: &operation,
            workflow: epoch.parse().map_err(denied)?,
        };
        let pin = self.execution_pin(db, &op).map_err(denied)?;
        let action = Action::ReadResult {
            recipient: identity.into(),
            disclosure: *blake3::Hash::from_hex(disclosure)
                .map_err(denied)?
                .as_bytes(),
            manifest: *blake3::Hash::from_hex(digest).map_err(denied)?.as_bytes(),
        };
        let scope = Scope {
            tenant: tenant.into(),
            operation: operation.clone(),
            workflow: op.workflow,
            action,
        };
        let mut grants = Grants::default();
        let expiry = clock()
            .and_then(|now| now.checked_add(10000))
            .ok_or_else(|| denied(()))?;
        let token = grants.issue(scope, expiry).ok_or_else(|| denied(()))?;
        // The owner codec uses a 64-character hexadecimal challenge on its
        // inherited authority stream. Bind redemption to that exact connection.
        let challenge = blake3::Hash::from_bytes(token).to_hex();
        req.send(challenge.as_bytes())?;
        let mut reply = [0; 64];
        req.read(&mut reply).map_err(denied)?;
        let mut echo = vec![0; wire.len()];
        req.read(&mut echo).map_err(denied)?;
        req.end().map_err(denied)?;
        if reply != challenge.as_bytes() || echo != wire {
            return Err(denied(()));
        }
        let consumer = Consumer {
            op,
            principal: Principal { tenant, identity },
            peer,
            policy: self.policy(&pin),
        };
        let mut fetch = consumer
            .fetch(db, store, &mut grants, &token, &wire)
            .map_err(denied)?;
        let manifest = fetch.manifest().map_err(denied)?;
        let parsed = kryvola_protocol::parse_manifest(manifest).map_err(denied)?;
        let mut left = parsed["serialized_bytes"]
            .as_str()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|n| (1..=2097168).contains(n))
            .ok_or_else(|| denied(()))?;
        if manifest_only {
            return req.send(manifest);
        }
        req.send(&(manifest.len() as u32).to_le_bytes())?;
        req.send(manifest)?;
        while let Some(chunk) = fetch.chunk().map_err(denied)? {
            left = left.checked_sub(chunk.len()).ok_or_else(|| denied(()))?;
            req.send(&chunk)?;
        }
        if left != 0 {
            return Err(denied(()));
        }
        Ok(())
    }
}
