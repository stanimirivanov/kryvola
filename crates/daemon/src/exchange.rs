//! Coordinator side of one V1 worker connection. Grant state dies with the
//! exchange. Only a committed receipt is authoritative after connection loss.
use super::{Execution, receipt::ReceiptPolicy};
use crate::{
    db::Database,
    peer::{Grants, clock},
    store::Store,
};
use kryvola_protocol::runtime::CONTROL_BYTES;
use rusqlite::{Error, Result};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

fn denied<T>(_: T) -> Error {
    Error::InvalidQuery
}

struct Channel<'a> {
    stream: &'a UnixStream,
    until: Instant,
}
impl Channel<'_> {
    fn remaining(&self) -> Result<Duration> {
        self.until
            .checked_duration_since(Instant::now())
            .ok_or(Error::InvalidQuery)
    }
    fn read(&mut self, mut bytes: &mut [u8]) -> Result<()> {
        while !bytes.is_empty() {
            self.stream
                .set_read_timeout(Some(self.remaining()?))
                .map_err(denied)?;
            let n = self.stream.read(bytes).map_err(denied)?;
            if n == 0 {
                return Err(Error::InvalidQuery);
            }
            bytes = &mut bytes[n..];
        }
        Ok(())
    }
    fn expect(&mut self, expected: &[u8]) -> Result<()> {
        let mut bytes = vec![0; expected.len()];
        self.read(&mut bytes)?;
        (bytes == expected).then_some(()).ok_or(Error::InvalidQuery)
    }
    fn send(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            self.stream
                .set_write_timeout(Some(self.remaining()?))
                .map_err(denied)?;
            let n = self.stream.write(data).map_err(denied)?;
            if n == 0 {
                return Err(Error::InvalidQuery);
            }
            data = &data[n..];
        }
        Ok(())
    }
    fn frame(&mut self, data: &[u8]) -> Result<()> {
        if !(1..=CONTROL_BYTES).contains(&data.len()) {
            return Err(Error::InvalidQuery);
        }
        self.send(&(data.len() as u32).to_le_bytes())?;
        self.send(data)
    }
    fn receive(&mut self) -> Result<Vec<u8>> {
        let mut length = [0; 4];
        self.read(&mut length)?;
        let n = u32::from_le_bytes(length) as usize;
        if !(1..=CONTROL_BYTES).contains(&n) {
            return Err(Error::InvalidQuery);
        }
        let mut raw = vec![0; n];
        self.read(&mut raw)?;
        Ok(raw)
    }
}

fn hash(v: &Value) -> Result<[u8; 32]> {
    Ok(
        *blake3::Hash::from_hex(v.as_str().ok_or(Error::InvalidQuery)?)
            .map_err(denied)?
            .as_bytes(),
    )
}

impl Execution<'_> {
    fn task(&self, db: &mut Database, policy: &ReceiptPolicy<'_>) -> Result<Value> {
        let (raw, registration): (Vec<u8>, Vec<u8>) = db.write(|tx| {
            tx.query_row(
                "SELECT intent,registration FROM operations JOIN approvals
                USING(tenant,operation_id) WHERE tenant=?1 AND operation_id=?2",
                [self.op.tenant, self.op.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })?;
        let body: Value = serde_json::from_slice(&raw).map_err(denied)?;
        let (plan, approval) = policy.compute.verify(&body, &registration)?;
        let engine = &policy.engine;
        if engine.key == policy.compute.trust.key
            || engine.key == policy.release_key
            || policy.compute.trust.key == policy.release_key
            || policy.release_key.len() != 32
        {
            return Err(Error::InvalidQuery);
        }
        let mut claim = json!({
            "schema_version":"3","object_type":"receipt","assurance":"CONFIDENTIALITY_ONLY",
            "stage_id":body["operation"]["stage_id"], "attempt_epoch":self.physical.epoch.to_string(),
            "fence":self.physical.fence.to_string(),"execution_id":self.physical.execution,
            "capability_profile_digest":policy.capability,"evidence_journal_digests":[],
            "evidence_status":"NOT_REQUESTED","signer":engine.signer,
        });
        for k in [
            "tenant_scope",
            "logical_job_id",
            "operation_id",
            "workflow_epoch",
            "plan_digest",
            "policy_digest",
            "policy_epoch",
            "session_epoch",
        ] {
            claim[k] = approval[k].clone();
        }
        for k in [
            "key_context_digest",
            "engine_digest",
            "program_digest",
            "input_manifest_digests",
            "model_digest",
            "consent_digest",
            "evidence_policy_digest",
            "leakage_profile_digest",
        ] {
            claim[k] = plan[k].clone();
        }
        Ok(
            json!({"claim":claim,"evaluation_key_manifest_digest":body["evaluation_key_manifest_digest"],
            "upload":self.upload,"signer":engine.signer,"key_id":engine.key_id,"key_epoch":engine.key_epoch}),
        )
    }

    /// The caller supplies an independent execution-only seed and matching trust pin.
    /// Never supply an owner, release or persistent signing credential.
    pub(crate) fn exchange(
        &self,
        db: &mut Database,
        store: &Store,
        policy: &ReceiptPolicy<'_>,
        seed: &[u8; 32],
    ) -> Result<()> {
        let remaining = self
            .lease
            .expires
            .checked_sub(clock().ok_or(Error::InvalidQuery)?)
            .ok_or(Error::InvalidQuery)?;
        let mut channel = Channel {
            stream: self.peer.stream(),
            until: Instant::now() + Duration::from_millis(remaining),
        };
        channel.expect(b"WORKER_ISOLATED\n")?;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let signer = Ed25519KeyPair::from_seed_unchecked(seed).map_err(denied)?;
        if signer.public_key().as_ref() != policy.engine.key {
            return Err(Error::InvalidQuery);
        }
        let task = self.task(db, policy)?;
        let ids = [
            hash(&task["evaluation_key_manifest_digest"])?,
            hash(&task["claim"]["input_manifest_digests"][0])?,
        ];
        if ids[0] == ids[1] {
            return Err(Error::InvalidQuery);
        }
        let mut grants = Grants::default();
        let mut issue = |scope| {
            grants
                .issue(scope, self.lease.expires)
                .ok_or(Error::InvalidQuery)
        };
        let tokens = [
            issue(self.read_scope(ids[0]))?,
            issue(self.read_scope(ids[1]))?,
            issue(self.write_scope())?,
        ];
        channel.send(b"V1")?;
        for token in &tokens {
            channel.send(token)?;
        }
        channel.frame(&serde_json::to_vec(&task).map_err(denied)?)?;
        for (i, id) in ids.into_iter().enumerate() {
            channel.expect(&tokens[i])?;
            let mut input = self.read(db, store, &mut grants, &tokens[i], id)?;
            let manifest = kryvola_protocol::parse_manifest(&input.raw).map_err(denied)?;
            let size = manifest["serialized_bytes"]
                .as_str()
                .ok_or(Error::InvalidQuery)?
                .parse::<u32>()
                .map_err(denied)?;
            let kind = if i == 0 {
                "EVALUATION_KEY"
            } else {
                "CIPHERTEXT"
            };
            if manifest["artifact_kind"] != kind {
                return Err(Error::InvalidQuery);
            }
            let mut block = input.block(db)?;
            channel.frame(&input.raw)?;
            channel.send(&size.to_le_bytes())?;
            while !block.is_empty() {
                channel.send(&block)?;
                block = input.block(db)?;
            }
        }
        channel.expect(&tokens[2])?;
        db.write(|tx| self.check(tx, self.lease.expires))?
            .ok_or(Error::InvalidQuery)?;
        channel.send(seed)?;
        let raw = channel.receive()?;
        let wire = channel.receive()?;
        self.receive(db, store, &mut grants, &tokens[2], &raw)?;
        self.commit_receipt(db, store, policy, &wire)?;
        channel.send(blake3::hash(&wire).as_bytes())
    }
}
