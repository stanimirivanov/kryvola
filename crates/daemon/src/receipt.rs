//! Commit evidence for a physical execution. Selection is a separate decision.
use super::Execution;
use crate::{admission::ComputePolicy, db::Database, store::Store};
use kryvola_protocol::{Trust, verify_receipt};
use rusqlite::{Error, Result, params};
use serde_json::{Value, json};

/// Pinned by the daemon independently of the worker and its signed envelope.
pub(crate) struct ReceiptPolicy<'a> {
    pub engine: Trust<'a>,
    pub release_key: &'a [u8],
    pub capability: &'a str,
    pub compute: ComputePolicy<'a>,
}

fn parse(raw: &[u8]) -> Result<Value> {
    serde_json::from_slice(raw).map_err(|_| Error::InvalidQuery)
}

impl Execution<'_> {
    pub(crate) fn commit_receipt(
        &self,
        db: &mut Database,
        store: &Store,
        policy: &ReceiptPolicy<'_>,
        wire: &[u8],
    ) -> Result<String> {
        let engine = policy.engine.key;
        let owner = policy.compute.trust.key;
        if policy.release_key.len() != 32
            || engine == owner
            || engine == policy.release_key
            || owner == policy.release_key
        {
            return Err(Error::InvalidQuery);
        }
        let signed = verify_receipt(wire, self.op.tenant, &policy.engine)
            .map_err(|_| Error::InvalidQuery)?;
        let claim = parse(&signed.payload)?;
        let counter = |k: &str| claim[k].as_str().and_then(|v| v.parse::<u64>().ok());
        if parse(wire)?["output_upload_id"] != self.upload
            || claim["execution_id"] != self.physical.execution
            || claim["operation_id"] != self.op.id
            || counter("workflow_epoch") != Some(self.op.workflow)
            || counter("attempt_epoch") != Some(self.physical.epoch)
            || counter("fence") != Some(self.physical.fence)
            || claim["capability_profile_digest"] != policy.capability
            || claim["assurance"] != "CONFIDENTIALITY_ONLY"
            || claim["evidence_status"] != "NOT_REQUESTED"
            || claim["evidence_journal_digests"] != json!([])
        {
            return Err(Error::InvalidQuery);
        }
        db.write(|tx| {
            if self.check(tx, u64::MAX)?.is_none() {
                return Ok(None);
            }
            let (intent, registration, id, raw): (Vec<u8>, Vec<u8>, String, Vec<u8>) = tx
                .query_row(
                    "SELECT o.intent,a.registration,e.digest,e.manifest FROM executions e
                 JOIN operations o USING(tenant,operation_id)
                 JOIN approvals a USING(tenant,operation_id)
                 WHERE e.execution=?1 AND e.tenant=?2 AND e.operation_id=?3
                 AND e.digest IS NOT NULL AND e.manifest IS NOT NULL",
                    params![self.physical.execution, self.op.tenant, self.op.id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )?;
            let body = parse(&intent)?;
            let (plan, approval) = policy.compute.verify(&body, &registration)?;
            let output = kryvola_protocol::parse_manifest(&raw).map_err(|_| Error::InvalidQuery)?;
            if claim["stage_id"] != body["operation"]["stage_id"]
                || [
                    "logical_job_id",
                    "plan_digest",
                    "policy_digest",
                    "policy_epoch",
                    "session_epoch",
                ]
                .iter()
                .any(|k| claim[*k] != approval[*k])
                || [
                    "key_context_digest",
                    "engine_digest",
                    "program_digest",
                    "input_manifest_digests",
                    "model_digest",
                    "consent_digest",
                    "evidence_policy_digest",
                    "leakage_profile_digest",
                ]
                .iter()
                .any(|k| claim[*k] != plan[*k])
                || claim["output_manifest_digests"] != json!([id])
                || output["producer_identity"] != policy.engine.signer
                || output["artifact_kind"] != "CIPHERTEXT"
                || output["shape"] != plan["output_shape"]
                || [
                    "tenant_scope",
                    "key_context_digest",
                    "parameters",
                    "precision",
                    "arithmetic",
                ]
                .iter()
                .any(|k| output[*k] != plan[*k])
            {
                return Err(Error::InvalidQuery);
            }
            // Exclude reclamation while rechecking the durable bytes and committing.
            store.recover(&id, &raw).map_err(|_| Error::InvalidQuery)?;
            if self.check(tx, u64::MAX)?.is_none() {
                return Ok(None);
            }
            let binding = params![self.physical.execution, signed.digest, wire];
            tx.execute(
                "INSERT INTO receipts(execution,digest,wire) VALUES(?1,?2,?3)
                ON CONFLICT(execution) DO NOTHING",
                binding,
            )?;
            tx.query_row(
                "SELECT digest FROM receipts WHERE execution=?1 AND digest=?2 AND wire=?3",
                binding,
                |r| r.get(0),
            )
        })?
        .ok_or(Error::InvalidQuery)
    }
}
