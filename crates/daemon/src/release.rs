//! Trusted coordinator. Only a committed decision can leave the registry.
#[path = "read.rs"]
pub(crate) mod read;
use super::{Operation, selection::Selected};
use crate::{admission::ComputePolicy, db::Database};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use kryvola_protocol::{
    Trust, release_preimage, verify_receipt, verify_release, verify_release_approval,
};
use rusqlite::{Error, Result, Transaction, params};
use serde_json::{Value, json};

pub(crate) struct ReleasePolicy<'a> {
    pub compute: ComputePolicy<'a>,
    pub engine: Trust<'a>,
    pub release: Trust<'a>,
    pub capability: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Decision {
    pub id: String,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

fn parse(raw: &[u8]) -> Result<Value> {
    serde_json::from_slice(raw).map_err(|_| Error::InvalidQuery)
}
fn bytes(value: &Value) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| Error::InvalidQuery)
}
fn current(value: &Value, now: u64) -> Result<()> {
    let time = |k: &str| {
        value[k]
            .as_str()
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or(Error::InvalidQuery)
    };
    if !(time("valid_from_unix_ms")?..time("expires_unix_ms")?).contains(&now) {
        return Err(Error::InvalidQuery);
    }
    Ok(())
}

impl ReleasePolicy<'_> {
    pub(crate) fn revoke(db: &mut Database, id: &str) -> Result<()> {
        if blake3::Hash::from_hex(id).is_err() || id != id.to_ascii_lowercase() {
            return Err(Error::InvalidQuery);
        }
        db.write(|tx| {
            tx.execute(
                "INSERT INTO revoked VALUES(?1) ON CONFLICT DO NOTHING",
                [id],
            )?;
            Ok(())
        })
    }

    pub(crate) fn authorize(
        &self,
        tx: &Transaction<'_>,
        op: &Operation<'_>,
        target: &Selected,
        wire: &[u8],
    ) -> Result<Value> {
        if op.blocked(tx)?
            || op.selected(tx)?.as_ref() != Some(target)
            || self.engine.key == self.compute.trust.key
            || self.release.key == self.engine.key
            || self.release.key == self.compute.trust.key
        {
            return Err(Error::InvalidQuery);
        }
        let signed =
            verify_release_approval(wire, &self.compute.trust).map_err(|_| Error::InvalidQuery)?;
        let approval = parse(&signed.payload)?;
        let (body, reg, receipt): (Vec<u8>, Vec<u8>, Vec<u8>) = tx.query_row(
            "SELECT o.intent,a.registration,r.wire FROM operations o
             JOIN approvals a USING(tenant,operation_id)
             JOIN executions e USING(tenant,operation_id)
             JOIN receipts r USING(execution)
             JOIN attempts t ON t.execution=e.parent
             WHERE o.tenant=?1 AND o.operation_id=?2 AND e.execution=?3
             AND e.upload=?4 AND e.digest=?5 AND r.digest=?6
             AND CAST(t.epoch AS TEXT)=json_extract(CAST(r.wire AS TEXT),'$.attempt.attempt_epoch')
             AND CAST(t.fence AS TEXT)=json_extract(CAST(r.wire AS TEXT),'$.attempt.fence')
             AND NOT EXISTS(SELECT 1 FROM revoked WHERE approval IN (?7,o.approval_digest))",
            params![
                op.tenant,
                op.id,
                target.execution,
                target.upload,
                target.digest,
                target.receipt,
                signed.digest
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let body = parse(&body)?;
        let (plan, mut expected) = self.compute.verify(&body, &reg)?;
        let consent = parse(include_bytes!(
            "../../../spec/generated/fixtures/fhe-q1-consent.json"
        ))?;
        expected["purpose"] = json!("RELEASE");
        expected["valid_from_unix_ms"] = approval["valid_from_unix_ms"].clone();
        expected["expires_unix_ms"] = body["operation"]["deadline_unix_ms"].clone();
        if approval != expected || consent["allow_unverified_release"] != true {
            return Err(Error::InvalidQuery);
        }
        let verified =
            verify_receipt(&receipt, op.tenant, &self.engine).map_err(|_| Error::InvalidQuery)?;
        let claim = parse(&verified.payload)?;
        if verified.digest != target.receipt
            || parse(&receipt)?["output_upload_id"] != target.upload
            || claim["execution_id"] != target.execution
            || claim["output_manifest_digests"] != json!([target.digest])
            || claim["stage_id"] != approval["output_stage"]
            || claim["capability_profile_digest"] != self.capability
            || claim["assurance"] != "CONFIDENTIALITY_ONLY"
            || claim["evidence_status"] != "NOT_REQUESTED"
            || claim["evidence_journal_digests"] != json!([])
            || [
                "input_manifest_digests",
                "leakage_profile_digest",
                "engine_digest",
            ]
            .iter()
            .any(|k| claim[*k] != plan[*k])
        {
            return Err(Error::InvalidQuery);
        }
        let mut decision = json!({"schema_version":"3","object_type":"release-authorization",
            "output_manifest_digest":target.digest,"receipt_digest":target.receipt,
            "approval_digest":signed.digest,"assurance":"CONFIDENTIALITY_ONLY"});
        for k in [
            "tenant_scope",
            "logical_job_id",
            "operation_id",
            "workflow_epoch",
            "session_epoch",
            "plan_digest",
            "model_digest",
            "key_context_digest",
            "program_digest",
            "policy_digest",
            "policy_epoch",
            "consent_digest",
            "evidence_policy_digest",
        ] {
            if claim[k] != approval[k] {
                return Err(Error::InvalidQuery);
            }
            decision[k] = approval[k].clone();
        }
        for k in [
            "recipient",
            "output_stage",
            "disclosure_index",
            "valid_from_unix_ms",
            "expires_unix_ms",
        ] {
            decision[k] = approval[k].clone();
        }
        for k in ["attempt_epoch", "fence", "execution_id"] {
            decision[k] = claim[k].clone();
        }
        Ok(decision)
    }

    pub(crate) fn commit(
        &self,
        db: &mut Database,
        op: &Operation<'_>,
        target: &Selected,
        approval: &[u8],
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
        clock: impl Fn() -> Option<u64>,
    ) -> Result<Decision> {
        db.write(|tx| {
            let decision = self.authorize(tx, op, target, approval)?;
            current(&decision, clock().ok_or(Error::InvalidQuery)?)?;
            let payload = bytes(&decision)?;
            let digest = blake3::Hasher::new()
                .update(b"kryvola/release-authorization/v3\0")
                .update(&payload)
                .finalize();
            let mut header = json!({
                "schema_version":"3","algorithm":"Ed25519",
                "payload_kind":"release-authorization","payload_digest":digest.to_hex().as_str(),
                "signer":self.release.signer,"key_id":self.release.key_id,
                "key_epoch":self.release.key_epoch
            });
            let message =
                release_preimage(&payload, &bytes(&header)?).map_err(|_| Error::InvalidQuery)?;
            header["signature"] = json!(B64.encode(sign(&message)?));
            let signature = bytes(&header)?;
            let id = verify_release(&payload, &signature, op.tenant, &self.release)
                .map_err(|_| Error::InvalidQuery)?
                .disclosure_id;
            let fields = params![id, target.execution, approval, payload, signature];
            tx.execute(
                "INSERT INTO disclosures(id,execution,approval,payload,signature)
                VALUES(?1,?2,?3,?4,?5) ON CONFLICT DO NOTHING",
                fields,
            )?;
            tx.query_row(
                "SELECT 1 FROM disclosures WHERE id=?1 AND execution=?2
                AND approval=?3 AND payload=?4 AND signature=?5",
                fields,
                |_| Ok(()),
            )?;
            current(&decision, clock().ok_or(Error::InvalidQuery)?)?;
            Ok(Decision {
                id,
                payload,
                signature,
            })
        })
    }
}
