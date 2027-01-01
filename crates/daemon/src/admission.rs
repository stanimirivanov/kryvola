//! Only verified admission can create work outside test fixtures.
use crate::{db::Database, store::Store};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rusqlite::{Error, Result, Transaction, params};
use serde_json::Value;

pub(crate) fn initialize(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "
 CREATE TABLE IF NOT EXISTS contexts(
 tenant TEXT NOT NULL, context_id TEXT NOT NULL, version TEXT NOT NULL,
 principal TEXT NOT NULL, reference TEXT NOT NULL, canonical BLOB NOT NULL,
 PRIMARY KEY(tenant,context_id,version), UNIQUE(tenant,principal,reference)
 ) STRICT;
 CREATE TABLE IF NOT EXISTS operations(
 tenant TEXT NOT NULL, operation_id TEXT NOT NULL, request_key TEXT NOT NULL,
 principal TEXT NOT NULL, reference TEXT NOT NULL, approval_digest TEXT NOT NULL,
 intent BLOB NOT NULL, PRIMARY KEY(tenant,operation_id), UNIQUE(tenant,request_key),
 FOREIGN KEY(tenant,principal,reference) REFERENCES contexts(tenant,principal,reference)
 ) STRICT;
 CREATE TABLE IF NOT EXISTS pending(
 tenant TEXT NOT NULL, operation_id TEXT NOT NULL,
 PRIMARY KEY(tenant,operation_id), FOREIGN KEY(tenant,operation_id) REFERENCES operations
 ) STRICT;
 CREATE TABLE IF NOT EXISTS approvals(
 tenant TEXT NOT NULL, operation_id TEXT NOT NULL, registration BLOB NOT NULL,
 PRIMARY KEY(tenant,operation_id), FOREIGN KEY(tenant,operation_id) REFERENCES operations
 ) STRICT;
 CREATE TABLE IF NOT EXISTS pins(
 tenant TEXT NOT NULL, operation_id TEXT NOT NULL, digest TEXT NOT NULL REFERENCES inputs(digest),
 kind TEXT NOT NULL, expires TEXT NOT NULL,
 PRIMARY KEY(tenant,operation_id,digest,kind), FOREIGN KEY(tenant,operation_id) REFERENCES operations
 ) STRICT;",
    )
}

// Supplied by trusted local authorization, never decoded from the request.
pub struct Principal<'a> {
    pub tenant: &'a str,
    pub identity: &'a str,
}
fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().ok_or(Error::InvalidQuery)
}
impl Principal<'_> {
    pub fn register(&self, db: &mut Database, bytes: &[u8]) -> Result<()> {
        let (reference, raw, context) =
            kryvola_protocol::key_context(bytes).map_err(|_| Error::InvalidQuery)?;
        if context["tenant_scope"] != self.tenant || context["owner_identity"] != self.identity {
            return Err(Error::InvalidQuery);
        }
        let id = field(&reference, "key_context_id")?;
        let version = field(&reference, "immutable_version")?;
        let key = reference.to_string();
        db.write(|tx| {
            tx.execute(
                "INSERT INTO contexts VALUES (?1,?2,?3,?4,?5,?6) ON CONFLICT DO NOTHING",
                params![self.tenant, id, version, self.identity, key, raw],
            )?;
            tx.query_row(
                "SELECT 1 FROM contexts WHERE tenant=?1 AND principal=?2
                 AND reference=?3 AND canonical=?4",
                params![self.tenant, self.identity, key, raw],
                |_| Ok(()),
            )
        })
    }

    #[cfg(test)]
    pub(crate) fn admit(&self, db: &mut Database, bytes: &[u8]) -> Result<String> {
        self.record(db, bytes, |_, _, _| Ok(()))
    }

    fn record(
        &self,
        db: &mut Database,
        bytes: &[u8],
        attach: impl FnOnce(&Transaction<'_>, &Value, bool) -> Result<()>,
    ) -> Result<String> {
        let body = kryvola_protocol::admission_intent(bytes).map_err(|_| Error::InvalidQuery)?;
        let op = &body["operation"];
        let disclosure = &op["disclosure_identity"];
        if [op, &op["key_context_ref"], &op["plan_ref"], disclosure]
            .iter()
            .any(|v| v["tenant_scope"] != self.tenant)
            || disclosure["logical_job_id"] != op["logical_job_id"]
            || disclosure["output_stage"] != op["stage_id"]
        {
            return Err(Error::InvalidQuery);
        }
        let mut inputs =
            std::collections::HashSet::from([field(&body, "evaluation_key_manifest_digest")?]);
        for digest in body["input_manifest_digests"]
            .as_array()
            .ok_or(Error::InvalidQuery)?
        {
            if !inputs.insert(digest.as_str().ok_or(Error::InvalidQuery)?) {
                return Err(Error::InvalidQuery);
            }
        }
        let id = field(op, "operation_id")?;
        let key = field(op, "idempotency_key")?;
        let approval = field(&body, "approval_digest")?;
        let reference = op["key_context_ref"].to_string();
        db.write(|tx| {
            let inserted = tx.execute(
                "INSERT INTO operations VALUES (?1,?2,?3,?4,?5,?6,?7) ON CONFLICT DO NOTHING",
                params![
                    self.tenant,
                    id,
                    key,
                    self.identity,
                    reference,
                    approval,
                    bytes
                ],
            )?;
            if inserted == 1 {
                tx.execute("INSERT INTO pending VALUES (?1,?2)", [self.tenant, id])?;
            }
            attach(tx, &body, inserted == 1)?;
            // Never recreate consumed work on an identical retry.
            tx.query_row(
                "SELECT operation_id FROM operations WHERE tenant=?1 AND operation_id=?2
                 AND request_key=?3 AND principal=?4 AND approval_digest=?5 AND intent=?6",
                params![self.tenant, id, key, self.identity, approval, bytes],
                |row| row.get(0),
            )
        })
    }
}

#[cfg(test)]
#[path = "../tests/admission/mod.rs"]
pub(crate) mod tests;

/// Configured by the daemon, never inferred from registration bytes.
pub struct ComputePolicy<'a> {
    pub trust: kryvola_protocol::Trust<'a>,
    pub policy_digest: &'a str,
    pub policy_epoch: &'a str,
    pub session_epoch: &'a str,
    pub engine_digest: &'a str,
}

fn decode(reg: &Value, name: &str) -> Result<Vec<u8>> {
    B64.decode(field(reg, name)?)
        .map_err(|_| Error::InvalidQuery)
}
fn parse(bytes: &[u8]) -> Result<Value> {
    serde_json::from_slice(bytes).map_err(|_| Error::InvalidQuery)
}
fn digest(domain: &[u8], bytes: &[u8]) -> String {
    blake3::Hasher::new()
        .update(domain)
        .update(bytes)
        .finalize()
        .to_hex()
        .to_string()
}
fn time(v: &Value, name: &str) -> Result<u64> {
    field(v, name)?.parse().map_err(|_| Error::InvalidQuery)
}

impl ComputePolicy<'_> {
    pub(crate) fn verify(&self, body: &Value, wire: &[u8]) -> Result<(Value, Value)> {
        let op = &body["operation"];
        let signed =
            kryvola_protocol::verify_approval(wire, field(op, "tenant_scope")?, self.trust.key)
                .map_err(|_| Error::InvalidQuery)?;
        let approval = parse(&signed.payload)?;
        let reg = parse(wire)?;
        let header = parse(&decode(&reg, "signature_base64url")?)?;
        let raw = decode(&reg, "plan_base64url")?;
        let plan = parse(&raw)?;
        kryvola_plan::verify_fixed(&plan).map_err(|_| Error::InvalidQuery)?;
        let consent = decode(&reg, "consent_base64url")?;
        let expected = parse(include_bytes!(
            "../../../spec/generated/fixtures/fhe-q1-consent.json"
        ))?;
        if header["signer"] != self.trust.signer
            || header["key_id"] != self.trust.key_id
            || header["key_epoch"] != self.trust.key_epoch
            || approval["policy_digest"] != self.policy_digest
            || approval["policy_epoch"] != self.policy_epoch
            || approval["session_epoch"] != self.session_epoch
            || plan["engine_digest"] != self.engine_digest
            || approval["purpose"] != "COMPUTE"
            || approval["subject_kind"] != "plan"
            || approval["subject_digest"] != approval["plan_digest"]
            || approval["plan_digest"] != digest(b"kryvola/plan/v2\0", &raw)
            || serde_json::to_vec(&plan).map_err(|_| Error::InvalidQuery)? != raw
            || serde_json::to_vec(&expected).map_err(|_| Error::InvalidQuery)? != consent
            || plan["consent_digest"] != digest(b"kryvola/blob/v1\0", &consent)
            || reg["plan_ref"] != op["plan_ref"]
            || body["approval_digest"] != signed.digest
            || plan["key_context_digest"] != op["key_context_ref"]["key_context_digest"]
            || plan["input_manifest_digests"] != body["input_manifest_digests"]
            || [
                "tenant_scope",
                "key_context_digest",
                "model_digest",
                "program_digest",
                "consent_digest",
                "evidence_policy_digest",
            ]
            .iter()
            .any(|k| plan[k] != approval[k])
            || [
                "tenant_scope",
                "logical_job_id",
                "operation_id",
                "workflow_epoch",
                "policy_digest",
            ]
            .iter()
            .any(|k| op[k] != approval[k])
            || ["recipient", "output_stage", "disclosure_index"]
                .iter()
                .any(|k| op["disclosure_identity"][k] != approval[k])
        {
            return Err(Error::InvalidQuery);
        }
        Ok((plan, approval))
    }
}

impl Principal<'_> {
    pub fn admit_verified(
        &self,
        db: &mut Database,
        store: &Store,
        policy: &ComputePolicy<'_>,
        bytes: &[u8],
        registration: &[u8],
        clock: impl FnOnce() -> Option<u64>,
    ) -> Result<String> {
        self.record(db, bytes, |tx, body, created| {
            let (plan, approval) = policy.verify(body, registration)?;
            let op = &body["operation"];
            let id = field(op, "operation_id")?;
            let reference = op["key_context_ref"].to_string();
            let context = parse(&tx.query_row::<Vec<u8>, _, _>(
                "SELECT canonical FROM contexts WHERE tenant=?1 AND principal=?2 AND reference=?3",
                params![self.tenant, self.identity, reference],
                |r| r.get(0),
            )?)?;
            if context["parameters"] != plan["parameters"]
                || context["security_profile"] != plan["security_profile"]
            {
                return Err(Error::InvalidQuery);
            }
            for (kind, key) in [
                (
                    "EVALUATION_KEY",
                    field(body, "evaluation_key_manifest_digest")?,
                ),
                (
                    "CIPHERTEXT",
                    body["input_manifest_digests"][0]
                        .as_str()
                        .ok_or(Error::InvalidQuery)?,
                ),
            ] {
                let raw: Vec<u8> = tx.query_row(
                    "SELECT manifest FROM inputs WHERE tenant=?1 AND principal=?2
                 AND reference=?3 AND digest=?4 AND ready=1",
                    params![self.tenant, self.identity, reference, key],
                    |r| r.get(0),
                )?;
                let m = parse(&raw)?;
                if m["artifact_kind"] != kind
                    || m["key_context_digest"] != plan["key_context_digest"]
                    || m["parameters"] != plan["parameters"]
                    || m["tenant_scope"] != self.tenant
                    || m["producer_identity"] != self.identity
                    || m["native_codec_version"] != context["native_codec_version"]
                    || (kind == "EVALUATION_KEY"
                        && m["full_blob_digest"] != context["evaluation_key_blob_digest"])
                    || (kind == "CIPHERTEXT"
                        && (m["shape"] != plan["input_shape"]
                            || m["precision"] != plan["precision"]
                            || m["arithmetic"] != plan["arithmetic"]))
                {
                    return Err(Error::InvalidQuery);
                }
                store.recover(key, &raw).map_err(|_| Error::InvalidQuery)?;
                if created {
                    tx.execute(
                        "INSERT INTO pins VALUES(?1,?2,?3,'workflow',?4)",
                        params![self.tenant, id, key, field(op, "deadline_unix_ms")?],
                    )?;
                }
            }
            if created {
                tx.execute(
                    "INSERT INTO approvals VALUES(?1,?2,?3)",
                    params![self.tenant, id, registration],
                )?;
            } else {
                tx.query_row(
 "SELECT 1 FROM approvals WHERE tenant=?1 AND operation_id=?2 AND registration=?3",
 params![self.tenant,id,registration],|_|Ok(()))?;
            }
            let now = clock().ok_or(Error::InvalidQuery)?;
            let valid = time(&approval, "valid_from_unix_ms")?..time(&approval, "expires_unix_ms")?;
            if now >= time(op, "deadline_unix_ms")? || !valid.contains(&now) {
                return Err(Error::InvalidQuery);
            }
            Ok(())
        })
    }
}
