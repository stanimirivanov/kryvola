//! Private persistence boundary. PR24 must verify the exact approval and
//! attach all inputs in the same transaction before enabling an endpoint.
use crate::db::Database;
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
 ) STRICT;",
    )
}

// Supplied by trusted local authorization, never decoded from the request.
pub(crate) struct Principal<'a> {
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

    pub fn admit(&self, db: &mut Database, bytes: &[u8]) -> Result<String> {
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
