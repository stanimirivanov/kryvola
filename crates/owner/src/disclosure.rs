//! Exact owner-local approval. Signer trust comes only from the private store.
use kryvola_owner_agent::{
    Store,
    approval::{self, CONTROL, Policy},
};
use serde_json::{Value, json};
use std::{
    io::{self, Read, Write},
    path::Path,
};
type Result<T> = std::result::Result<T, &'static str>;
const DENY: &str = "OWNER_APPROVAL_FORMAT";

fn control(input: impl Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input
        .take(CONTROL as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| DENY)?;
    if bytes.is_empty() || bytes.len() > CONTROL {
        return Err(DENY);
    }
    Ok(bytes)
}

fn exact_request(policy: &Policy, input: &[u8]) -> Result<Vec<u8>> {
    let request: Value = serde_json::from_slice(input).map_err(|_| DENY)?;
    if serde_json::to_vec(&request).map_err(|_| DENY)? != input {
        return Err(DENY);
    }
    let operation = &request["operation"];
    let identity = &operation["disclosure_identity"];
    let approval = policy.approval();
    let schema: Value = serde_json::from_str(include_str!(
        "../../../spec/generated/control/Operation.schema.json"
    ))
    .map_err(|_| DENY)?;
    if !jsonschema::validator_for(&schema)
        .map_err(|_| DENY)?
        .is_valid(operation)
        || request.as_object().is_none_or(|o| o.len() != 3)
        || operation["key_context_ref"]["key_context_digest"] != approval["key_context_digest"]
        || operation["stage_id"] != approval["output_stage"]
        || ["key_context_ref", "plan_ref"]
            .iter()
            .any(|k| operation[*k]["tenant_scope"] != approval["tenant_scope"])
        || operation["deadline_unix_ms"] != approval["expires_unix_ms"]
        || request["plan"] != *policy.plan()
        || request["purpose"] != approval["purpose"]
        || operation["plan_ref"]["plan_digest"] != approval["plan_digest"]
        || [
            "tenant_scope",
            "logical_job_id",
            "operation_id",
            "workflow_epoch",
            "policy_digest",
        ]
        .iter()
        .any(|k| operation[*k] != approval[*k])
        || [
            "tenant_scope",
            "logical_job_id",
            "recipient",
            "output_stage",
            "disclosure_index",
        ]
        .iter()
        .any(|k| identity[*k] != approval[*k])
    {
        return Err("OWNER_APPROVAL_POLICY");
    }
    serde_json::to_vec(&json!({"approval":approval,"assurance":"CONFIDENTIALITY_ONLY"}))
        .map_err(|_| DENY)
}

pub fn approval_command(action: &str, root: &Path, slot: &str) -> Result<()> {
    let store = Store::open(root)?;
    let policy = Policy::load(&store, slot)?;
    if action == "revoke-approval" {
        return policy.revoke(&store);
    }
    kryvola_plan::verify_fixed(policy.plan())?;
    let data = control(io::stdin().lock())?;
    if action == "verify-approval" {
        return policy.verify(&store, &data, approval::now_unix_ms()?);
    }
    let signed = approval::local_sign(&policy, &store, slot, &exact_request(&policy, &data)?)?;
    policy.verify(&store, &signed, approval::now_unix_ms()?)?;
    io::stdout()
        .write_all(&signed)
        .map_err(|_| "OWNER_APPROVAL_OUTPUT")
}
