use super::{
    Error, Representation, SIGNATURE, Signer, canonical, commitment, decode, number, parse,
    preimage, schema, verify_signed,
};
use serde_json::{Value, json};
use std::sync::LazyLock;

static RECEIPT: LazyLock<jsonschema::Validator> = LazyLock::new(|| {
    schema(include_str!(
        "../../../spec/generated/canonical/v3/receipt.schema.json"
    ))
});
static PERSIST: LazyLock<jsonschema::Validator> = LazyLock::new(|| {
    schema(include_str!(
        "../../../spec/generated/runtime/PersistExecutionReceiptRequest.schema.json"
    ))
});
static RELEASE: LazyLock<jsonschema::Validator> = LazyLock::new(|| {
    schema(include_str!(
        "../../../spec/generated/canonical/v3/release-authorization.schema.json"
    ))
});
static HEADER: LazyLock<jsonschema::Validator> = LazyLock::new(|| {
    let mut schema: Value = serde_json::from_str(SIGNATURE).expect("signature schema");
    schema["properties"]
        .as_object_mut()
        .unwrap()
        .remove("signature");
    schema["required"]
        .as_array_mut()
        .unwrap()
        .retain(|field| field != "signature");
    jsonschema::validator_for(&schema).expect("signature header")
});

/// Selected by the caller independently of the untrusted envelope.
pub struct Trust<'a> {
    pub key: &'a [u8],
    pub signer: &'a str,
    pub key_id: &'a str,
    pub key_epoch: &'a str,
}

pub struct Release {
    pub signed: Representation,
    pub disclosure_id: String,
}

/// Check the canonical projection of PersistExecutionReceiptRequest.
/// Registry fence currency and upload ownership remain external decisions.
pub fn verify_receipt(
    wire: &[u8],
    tenant: &str,
    trust: &Trust<'_>,
) -> Result<Representation, Error> {
    if wire.len() > crate::runtime::CONTROL_BYTES {
        return Err(Error::Format);
    }
    let request = parse(wire, &PERSIST)?;
    let payload = decode(&request["receipt_base64url"])?;
    let receipt = parse(&payload, &RECEIPT)?;
    if number(&receipt["completed_unix_ms"])? < number(&receipt["started_unix_ms"])? {
        return Err(Error::Format);
    }
    if receipt["signer"] != trust.signer
        || receipt["tenant_scope"] != tenant
        || receipt["execution_id"] != request["execution_id"]
        || [
            "tenant_scope",
            "operation_id",
            "workflow_epoch",
            "attempt_epoch",
            "fence",
        ]
        .iter()
        .any(|k| receipt[*k] != request["attempt"][*k])
    {
        return Err(Error::Scope);
    }
    verify_signed(
        "receipt",
        payload,
        &decode(&request["signature_base64url"])?,
        Signer::Pinned(trust),
    )
}

const KIND: &str = "release-authorization";

fn authorization(payload: &[u8]) -> Result<Value, Error> {
    if payload.len() > 1 << 20 {
        return Err(Error::Format);
    }
    let v = parse(payload, &RELEASE)?;
    if number(&v["valid_from_unix_ms"])? >= number(&v["expires_unix_ms"])? {
        return Err(Error::Format);
    }
    Ok(v)
}

/// Bind the exact unsigned header before passing the bytes to a signer.
pub fn release_preimage(payload: &[u8], metadata: &[u8]) -> Result<Vec<u8>, Error> {
    authorization(payload)?;
    if metadata.len() > 2048 {
        return Err(Error::Format);
    }
    let header = parse(metadata, &HEADER)?;
    if header["payload_kind"] != KIND {
        return Err(Error::Format);
    }
    if header["payload_digest"] != commitment(KIND, payload) {
        return Err(Error::Digest);
    }
    preimage(KIND, &header, payload)
}

/// Verify the canonical payload and detached envelope. Current policy, time,
/// recipient and selected receipt must still be checked before disclosure.
pub fn verify_release(
    payload: &[u8],
    envelope: &[u8],
    tenant: &str,
    trust: &Trust<'_>,
) -> Result<Release, Error> {
    let v = authorization(payload)?;
    if v["tenant_scope"] != tenant {
        return Err(Error::Scope);
    }
    let signed = verify_signed(KIND, payload.to_vec(), envelope, Signer::Pinned(trust))?;
    // The v1 identity remains stable across attempts and coordinator restarts.
    let identity = json!({
        "schema_version":"1",
        "tenant_scope":v["tenant_scope"],
        "logical_job_id":v["logical_job_id"],
        "output_stage":v["output_stage"],
        "recipient":v["recipient"],
        "disclosure_index":v["disclosure_index"]
    });
    let disclosure_id = commitment("disclosure-identity", &canonical(&identity)?);
    Ok(Release {
        signed,
        disclosure_id,
    })
}

/// Detached owner-agent approval. The registry checks the exact operation,
/// recipient, current validity, policy and revocation under its writer lock.
pub fn verify_release_approval(wire: &[u8], trust: &Trust<'_>) -> Result<Representation, Error> {
    if wire.len() > crate::runtime::CONTROL_BYTES {
        return Err(Error::Format);
    }
    let doc: Value = serde_json::from_slice(wire).map_err(|_| Error::Format)?;
    let approval = &doc["approval"];
    if canonical(&doc)? != wire
        || doc.as_object().is_none_or(|o| o.len() != 3)
        || doc["assurance"] != "CONFIDENTIALITY_ONLY"
        || approval["purpose"] != "RELEASE"
        || !super::APPROVAL_SCHEMA.is_valid(approval)
        || number(&approval["valid_from_unix_ms"])? >= number(&approval["expires_unix_ms"])?
    {
        return Err(Error::Format);
    }
    verify_signed(
        "approval",
        canonical(approval)?,
        &canonical(&doc["envelope"])?,
        Signer::Pinned(trust),
    )
}

/// Sign only canonical v3 execution receipts and return the validated persist request.
/// The registry still checks authorization, fence and actual stored output.
pub fn sign_receipt(
    receipt: &Value,
    upload: &str,
    key: &ring::signature::Ed25519KeyPair,
    trust: &Trust<'_>,
) -> Result<Vec<u8>, Error> {
    use crate::{B64, string};
    use base64::Engine;
    use ring::signature::KeyPair;

    if !RECEIPT.is_valid(receipt)
        || number(&receipt["completed_unix_ms"])? < number(&receipt["started_unix_ms"])?
        || key.public_key().as_ref() != trust.key
        || receipt["signer"] != trust.signer
    {
        return Err(Error::Scope);
    }
    let payload = canonical(receipt)?;
    let mut header = json!({
        "schema_version":"3","algorithm":"Ed25519","payload_kind":"receipt",
        "payload_digest":commitment("receipt",&payload),"signer":trust.signer,
        "key_id":trust.key_id,"key_epoch":trust.key_epoch
    });
    let signature = key.sign(&preimage("receipt", &header, &payload)?);
    header["signature"] = json!(B64.encode(signature.as_ref()));
    let mut attempt = json!({"schema_version":"1"});
    for field in [
        "tenant_scope",
        "operation_id",
        "workflow_epoch",
        "attempt_epoch",
        "fence",
    ] {
        attempt[field] = receipt[field].clone();
    }
    let wire = canonical(&json!({
        "schema_version":"1","attempt":attempt,"execution_id":receipt["execution_id"],
        "output_upload_id":upload,"receipt_base64url":B64.encode(payload),
        "signature_base64url":B64.encode(canonical(&header)?)
    }))?;
    verify_receipt(&wire, string(&receipt["tenant_scope"])?, trust)?;
    Ok(wire)
}
