//! Frozen v3 signed representations. Signature validity alone grants no authority.
mod release;
pub mod runtime;
pub use release::{
    Release, Trust, release_preimage, sign_receipt, verify_receipt, verify_release,
    verify_release_approval,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde_json::Value;
use std::sync::LazyLock;

pub const APPROVAL: &str =
    include_str!("../../../spec/generated/canonical/v3/approval.schema.json");
pub const SIGNATURE: &str =
    include_str!("../../../spec/generated/canonical/v3/signature.schema.json");
pub const REGISTER: &str =
    include_str!("../../../spec/generated/runtime/RegisterComputeApprovalRequest.schema.json");

fn schema(source: &str) -> jsonschema::Validator {
    jsonschema::validator_for(&serde_json::from_str(source).expect("embedded schema"))
        .expect("valid contract")
}

static APPROVAL_SCHEMA: LazyLock<jsonschema::Validator> = LazyLock::new(|| schema(APPROVAL));
static SIGNATURE_SCHEMA: LazyLock<jsonschema::Validator> = LazyLock::new(|| schema(SIGNATURE));
static REGISTER_SCHEMA: LazyLock<jsonschema::Validator> = LazyLock::new(|| schema(REGISTER));

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Format,
    Scope,
    Digest,
    Signature,
}

pub struct Representation {
    pub payload: Vec<u8>,
    pub preimage: Vec<u8>,
    pub digest: String,
}

fn canonical(value: &Value) -> Result<Vec<u8>, Error> {
    let mut sorted = value.clone();
    sorted.sort_all_objects();
    serde_json::to_vec(&sorted).map_err(|_| Error::Format)
}

fn parse(bytes: &[u8], validator: &jsonschema::Validator) -> Result<Value, Error> {
    let value = serde_json::from_slice(bytes).map_err(|_| Error::Format)?;
    if !validator.is_valid(&value) || canonical(&value)? != bytes {
        return Err(Error::Format);
    }
    Ok(value)
}

fn string(value: &Value) -> Result<&str, Error> {
    value.as_str().ok_or(Error::Format)
}

fn decode(value: &Value) -> Result<Vec<u8>, Error> {
    B64.decode(string(value)?).map_err(|_| Error::Format)
}

fn number(value: &Value) -> Result<u64, Error> {
    string(value)?.parse().map_err(|_| Error::Format)
}

/// Verify only the signed approval in a canonicalized registration projection.
/// The caller supplies the expected tenant and trusted signer key. Plan, consent,
/// key policy, current time and purpose still require independent admission.
pub fn verify_approval(wire: &[u8], tenant: &str, key: &[u8]) -> Result<Representation, Error> {
    if wire.len() > crate::runtime::CONTROL_BYTES {
        return Err(Error::Format);
    }
    let request = parse(wire, &REGISTER_SCHEMA)?;
    let payload = decode(&request["approval_base64url"])?;
    let approval = parse(&payload, &APPROVAL_SCHEMA)?;
    if number(&approval["valid_from_unix_ms"])? >= number(&approval["expires_unix_ms"])? {
        return Err(Error::Format);
    }
    if approval["tenant_scope"] != tenant
        || request["plan_ref"]["tenant_scope"] != tenant
        || request["plan_ref"]["plan_digest"] != approval["plan_digest"]
    {
        return Err(Error::Scope);
    }
    let envelope = decode(&request["signature_base64url"])?;
    verify_signed(
        "approval",
        payload,
        &envelope,
        Signer::Approval {
            key,
            digest: &request["approval_digest"],
        },
    )
}

fn commitment(kind: &str, payload: &[u8]) -> String {
    blake3::Hasher::new()
        .update(format!("kryvola/{kind}/v3\0").as_bytes())
        .update(payload)
        .finalize()
        .to_hex()
        .to_string()
}

fn preimage(kind: &str, header: &Value, payload: &[u8]) -> Result<Vec<u8>, Error> {
    let mut message = format!("kryvola/signature/{kind}/v3\0").into_bytes();
    for bytes in [canonical(header)?.as_slice(), payload] {
        message.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        message.extend_from_slice(bytes);
    }
    Ok(message)
}

enum Signer<'a> {
    Approval { key: &'a [u8], digest: &'a Value },
    Pinned(&'a Trust<'a>),
}

fn verify_signed(
    kind: &str,
    payload: Vec<u8>,
    envelope: &[u8],
    signer: Signer<'_>,
) -> Result<Representation, Error> {
    if envelope.len() > 2048 {
        return Err(Error::Format);
    }
    let mut header = parse(envelope, &SIGNATURE_SCHEMA)?;
    if header["payload_kind"] != kind {
        return Err(Error::Format);
    }
    let digest = commitment(kind, &payload);
    if header["payload_digest"] != digest {
        return Err(Error::Digest);
    }
    let key = match signer {
        Signer::Approval {
            key,
            digest: expected,
        } => {
            if expected != &digest {
                return Err(Error::Digest);
            }
            key
        }
        Signer::Pinned(t) => {
            if header["signer"] != t.signer
                || header["key_id"] != t.key_id
                || header["key_epoch"] != t.key_epoch
            {
                return Err(Error::Scope);
            }
            t.key
        }
    };
    let signature = decode(
        &header
            .as_object_mut()
            .and_then(|h| h.remove("signature"))
            .ok_or(Error::Format)?,
    )?;
    let preimage = preimage(kind, &header, &payload)?;
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&preimage, &signature)
        .map_err(|_| Error::Signature)?;
    Ok(Representation {
        payload,
        preimage,
        digest,
    })
}

#[cfg(test)]
mod reference;

/// Canonical v2 representation only. The store verifies lengths and content.
pub fn parse_manifest(bytes: &[u8]) -> Result<Value, Error> {
    static MANIFEST: LazyLock<jsonschema::Validator> = LazyLock::new(|| {
        schema(include_str!(
            "../../../spec/generated/canonical/v2/manifest.schema.json"
        ))
    });
    if bytes.len() > 65536 || !bytes.is_ascii() {
        return Err(Error::Format);
    }
    parse(bytes, &MANIFEST)
}

/// Decode a canonical registration and its nested canonical context.
pub fn key_context(bytes: &[u8]) -> Result<(Value, Vec<u8>, Value), Error> {
    static REGISTER: LazyLock<jsonschema::Validator> = LazyLock::new(|| {
        schema(include_str!(
            "../../../spec/generated/runtime/RegisterKeyContextRequest.schema.json"
        ))
    });
    static CONTEXT: LazyLock<jsonschema::Validator> = LazyLock::new(|| {
        schema(include_str!(
            "../../../spec/generated/canonical/key-context.schema.json"
        ))
    });
    if bytes.len() > runtime::CONTROL_BYTES {
        return Err(Error::Format);
    }
    let registration = parse(bytes, &REGISTER)?;
    let raw = decode(&registration["key_context_base64url"])?;
    if raw.len() > 16384 {
        return Err(Error::Format);
    }
    let context = parse(&raw, &CONTEXT)?;
    let reference = &registration["key_context_ref"];
    let digest = blake3::Hasher::new()
        .update(b"kryvola/key-context/v1\0")
        .update(&raw)
        .finalize();
    if reference["key_context_digest"] != digest.to_hex().as_str()
        || ["tenant_scope", "key_context_id", "key_epoch"]
            .iter()
            .any(|field| reference[field] != context[field])
    {
        return Err(Error::Scope);
    }
    Ok((reference.clone(), raw, context))
}

/// Structural validation only. The caller must verify approval and inputs.
pub fn admission_intent(bytes: &[u8]) -> Result<Value, Error> {
    static REQUEST: LazyLock<jsonschema::Validator> = LazyLock::new(|| {
        schema(include_str!(
            "../../../spec/generated/runtime/AdmitApprovedOperationRequest.schema.json"
        ))
    });
    if bytes.len() > runtime::CONTROL_BYTES {
        return Err(Error::Format);
    }
    parse(bytes, &REQUEST)
}
