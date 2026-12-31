//! Public control metadata. A decoded request is never an authorization decision.
use serde::{
    Deserialize, Serialize,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Value, json};
use std::sync::LazyLock;

pub const CONTROL_BYTES: usize = 65536;
pub const CHUNK_BYTES: usize = 4194304;
pub const ARTIFACT_BYTES: u64 = 1073741824;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RuntimeCode {
    InvalidRequest,
    Forbidden,
    NotFound,
    PayloadTooLarge,
    QuotaExceeded,
    AttemptExpired,
    StaleFence,
    IdempotencyConflict,
    Unavailable,
}

impl RuntimeCode {
    pub fn body(self) -> Value {
        json!({"schema_version":"1","code":self})
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Self> {
        let value = Envelope::RuntimeError.decode(bytes)?;
        serde_json::from_value(value["code"].clone()).map_err(|_| Self::InvalidRequest)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Purpose {
    ComputeRead,
    ComputeWrite,
    EvidenceRead,
}

#[derive(Clone, Copy)]
pub enum Envelope {
    ArtifactRef,
    CreateUploadRequest,
    CreateUploadResponse,
    CreateInputUploadRequest,
    FinalizeUploadRequest,
    FinalizeUploadResponse,
    AbortUploadRequest,
    AuthorizeArtifact(Purpose),
    AuthorizeArtifactResponse,
    IssueOutputGrantRequest,
    IssueOutputGrantResponse,
    ReadComputeInputRequest,
    ReadReleasedOutputRequest,
    OperationResponse,
    PublicResultStatus,
    CancelOperationResponse,
    RecoveryFenceResponse,
    RuntimeError,
    RuntimeConflictError,
    RuntimeForbiddenError,
    RuntimeNotFoundError,
    RuntimeUnavailableError,
}

impl Envelope {
    fn validator(self) -> &'static jsonschema::Validator {
        macro_rules! contract {
            ($name:literal) => {{
                static SCHEMA: LazyLock<jsonschema::Validator> = LazyLock::new(|| {
                    super::schema(include_str!(concat!(
                        "../../../spec/generated/",
                        $name,
                        ".schema.json"
                    )))
                });
                &*SCHEMA
            }};
        }
        match self {
            Self::ArtifactRef => contract!("artifact-ref"),
            Self::PublicResultStatus => contract!("control/PublicResultStatus"),
            Self::AuthorizeArtifact(_) => contract!("runtime/AuthorizeArtifactRequest"),
            Self::CreateUploadRequest => contract!("runtime/CreateUploadRequest"),
            Self::CreateUploadResponse => contract!("runtime/CreateUploadResponse"),
            Self::CreateInputUploadRequest => contract!("runtime/CreateInputUploadRequest"),
            Self::FinalizeUploadRequest => contract!("runtime/FinalizeUploadRequest"),
            Self::FinalizeUploadResponse => contract!("runtime/FinalizeUploadResponse"),
            Self::AbortUploadRequest => contract!("runtime/AbortUploadRequest"),
            Self::AuthorizeArtifactResponse => contract!("runtime/AuthorizeArtifactResponse"),
            Self::IssueOutputGrantRequest => contract!("runtime/IssueOutputGrantRequest"),
            Self::IssueOutputGrantResponse => contract!("runtime/IssueOutputGrantResponse"),
            Self::ReadComputeInputRequest => contract!("runtime/ReadComputeInputRequest"),
            Self::ReadReleasedOutputRequest => contract!("runtime/ReadReleasedOutputRequest"),
            Self::OperationResponse => contract!("runtime/OperationResponse"),
            Self::CancelOperationResponse => contract!("runtime/CancelOperationResponse"),
            Self::RecoveryFenceResponse => contract!("runtime/RecoveryFenceResponse"),
            Self::RuntimeError => contract!("runtime/RuntimeError"),
            Self::RuntimeConflictError => contract!("runtime/RuntimeConflictError"),
            Self::RuntimeForbiddenError => contract!("runtime/RuntimeForbiddenError"),
            Self::RuntimeNotFoundError => contract!("runtime/RuntimeNotFoundError"),
            Self::RuntimeUnavailableError => contract!("runtime/RuntimeUnavailableError"),
        }
    }

    pub fn decode(self, bytes: &[u8]) -> Result<Value, RuntimeCode> {
        use RuntimeCode::{Forbidden, InvalidRequest, PayloadTooLarge};
        if bytes.len() > CONTROL_BYTES {
            return Err(PayloadTooLarge);
        }
        let Unique(v) = serde_json::from_slice(bytes).map_err(|_| InvalidRequest)?;
        if !self.validator().is_valid(&v) {
            return Err(InvalidRequest);
        }
        match self {
            Self::ArtifactRef => {
                if super::number(&v["byte_length"]).map_err(|_| InvalidRequest)? > ARTIFACT_BYTES {
                    return Err(InvalidRequest);
                }
            }
            Self::CreateUploadRequest | Self::CreateInputUploadRequest => {
                if !v["byte_length"]
                    .as_u64()
                    .is_some_and(|n| (1..=ARTIFACT_BYTES).contains(&n))
                {
                    return Err(InvalidRequest);
                }
            }
            Self::AuthorizeArtifact(expected) => {
                let purpose: Purpose =
                    serde_json::from_value(v["purpose"].clone()).map_err(|_| InvalidRequest)?;
                if purpose != expected {
                    return Err(Forbidden);
                }
            }
            Self::OperationResponse => {
                let op = &v["operation"];
                if ["plan_ref", "key_context_ref", "disclosure_identity"]
                    .iter()
                    .any(|k| op[*k]["tenant_scope"] != op["tenant_scope"])
                    || op["logical_job_id"] != op["disclosure_identity"]["logical_job_id"]
                {
                    return Err(Forbidden);
                }
            }
            _ => {}
        }
        Ok(v)
    }
}

// HTTP JSON permits arbitrary field order. Reject repeated names (including
// escaped aliases) before deserialization can discard the first value.
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Fields).map(Unique)
    }
}

struct Fields;
impl<'de> Visitor<'de> for Fields {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("control metadata")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut fields = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if fields.contains_key(&key) {
                return Err(de::Error::custom("duplicate key"));
            }
            fields.insert(key, map.next_value::<Unique>()?.0);
        }
        Ok(Value::Object(fields))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(Unique(v)) = seq.next_element()? {
            items.push(v);
        }
        Ok(Value::Array(items))
    }
    fn visit_str<E>(self, s: &str) -> Result<Value, E> {
        Ok(Value::from(s))
    }
    fn visit_u64<E>(self, n: u64) -> Result<Value, E> {
        Ok(Value::from(n))
    }
    // Runtime lengths and part indices are bounded integers in the JSON
    // number domain. Signed decimal strings never enter this path.
    fn visit_f64<E: de::Error>(self, n: f64) -> Result<Value, E> {
        if n.fract() != 0.0 || !(0.0..=ARTIFACT_BYTES as f64).contains(&n) {
            return Err(E::custom("invalid control number"));
        }
        Ok(Value::from(n as u64))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
}
