//! Unsigned FHE-Q1 signing input. The owner checks the bindings independently.
use serde_json::{Value, json};
use std::sync::LazyLock;

pub const PROGRAM: &str = "52687303e4a13081f0f40c15bfa0fafbf35812fb96a3d30f99206ee534c010f5";
pub const PARAMETERS: &str = "cda9e129d55cc6a17060d8913f6e0d554c5a990e62c967514db86bf57a524674";
const REJECTED: &str = "PLAN_REJECTED";

pub struct Bindings {
    pub tenant_scope: String,
    pub key_context_digest: String,
    pub model_digest: String,
    pub engine_digest: String,
    pub input_manifest_digest: String,
    pub consent_digest: String,
}

pub type Sidecar = (&'static str, &'static [u8]);
pub struct CompiledPlan {
    pub bytes: Vec<u8>,
    pub digest: String,
    pub sidecars: [Sidecar; 4],
}

// Exact compact JSON from the reference planner, with no trailing newline.
const SIDECARS: [Sidecar; 4] = [
    (
        "output_contract",
        include_bytes!("../data/output_contract.json"),
    ),
    (
        "resource_profile",
        include_bytes!("../data/resource_profile.json"),
    ),
    (
        "evidence_policy",
        include_bytes!("../data/evidence_policy.json"),
    ),
    (
        "leakage_profile",
        include_bytes!("../data/leakage_profile.json"),
    ),
];

pub fn validate_sidecars(supplied: &[(&str, &[u8])]) -> Result<(), &'static str> {
    if supplied != SIDECARS {
        return Err(REJECTED);
    }
    Ok(())
}

fn validator(bytes: &[u8]) -> jsonschema::Validator {
    jsonschema::validator_for(&serde_json::from_slice(bytes).expect("frozen schema"))
        .expect("valid contract")
}

static MODEL: LazyLock<jsonschema::Validator> = LazyLock::new(|| {
    validator(include_bytes!(
        "../../../spec/generated/profiles/ModelDescriptor.schema.json"
    ))
});
static PLAN: LazyLock<jsonschema::Validator> = LazyLock::new(|| {
    validator(include_bytes!(
        "../../../spec/generated/canonical/v2/plan.schema.json"
    ))
});

fn digest(domain: &[u8], bytes: &[u8]) -> String {
    blake3::Hasher::new()
        .update(domain)
        .update(bytes)
        .finalize()
        .to_hex()
        .to_string()
}

pub fn compile(
    model: &Value,
    program: &[u8],
    bindings: &Bindings,
    assurance: &str,
) -> Result<CompiledPlan, &'static str> {
    if assurance != "CONFIDENTIALITY_ONLY"
        || program.len() > 4096
        || blake3::hash(program).to_hex().as_str() != PROGRAM
        || !MODEL.is_valid(model)
    {
        return Err(REJECTED);
    }
    let w = &model["workload"];
    let precision = json!({"dtype":"uint8","fractional_bits":"0","overflow":"WRAP"});
    let operators = json!(["ADD", "MUL"]);
    if w["profile_id"] != "FHE-Q1"
        || w["profile_version"] != "1"
        || w["parameter_set_digest"] != PARAMETERS
        || w["program_digest"] != PROGRAM
        || w["model_digest"] != bindings.model_digest
        || w["engine_digest"] != bindings.engine_digest
        || w["arithmetic"] != "EXACT_MODULAR"
        || w["precision"] != precision
        || w["input_shape"] != json!(["2"])
        || w["output_shape"] != json!(["2"])
        || (w["operators"] != operators && w["operators"] != json!(["MUL", "ADD"]))
        || model["model_visibility"] != "PUBLIC"
        || model["numerical_error_budget"] != "0"
        || model["reference_program_digest"] != PROGRAM
    {
        return Err(REJECTED);
    }
    fixed_plan(bindings)
}

/// Rebuild the frozen graph independently from the owner's pinned bindings.
pub fn verify_fixed(plan: &Value) -> Result<(), &'static str> {
    let field = |key: &str| plan[key].as_str().map(str::to_owned).ok_or(REJECTED);
    let expected = fixed_plan(&Bindings {
        tenant_scope: field("tenant_scope")?,
        key_context_digest: field("key_context_digest")?,
        model_digest: field("model_digest")?,
        engine_digest: field("engine_digest")?,
        input_manifest_digest: plan["input_manifest_digests"][0]
            .as_str()
            .ok_or(REJECTED)?
            .to_owned(),
        consent_digest: field("consent_digest")?,
    })?;
    if serde_json::from_slice::<Value>(&expected.bytes).map_err(|_| REJECTED)? != *plan {
        return Err(REJECTED);
    }
    Ok(())
}

fn fixed_plan(bindings: &Bindings) -> Result<CompiledPlan, &'static str> {
    let precision = json!({"dtype":"uint8","fractional_bits":"0","overflow":"WRAP"});
    let operators = json!(["ADD", "MUL"]);
    let mut plan = json!({
        "schema_version":"2","object_type":"plan","display_name":"FHE-Q1 fixed public uint8 graph",
        "tenant_scope":bindings.tenant_scope,
        "key_context_digest":bindings.key_context_digest,
        "model_digest":bindings.model_digest,
        "program_digest":PROGRAM,"engine_digest":bindings.engine_digest,
        "parameters":{"scheme":"TFHE","parameter_set_digest":PARAMETERS,
            "radix_bits":"8","message_modulus":"4","carry_modulus":"4"},
        "precision":precision,"input_shape":["2"],"output_shape":["2"],
        "operators":operators,"input_manifest_digests":[bindings.input_manifest_digest],
        "consent_digest":bindings.consent_digest,
        "security_profile":"FHE-Q1","arithmetic":"EXACT_MODULAR"
    });
    for (name, bytes) in SIDECARS {
        plan[format!("{name}_digest")] = json!(digest(b"kryvola/blob/v1\0", bytes));
    }
    if !PLAN.is_valid(&plan) {
        return Err(REJECTED);
    }
    plan.sort_all_objects();
    let bytes = serde_json::to_vec(&plan).map_err(|_| REJECTED)?;
    Ok(CompiledPlan {
        digest: digest(b"kryvola/plan/v2\0", &bytes),
        bytes,
        sidecars: SIDECARS,
    })
}

/// Plaintext reference for the public fixed graph, never an evaluator fallback.
pub fn reference(inputs: &[i64]) -> Result<[u8; 2], &'static str> {
    let [x, y] = inputs else {
        return Err("INVALID_INPUT");
    };
    let x = u8::try_from(*x).map_err(|_| "INVALID_INPUT")?;
    let y = u8::try_from(*y).map_err(|_| "INVALID_INPUT")?;
    Ok([
        x.wrapping_mul(3)
            .wrapping_add(y.wrapping_mul(5))
            .wrapping_add(7),
        x.wrapping_mul(y).wrapping_add(11),
    ])
}
