use super::{APPROVAL, REGISTER, SIGNATURE};
use ring::digest::{SHA256, digest};
use serde_json::Value;
use std::collections::BTreeSet;

fn sha(bytes: &[u8]) -> String {
    hex::encode(digest(&SHA256, bytes))
}
fn json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}
fn reference() -> Value {
    json(include_bytes!("../../../tests/m15_cases.json"))
}
fn frozen(path: &str) -> Value {
    let bytes = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../spec/generated")
            .join(path),
    )
    .unwrap();
    assert_eq!(sha(&bytes), reference()["inputs"][path]);
    json(&bytes)
}

#[test]
fn descriptors_and_http_tags() {
    for (schema, expected) in [
        (
            APPROVAL,
            "69ded245d8740d9b506880bf07b64e0861eddc24f643863df1c936f3e5f9e66b",
        ),
        (
            SIGNATURE,
            "57fb2fb683145e76f948555fa113879c0f780ca631031e2366ce903855d05fed",
        ),
        (
            REGISTER,
            "af84fe316b55e4629d2c09213d6b8b9896f6ebd82fcc8bfd363ddbaa395700df",
        ),
    ] {
        assert_eq!(sha(schema.as_bytes()), expected);
    }
    let openapi = json(include_bytes!("../../../spec/openapi/runtime.schemas.json"));
    let mut request = openapi["components"]["schemas"]["RegisterComputeApprovalRequest"].clone();
    let mut generated = json(REGISTER.as_bytes());
    generated.as_object_mut().unwrap().remove("$schema");
    for field in request["properties"].as_object_mut().unwrap().values_mut() {
        if let Some(reference) = field["$ref"].as_str() {
            let operation = json(include_bytes!(
                "../../../spec/generated/control/Operation.schema.json"
            ));
            *field = match reference {
                "../generated/control/PlanRef.schema.json" => json(include_bytes!(
                    "../../../spec/generated/control/PlanRef.schema.json"
                )),
                _ => operation
                    .pointer(
                        reference
                            .strip_prefix("../generated/control/Operation.schema.json#")
                            .unwrap(),
                    )
                    .unwrap()
                    .clone(),
            };
            field.as_object_mut().unwrap().remove("$schema");
        }
    }
    assert_eq!(request, generated);
    assert_eq!(
        frozen("fixtures/canonical-approval-receipt-v3.json"),
        json(include_bytes!(
            "../../../spec/fixtures/canonical/approval-receipt-v3.json"
        ))
    );
}

#[test]
fn errors_and_oracle_outcomes() {
    let index = reference();
    let cases = index["cases"].as_array().unwrap();
    for (name, file, field) in [
        ("runtime", "runtime/RuntimeError.schema.json", "code"),
        (
            "engine",
            "engine/GetExecutionStatusResponse.schema.json",
            "error_code",
        ),
    ] {
        let schema = frozen(file);
        let actual: BTreeSet<_> = schema["properties"][field]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .filter(|x| *x != "NONE")
            .collect();
        let prefix = format!("failure/{name}/");
        let expected = cases
            .iter()
            .filter_map(|row| row["id"].as_str()?.strip_prefix(&prefix))
            .collect();
        assert_eq!(actual, expected);
    }
    for model in ["attempts", "release"] {
        let traces = frozen(&format!("state/v1/{model}.traces.json"));
        for (i, t) in traces.as_array().unwrap().iter().enumerate() {
            let id = format!("trace/{model}/{}", i + 1);
            let case = cases.iter().find(|row| row["id"] == id).unwrap();
            assert_eq!(sha(&serde_json::to_vec(t).unwrap()), case["sha256"]);
            let outcomes: Vec<_> = t["steps"]
                .as_array()
                .unwrap()
                .iter()
                .map(|step| &step["outcome"])
                .collect();
            assert_eq!(
                outcomes,
                case["outcome"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .collect::<Vec<_>>()
            );
        }
    }
}

#[test]
fn frozen_rejections_have_positive_controls() {
    let modular = frozen("fixtures/canonical-modular-v2.json");
    for (version, positive, negative) in [
        (
            1,
            frozen("fixtures/canonical-corpus.json"),
            frozen("fixtures/canonical-negative.json"),
        ),
        (2, modular.clone(), modular["negative"].clone()),
    ] {
        for kind in ["manifest", "plan"] {
            let folder = if version == 1 { "" } else { "v2/" };
            let path = format!(
                "{}/../../spec/generated/canonical/{folder}{kind}.schema.json",
                env!("CARGO_MANIFEST_DIR")
            );
            let schema = json(&std::fs::read(path).unwrap());
            let validator = jsonschema::validator_for(&schema).unwrap();
            let valid = |bytes: &[u8]| {
                let Ok(v) = super::parse(bytes, &validator) else {
                    return false;
                };
                if version == 1 {
                    return true;
                }
                let width = v["precision"]["dtype"]
                    .as_str()
                    .unwrap()
                    .strip_prefix("uint")
                    .unwrap();
                if v["parameters"]["radix_bits"] != width {
                    return false;
                }
                v["operators"]
                    .as_array()
                    .is_none_or(|ops| ops.len() < 2 || ops[0] != ops[1])
            };
            let control = positive["objects"]
                .as_array()
                .unwrap()
                .iter()
                .find(|x| x["kind"] == kind)
                .unwrap();
            assert!(valid(
                &hex::decode(control["canonical_hex"].as_str().unwrap()).unwrap()
            ));
            for case in negative
                .as_array()
                .unwrap()
                .iter()
                .filter(|x| x["kind"] == kind)
            {
                assert!(
                    !valid(&hex::decode(case["bytes_hex"].as_str().unwrap()).unwrap()),
                    "{}",
                    case["name"]
                );
            }
        }
    }
}

#[test]
fn signed_release_descriptors() {
    for (schema, expected) in [
        (
            include_bytes!(
                "../../../spec/generated/canonical/v3/release-authorization.schema.json"
            )
            .as_slice(),
            "84552f5589679a3ec018289a28a89ef62389ca645492e9110d7fc8ad52bc0d6e",
        ),
        (
            include_bytes!("../../../spec/generated/canonical/v3/receipt.schema.json").as_slice(),
            "4ab8109973ccba3b1ea3791016e0fffd751afb3c95e47a30e02c8ffcfed6e5bc",
        ),
        (
            include_bytes!(
                "../../../spec/generated/runtime/PersistExecutionReceiptRequest.schema.json"
            )
            .as_slice(),
            "2ecda1dbafa9e1f3706edaa77dbdf55f657e4f20070ebff910927f4c30980c91",
        ),
    ] {
        assert_eq!(sha(schema), expected);
    }
    assert_eq!(
        frozen("fixtures/canonical-disclosure-v3.json"),
        json(include_bytes!(
            "../../../spec/fixtures/canonical/disclosure-v3.json"
        ))
    );
}
