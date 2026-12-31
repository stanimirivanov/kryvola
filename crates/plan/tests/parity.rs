use kryvola_plan::{Bindings, compile, reference, validate_sidecars};
use serde_json::{Value, json};
const GRAPH: &[u8] = include_bytes!("../../../ml/fixtures/fhe-q1/program.txt");
const APPROVED: &str = "CONFIDENTIALITY_ONLY";

fn fixture() -> (Value, Bindings) {
    let mut model: Value = serde_json::from_slice(include_bytes!(
        "../../../spec/generated/fixtures/profiles/model.json"
    ))
    .unwrap();
    let w = &mut model["workload"];
    w["operators"] = json!(["ADD", "MUL"]);
    w["model_digest"] = json!("2".repeat(64));
    w["engine_digest"] = json!("3".repeat(64));
    w["program_digest"] = json!("52687303e4a13081f0f40c15bfa0fafbf35812fb96a3d30f99206ee534c010f5");
    w["parameter_set_digest"] =
        json!("cda9e129d55cc6a17060d8913f6e0d554c5a990e62c967514db86bf57a524674");
    model["reference_program_digest"] = model["workload"]["program_digest"].clone();
    (
        model,
        Bindings {
            tenant_scope: "tenant-fixture".into(),
            key_context_digest: "1".repeat(64),
            model_digest: "2".repeat(64),
            engine_digest: "3".repeat(64),
            input_manifest_digest: "4".repeat(64),
            consent_digest: "5".repeat(64),
        },
    )
}

#[test]
fn exact_sdk_bytes_and_order() {
    let (mut model, mut bindings) = fixture();
    let p = compile(&model, GRAPH, &bindings, APPROVED).unwrap();
    assert_eq!(p.bytes, include_bytes!("plan.json"));
    assert_eq!(
        p.digest,
        "7650f2818f613da49963d991ae091f2b66062d511db7419b0d7cee6b3bd99e31"
    );
    assert_eq!(
        p.sidecars.map(|(name, _)| name),
        [
            "output_contract",
            "resource_profile",
            "evidence_policy",
            "leakage_profile"
        ]
    );
    validate_sidecars(&p.sidecars).unwrap();
    let mut reordered = p.sidecars;
    reordered.swap(0, 1);
    assert_eq!(validate_sidecars(&reordered), Err("PLAN_REJECTED"));
    model["workload"]["operators"] = json!(["MUL", "ADD"]);
    assert_eq!(
        p.bytes,
        compile(&model, GRAPH, &bindings, APPROVED).unwrap().bytes
    );
    bindings.consent_digest = "6".repeat(64);
    assert_ne!(
        p.digest,
        compile(&model, GRAPH, &bindings, APPROVED).unwrap().digest
    );
}

#[test]
fn reject_unsupported_requests() {
    let (model, mut b) = fixture();
    for (field, value) in [
        ("operators", json!(["ADD", "DIV"])),
        ("operators", json!(["ADD", "ADD"])),
        ("parameter_set_digest", json!("6".repeat(64))),
        ("program_digest", json!("6".repeat(64))),
        ("engine_digest", json!("6".repeat(64))),
        ("model_digest", json!("6".repeat(64))),
        ("input_shape", json!(["1", "2"])),
        ("output_shape", json!(["1"])),
    ] {
        let mut bad = model.clone();
        bad["workload"][field] = value;
        assert_eq!(
            compile(&bad, GRAPH, &b, APPROVED).err(),
            Some("PLAN_REJECTED")
        );
    }
    for (field, value) in [
        ("weights", json!([3])),
        ("model_visibility", json!("HIDDEN")),
        ("numerical_error_budget", json!("1")),
    ] {
        let mut bad = model.clone();
        bad[field] = value;
        assert_eq!(
            compile(&bad, GRAPH, &b, APPROVED).err(),
            Some("PLAN_REJECTED")
        );
    }
    let changed = String::from_utf8_lossy(GRAPH).replace("3 5", "3 6");
    assert_eq!(
        compile(&model, changed.as_bytes(), &b, APPROVED).err(),
        Some("PLAN_REJECTED")
    );
    assert_eq!(
        compile(&model, GRAPH, &b, "VERIFIED_INTEGRITY").err(),
        Some("PLAN_REJECTED")
    );
    b.consent_digest = "missing".into();
    assert_eq!(
        compile(&model, GRAPH, &b, APPROVED).err(),
        Some("PLAN_REJECTED")
    );
}

#[test]
fn public_reference_vectors() {
    fn rows(s: &str) -> Vec<[i64; 2]> {
        s.lines()
            .skip(1)
            .map(|row| {
                let (x, y) = row.split_once(',').unwrap();
                [x.parse().unwrap(), y.parse().unwrap()]
            })
            .collect()
    }
    let inputs = rows(include_str!("../../../ml/fixtures/fhe-q1/inputs.csv"));
    let expected = rows(include_str!("../../../ml/fixtures/fhe-q1/expected.csv"));
    assert_eq!(inputs.len(), 100);
    assert_eq!(inputs.len(), expected.len());
    for (input, output) in inputs.iter().zip(expected) {
        assert_eq!(reference(input).unwrap().map(i64::from), output);
    }
    for bad in [&[-1, 0][..], &[0, 256], &[1], &[0, 1, 2]] {
        assert_eq!(reference(bad), Err("INVALID_INPUT"));
    }
}
