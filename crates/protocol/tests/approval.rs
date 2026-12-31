use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use kryvola_protocol::{Error, verify_approval};
use serde_json::{Value, json};

fn fixture() -> (Value, Value, Vec<u8>) {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../spec/fixtures/canonical/approval-receipt-v3.json"
    ))
    .unwrap();
    let v = &corpus["objects"][0];
    let request = json!({
        "schema_version":"1",
        "plan_ref":{"schema_version":"1","tenant_scope":"tenant-1","plan_id":"plan","immutable_version":"1","plan_digest":v["value"]["plan_digest"]},
        "approval_digest":v["digest"],
        "approval_base64url":B64.encode(hex::decode(v["canonical_hex"].as_str().unwrap()).unwrap()),
        "signature_base64url":B64.encode(serde_json::to_vec(&v["envelope"]).unwrap()),
        "plan_base64url":"e30","consent_base64url":"e30"
    });
    (
        v.clone(),
        request,
        hex::decode(corpus["public_key_hex"].as_str().unwrap()).unwrap(),
    )
}

#[test]
fn signed_approval_bytes() {
    let (v, request, key) = fixture();
    let proof = verify_approval(&serde_json::to_vec(&request).unwrap(), "tenant-1", &key).unwrap();
    assert_eq!(hex::encode(proof.preimage), v["preimage_hex"]);
    assert_eq!(hex::encode(proof.payload), v["canonical_hex"]);
    assert_eq!(proof.digest, v["digest"]);
}

#[test]
fn reject_scope_and_wire_changes() {
    let (v, request, key) = fixture();
    let verify = |r: &Value, t: &str| {
        verify_approval(&serde_json::to_vec(r).unwrap(), t, &key)
            .err()
            .unwrap()
    };
    assert_eq!(verify(&request, "other"), Error::Scope);
    let mut bad = request.clone();
    bad["plan_ref"]["tenant_scope"] = json!("foreign");
    assert_eq!(verify(&bad, "tenant-1"), Error::Scope);
    let mut header = v["envelope"].clone();
    header["payload_kind"] = json!("receipt");
    let mut wrong_tag = request.clone();
    wrong_tag["signature_base64url"] = json!(B64.encode(serde_json::to_vec(&header).unwrap()));
    assert_eq!(verify(&wrong_tag, "tenant-1"), Error::Format);
    for (field, value, expected) in [
        ("approval_digest", json!("0".repeat(64)), Error::Digest),
        ("schema_version", json!("2"), Error::Format),
        (
            "approval_base64url",
            json!("a".repeat(10924)),
            Error::Format,
        ),
    ] {
        let mut bad = request.clone();
        bad[field] = value;
        assert_eq!(verify(&bad, "tenant-1"), expected);
    }
    let mut mismatch = request.clone();
    mismatch["approval_digest"] = json!("0".repeat(64));
    assert_eq!(
        verify_approval(
            &serde_json::to_vec(&mismatch).unwrap(),
            "tenant-1",
            &[0; 32]
        )
        .err(),
        Some(Error::Digest)
    );
    let raw =
        String::from_utf8(hex::decode(v["canonical_hex"].as_str().unwrap()).unwrap()).unwrap();
    for invalid in [
        raw.replacen('{', r#"{"tenant_scope":"tenant-1","#, 1),
        raw.replace("approval", "receipt"),
    ] {
        let mut bad = request.clone();
        bad["approval_base64url"] = json!(B64.encode(invalid));
        assert_eq!(verify(&bad, "tenant-1"), Error::Format);
    }
    assert_eq!(
        verify_approval(&serde_json::to_vec(&request).unwrap(), "tenant-1", &[0; 32]).err(),
        Some(Error::Signature)
    );
}
