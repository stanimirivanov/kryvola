use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use kryvola_protocol::{Error, Trust, release_preimage, verify_receipt, verify_release};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};

fn bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}
fn disclosure() -> Value {
    serde_json::from_str(include_str!(
        "../../../spec/fixtures/canonical/disclosure-v3.json"
    ))
    .unwrap()
}

fn trust<'a>(header: &'a Value, key: &'a [u8]) -> Trust<'a> {
    Trust {
        key,
        signer: header["signer"].as_str().unwrap(),
        key_id: header["key_id"].as_str().unwrap(),
        key_epoch: header["key_epoch"].as_str().unwrap(),
    }
}

#[test]
fn signed_receipt_transport() {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../spec/fixtures/canonical/approval-receipt-v3.json"
    ))
    .unwrap();
    let v = &corpus["objects"][1];
    let payload = &v["value"];
    let key = hex::decode(corpus["public_key_hex"].as_str().unwrap()).unwrap();
    let signer = trust(&v["envelope"], &key);
    let request = json!({
        "schema_version":"1",
        "attempt":{
            "schema_version":"1",
            "tenant_scope":payload["tenant_scope"],
            "operation_id":payload["operation_id"],
            "workflow_epoch":payload["workflow_epoch"],
            "attempt_epoch":payload["attempt_epoch"],
            "fence":payload["fence"]
        },
        "execution_id":payload["execution_id"],
        "output_upload_id":"upload-1",
        "receipt_base64url":B64.encode(bytes(payload)),
        "signature_base64url":B64.encode(bytes(&v["envelope"]))
    });
    let verify = |r: &Value| verify_receipt(&bytes(r), "tenant-1", &signer);
    let result = verify(&request).unwrap();
    assert_eq!(hex::encode(result.payload), v["canonical_hex"]);
    assert_eq!(hex::encode(result.preimage), v["preimage_hex"]);
    assert_eq!(result.digest, v["digest"]);
    let mut stale = request.clone();
    stale["attempt"]["fence"] = json!("1");
    assert_eq!(verify(&stale).err(), Some(Error::Scope));
    for (field, wrong) in [
        ("fence", "18446744073709551616"),
        ("signer", "éngine-1"),
        ("workflow_epoch", "01"),
    ] {
        let mut bad = payload.clone();
        bad[field] = json!(wrong);
        let mut r = request.clone();
        r["receipt_base64url"] = json!(B64.encode(bytes(&bad)));
        assert_eq!(verify(&r).err(), Some(Error::Format));
    }
}

#[test]
fn release_identity_and_signature() {
    let v = disclosure();
    let payload = bytes(&v["authorization"]);
    assert_eq!(payload, v["canonical_utf8"].as_str().unwrap().as_bytes());
    let mut header = v["header"].clone();
    let preimage = release_preimage(&payload, &bytes(&header)).unwrap();
    assert_eq!(
        blake3::hash(&preimage).to_hex().as_str(),
        v["preimage_blake3"]
    );
    let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let signer = trust(&v["header"], key.public_key().as_ref());
    header["signature"] = json!(B64.encode(key.sign(&preimage).as_ref()));
    let verify = |h: &Value| verify_release(&payload, &bytes(h), "tenant", &signer);
    let result = verify(&header).unwrap();
    assert_eq!(result.disclosure_id, v["disclosure_id"]);
    assert_eq!(result.signed.payload, payload);
    assert_eq!(result.signed.digest, header["payload_digest"]);
    let mut bad = header.clone();
    bad["payload_kind"] = json!("receipt");
    assert_eq!(verify(&bad).err(), Some(Error::Format));
    bad = header.clone();
    bad["key_epoch"] = json!("2");
    assert_eq!(verify(&bad).err(), Some(Error::Scope));
    let mut wrong = preimage;
    wrong[0] = 0;
    header["signature"] = json!(B64.encode(key.sign(&wrong).as_ref()));
    assert_eq!(verify(&header).err(), Some(Error::Signature));
}

#[test]
fn release_invalid_interval_and_unsigned_header() {
    let v = disclosure();
    let mut bad = v["authorization"].clone();
    bad["expires_unix_ms"] = bad["valid_from_unix_ms"].clone();
    assert_eq!(
        release_preimage(&bytes(&bad), &bytes(&v["header"])).err(),
        Some(Error::Format)
    );
    let mut header = v["header"].clone();
    header["signature"] = json!("");
    assert_eq!(
        release_preimage(&bytes(&v["authorization"]), &bytes(&header)).err(),
        Some(Error::Format)
    );
}

#[test]
fn recovery_preserves_only_the_stable_disclosure_tuple() {
    let v = disclosure();
    let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let signer = trust(&v["header"], key.public_key().as_ref());
    let sign_and_verify = |auth: &Value| {
        let mut header = v["header"].clone();
        let payload = bytes(auth);
        let mut hash = blake3::Hasher::new();
        hash.update(b"kryvola/release-authorization/v3\0")
            .update(&payload);
        header["payload_digest"] = json!(hash.finalize().to_hex().as_str());
        let message = release_preimage(&payload, &bytes(&header)).unwrap();
        header["signature"] = json!(B64.encode(key.sign(&message).as_ref()));
        verify_release(&payload, &bytes(&header), "tenant", &signer).unwrap()
    };
    let mut auth = v["authorization"].clone();
    auth["workflow_epoch"] = json!("42");
    auth["fence"] = json!("43");
    let retry = sign_and_verify(&auth);
    assert_eq!(retry.disclosure_id, v["disclosure_id"]);
    assert_ne!(retry.signed.digest, v["header"]["payload_digest"]);
    auth["recipient"] = json!("other");
    assert_ne!(sign_and_verify(&auth).disclosure_id, retry.disclosure_id);
}
