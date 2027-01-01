use super::*;
use crate::admission::ComputePolicy;
use crate::grants::receipt::ReceiptPolicy;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use kryvola_protocol::Trust;
use ring::signature::{Ed25519KeyPair, KeyPair};

fn bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}
fn digest(domain: &str, data: &[u8]) -> String {
    blake3::Hasher::new()
        .update(domain.as_bytes())
        .update(data)
        .finalize()
        .to_hex()
        .to_string()
}

fn signed(key: &Ed25519KeyPair, claim: &Value) -> (String, String) {
    let kind = claim["object_type"].as_str().unwrap();
    let payload = bytes(claim);
    let id = digest(&format!("kryvola/{kind}/v3\0"), &payload);
    let mut header = json!({"schema_version":"3","algorithm":"Ed25519","payload_kind":kind,
    "payload_digest":id,"signer":claim["signer"].as_str().unwrap_or("owner-1"),
    "key_id":"key-1","key_epoch":"1"});
    let mut preimage = format!("kryvola/signature/{kind}/v3\0").into_bytes();
    for data in [bytes(&header), payload] {
        preimage.extend((data.len() as u64).to_le_bytes());
        preimage.extend(data);
    }
    header["signature"] = json!(B64.encode(key.sign(&preimage).as_ref()));
    (id, B64.encode(bytes(&header)))
}

fn request(key: &Ed25519KeyPair, claim: &Value, upload: &str) -> Vec<u8> {
    let mut attempt = json!({"schema_version":"1"});
    for k in [
        "tenant_scope",
        "operation_id",
        "workflow_epoch",
        "attempt_epoch",
        "fence",
    ] {
        attempt[k] = claim[k].clone();
    }
    bytes(
        &json!({"schema_version":"1","attempt":attempt,"execution_id":claim["execution_id"],
        "output_upload_id":upload,"receipt_base64url":B64.encode(bytes(claim)),
        "signature_base64url":signed(key,claim).1}),
    )
}

// Complete the grants fixture with a signed registration for the admitted input.
fn registration(db: &mut Database, owner: &Ed25519KeyPair, output: &Value) -> Value {
    let raw: Vec<u8> = db
        .write(|tx| tx.query_row("SELECT intent FROM operations", [], |r| r.get(0)))
        .unwrap();
    let mut body: Value = serde_json::from_slice(&raw).unwrap();
    let consent: Value = serde_json::from_str(include_str!(
        "../../../../spec/generated/fixtures/fhe-q1-consent.json"
    ))
    .unwrap();
    let mut plan: Value =
        serde_json::from_str(include_str!("../../../plan/tests/plan.json")).unwrap();
    plan["tenant_scope"] = json!("tenant-1");
    plan["key_context_digest"] = output["key_context_digest"].clone();
    plan["input_manifest_digests"] = body["input_manifest_digests"].clone();
    plan["consent_digest"] = json!(digest("kryvola/blob/v1\0", &bytes(&consent)));
    let plan_id = digest("kryvola/plan/v2\0", &bytes(&plan));
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../../spec/fixtures/canonical/approval-receipt-v3.json"
    ))
    .unwrap();
    let mut approval = corpus["objects"][0]["value"].clone();
    let mut claim = corpus["objects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["value"]["object_type"] == "receipt")
        .unwrap()["value"]
        .clone();
    for k in [
        "key_context_digest",
        "consent_digest",
        "program_digest",
        "model_digest",
        "evidence_policy_digest",
    ] {
        approval[k] = plan[k].clone();
        claim[k] = plan[k].clone();
    }
    for k in [
        "engine_digest",
        "leakage_profile_digest",
        "input_manifest_digests",
    ] {
        claim[k] = plan[k].clone();
    }
    for v in [&mut approval, &mut claim] {
        v["plan_digest"] = json!(plan_id);
        v["workflow_epoch"] = json!("0");
        v["session_epoch"] = json!("0");
        v["policy_digest"] = body["operation"]["policy_digest"].clone();
    }
    approval["subject_digest"] = json!(plan_id);
    approval["subject_kind"] = json!("plan");
    approval["purpose"] = json!("COMPUTE");
    let (id, signature) = signed(owner, &approval);
    body["approval_digest"] = json!(id);
    body["operation"]["plan_ref"]["plan_digest"] = json!(plan_id);
    let reg = json!({"schema_version":"1","plan_ref":body["operation"]["plan_ref"],"approval_digest":id,
    "plan_base64url":B64.encode(bytes(&plan)),"approval_base64url":B64.encode(bytes(&approval)),
    "consent_base64url":B64.encode(bytes(&consent)),"signature_base64url":signature});
    db.write(|tx| {
        tx.execute(
            "UPDATE operations SET intent=?1,approval_digest=?2",
            params![bytes(&body), id],
        )?;
        tx.execute(
            "INSERT INTO approvals VALUES('tenant-1','operation-1',?1)",
            [bytes(&reg)],
        )?;
        Ok(())
    })
    .unwrap();
    claim["output_manifest_digests"] = json!([manifest_id(&bytes(output))]);
    claim["stage_id"] = json!("output");
    claim["attempt_epoch"] = json!("1");
    claim["fence"] = json!("1");
    claim["completed_unix_ms"] = json!("2");
    claim
}

fn trust<'a>(key: &'a Ed25519KeyPair, signer: &'a str) -> Trust<'a> {
    Trust {
        key: key.public_key().as_ref(),
        key_id: "key-1",
        key_epoch: "1",
        signer,
    }
}

#[test]
fn signed_candidate_survives_restart_and_rejects_conflicts() {
    exercise(false);
}

#[test]
fn only_current_exact_signed_output_can_commit() {
    exercise(true);
}

fn exercise(challenge: bool) {
    let (root, mut db, store, lease, _) = fixture();
    let owner = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let engine = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
    let release = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
    let mut output: Value = serde_json::from_slice(&manifest("engine-1")).unwrap();
    output["shape"] = json!(["2"]);
    output["parameters"]["parameter_set_digest"] = json!(kryvola_plan::PARAMETERS);
    let claim = registration(&mut db, &owner, &output);
    let mut policy = ReceiptPolicy {
        engine: trust(&engine, "engine-1"),
        release_key: release.public_key().as_ref(),
        capability: &"ab".repeat(32),
        compute: ComputePolicy {
            trust: trust(&owner, "owner-1"),
            policy_digest: &"d".repeat(64),
            policy_epoch: "2",
            session_epoch: "0",
            engine_digest: &"3".repeat(64),
        },
    };
    let (peer, mut remote) = Peer::fixture(Role::Worker);
    let exec = Execution::bind(&mut db, operation(), &lease, "launch-1", &peer).unwrap();
    let wire = request(&engine, &claim, &exec.upload);
    let submit = |db: &mut Database, policy: &ReceiptPolicy<'_>, wire: &[u8]| {
        exec.commit_receipt(db, &store, policy, wire)
    };
    assert!(submit(&mut db, &policy, &wire).is_err());
    let mut grants = Grants::default();
    let token = grants.issue(exec.write_scope(), lease.expires).unwrap();
    remote.write_all(b"data").unwrap();
    remote.shutdown(Shutdown::Write).unwrap();
    let id = exec
        .receive(&mut db, &store, &mut grants, &token, &bytes(&output))
        .unwrap();
    if challenge {
        let mut unsigned: Value = serde_json::from_slice(&wire).unwrap();
        unsigned
            .as_object_mut()
            .unwrap()
            .remove("signature_base64url");
        assert!(submit(&mut db, &policy, &bytes(&unsigned)).is_err());
        assert!(submit(&mut db, &policy, &request(&owner, &claim, &exec.upload)).is_err());
        assert!(submit(&mut db, &policy, &request(&engine, &claim, "other")).is_err());
        policy.release_key = engine.public_key().as_ref();
        assert!(submit(&mut db, &policy, &wire).is_err());
        policy.release_key = release.public_key().as_ref();
        for (field, new) in [
            ("output_manifest_digests", json!(["f".repeat(64)])),
            ("input_manifest_digests", json!(["f".repeat(64)])),
            ("key_context_digest", json!("f".repeat(64))),
            ("plan_digest", json!("f".repeat(64))),
            ("capability_profile_digest", json!("f".repeat(64))),
            ("execution_id", json!("other")),
            ("stage_id", json!("other")),
            ("session_epoch", json!("9")),
            ("workflow_epoch", json!("9")),
            ("attempt_epoch", json!("9")),
            ("fence", json!("9")),
        ] {
            let mut altered = claim.clone();
            altered[field] = new;
            let bad = request(&engine, &altered, &exec.upload);
            kryvola_protocol::verify_receipt(&bad, "tenant-1", &policy.engine).unwrap();
            assert!(submit(&mut db, &policy, &bad).is_err(), "{field}");
        }
        let file = root.path().join(id);
        let hidden = root.path().join("hidden");
        std::fs::rename(&file, &hidden).unwrap();
        assert!(submit(&mut db, &policy, &wire).is_err());
        std::fs::rename(hidden, file).unwrap();
        db.write(|tx| tx.execute_batch("CREATE TRIGGER interrupt AFTER INSERT ON receipts BEGIN SELECT RAISE(ABORT,'test'); END")).unwrap();
        assert!(submit(&mut db, &policy, &wire).is_err());
        db.write(|tx| tx.execute_batch("DROP TRIGGER interrupt"))
            .unwrap();
        let count: i64 = db
            .write(|tx| tx.query_row("SELECT count(*) FROM receipts", [], |r| r.get(0)))
            .unwrap();
        assert_eq!(count, 0);
    }
    let digest = submit(&mut db, &policy, &wire).unwrap();
    assert_eq!(digest, signed(&engine, &claim).0);
    drop(db);
    let mut db = Database::open(root.path()).unwrap();
    assert_eq!(submit(&mut db, &policy, &wire).unwrap(), digest);
    let mut conflict = claim.clone();
    conflict["completed_unix_ms"] = json!("3");
    assert!(submit(&mut db, &policy, &request(&engine, &conflict, &exec.upload)).is_err());
    let saved: (i64, Vec<u8>) = db
        .write(|tx| {
            tx.query_row("SELECT count(*),wire FROM receipts", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
        })
        .unwrap();
    assert_eq!(saved, (1, wire.clone()));
    operation().cancel(&mut db, "cancel").unwrap();
    assert!(submit(&mut db, &policy, &wire).is_err());
}

#[path = "selection.rs"]
mod selection;

#[path = "exchange.rs"]
mod exchange;
