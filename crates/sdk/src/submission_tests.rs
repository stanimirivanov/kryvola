use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use kryvola_daemon::{
    db::Database,
    store::{
        Store,
        inputs::{ComputePolicy, Principal, initialize},
    },
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use std::os::unix::{fs::PermissionsExt, net::UnixListener};

fn prepare(encrypted: Encrypted) -> Prepared {
    serial(encrypted, 1).0
}

fn serial(encrypted: Encrypted, i: u8) -> (Prepared, Value) {
    let load = |s: &str| serde_json::from_str::<Value>(s).unwrap();
    let mut model = load(include_str!(
        "../../../spec/generated/fixtures/profiles/model.json"
    ));
    let w = &mut model["workload"];
    w["operators"] = json!(["ADD", "MUL"]);
    w["parameter_set_digest"] = json!(kryvola_plan::PARAMETERS);
    w["program_digest"] = json!(kryvola_plan::PROGRAM);
    w["engine_digest"] = json!("3".repeat(64));
    model["reference_program_digest"] = json!(kryvola_plan::PROGRAM);
    let mut context = load(include_str!("../../../spec/fixtures/canonical/corpus.json"))["objects"]
        [3]["value"]
        .clone();
    context["key_context_id"] = json!(format!("key-context-{i}"));
    context["native_codec_version"] = json!("tfhe-rs-1.8.1");
    context["parameters"]["parameter_set_digest"] = json!(kryvola_plan::PARAMETERS);
    context["evaluation_key_blob_digest"] = json!(digest("blob/v1", encrypted.evaluation_key()));
    let mut op = load(include_str!(
        "../../../spec/generated/fixtures/control.json"
    ))["Operation"]
        .clone();
    op["logical_job_id"] = json!(format!("job-{i}"));
    op["disclosure_identity"]["logical_job_id"] = op["logical_job_id"].clone();
    op["operation_id"] = json!(format!("operation-{i}"));
    op["idempotency_key"] = json!(format!("admission-{i}"));
    op["plan_ref"]["plan_id"] = json!(format!("plan-{i}"));
    op["tenant_scope"] = json!("tenant-1");
    op["workflow_epoch"] = json!("1");
    op["deadline_unix_ms"] = json!("4102444800000");
    op["policy_digest"] = json!("1".repeat(64));
    op["plan_ref"]["tenant_scope"] = json!("tenant-1");
    op["disclosure_identity"]["tenant_scope"] = json!("tenant-1");
    op["key_context_ref"] = json!({"schema_version":"1","tenant_scope":"tenant-1","key_context_id":context["key_context_id"],"key_epoch":context["key_epoch"],"key_context_digest":digest("key-context/v1",context.to_string().as_bytes()),"immutable_version":"v1"});
    (
        encrypted.prepare(&model, context.clone(), op).unwrap(),
        context,
    )
}

fn approve(p: &Prepared, key: &Ed25519KeyPair) -> Vec<u8> {
    sign_for(p, key, "COMPUTE", "1")
}

fn sign_for(p: &Prepared, key: &Ed25519KeyPair, purpose: &str, session: &str) -> Vec<u8> {
    let request: Value = serde_json::from_slice(&p.approval_request()).unwrap();
    let plan = &request["plan"];
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../spec/fixtures/canonical/approval-receipt-v3.json"
    ))
    .unwrap();
    let mut a = corpus["objects"][0]["value"].clone();
    for k in [
        "model_digest",
        "program_digest",
        "consent_digest",
        "key_context_digest",
        "evidence_policy_digest",
    ] {
        a[k] = plan[k].clone();
    }
    a["plan_digest"] = request["operation"]["plan_ref"]["plan_digest"].clone();
    a["subject_digest"] = a["plan_digest"].clone();
    a["purpose"] = json!(purpose);
    a["session_epoch"] = json!(session);
    for field in ["logical_job_id", "operation_id"] {
        a[field] = request["operation"][field].clone();
    }
    a["subject_kind"] = json!("plan");
    a["expires_unix_ms"] = request["operation"]["deadline_unix_ms"].clone();
    let mut h = corpus["objects"][0]["envelope"].clone();
    h.as_object_mut().unwrap().remove("signature");
    h["payload_digest"] = json!(digest("approval/v3", a.to_string().as_bytes()));
    let mut msg = b"kryvola/signature/approval/v3\0".to_vec();
    for s in [h.to_string(), a.to_string()] {
        msg.extend((s.len() as u64).to_le_bytes());
        msg.extend(s.as_bytes());
    }
    h["signature"] = json!(B64.encode(key.sign(&msg).as_ref()));
    json!({"assurance":"CONFIDENTIALITY_ONLY","approval":a,"envelope":h})
        .to_string()
        .into_bytes()
}

#[test]
fn retry_after_committed_admission() {
    exercise(Encrypted {
        evaluation: vec![7; 4194305],
        ciphertext: vec![2; 40],
    });
}

#[test]
#[ignore = "disposable installed owner and Secret Service fixture"]
fn real_owner() {
    exercise(
        Encrypted::encrypt(Path::new("/owner"), Path::new("/state"), "test", [17, 255]).unwrap(),
    );
}

fn exercise(encrypted: Encrypted) {
    let p = prepare(encrypted);
    let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let public = key.public_key().as_ref();
    let signed = approve(&p, &key);
    assert!(p.authorize(&signed, &[1; 32]).is_err());
    let request = p.authorize(&signed, public).unwrap();
    let other = prepare(Encrypted {
        evaluation: vec![8; 32],
        ciphertext: vec![9; 32],
    });
    let wrong = approve(&other, &key);
    assert!(p.authorize(&wrong, public).is_err());
    println!("different signed plan denied");
    let conflict = other.authorize(&wrong, public).unwrap();
    let dir = tempfile::tempdir_in(".").unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = dir.path().canonicalize().unwrap();
    let socket = root.join("control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let client = Client {
        socket,
        daemon_uid: rustix::process::geteuid().as_raw(),
    };
    let mut db = Database::open(&root).unwrap();
    db.write(initialize).unwrap();
    let store = Store::open(&root, 128 << 20).unwrap();
    let policy = ComputePolicy {
        trust: kryvola_protocol::Trust {
            key: public,
            signer: "owner-1",
            key_epoch: "1",
            key_id: "rfc8032-test-1",
        },
        policy_epoch: "2",
        session_epoch: "1",
        engine_digest: &"3".repeat(64),
        policy_digest: &"1".repeat(64),
    };
    let owner = Principal {
        tenant: "tenant-1",
        identity: "owner-1",
    };
    std::thread::scope(|s| {
        let server = s.spawn(|| {
            for (step,code) in [4,5,4,4,5,5,6,6].into_iter().enumerate() {
                let deadline=std::time::Instant::now()+std::time::Duration::from_secs(30);
                let mut stream=loop {
                    if let Ok((stream,_))=listener.accept(){break stream;}
                    assert!(std::time::Instant::now()<deadline,"missing command {step}");
                    std::thread::sleep(std::time::Duration::from_millis(1));
                };
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut header = [0; 2];
                stream.read_exact(&mut header).unwrap();
                assert_eq!(header, [code, 1]);
                if step==1 {
                    db.write(|tx|tx.execute_batch("CREATE TRIGGER fail BEFORE UPDATE OF ready ON inputs BEGIN SELECT RAISE(ABORT,'test'); END")).unwrap();
                }
                if step==6 {
                    stream.shutdown(std::net::Shutdown::Write).unwrap();
                    assert!(
                        owner
                            .receive_submission(&mut db, &store, &policy, code, stream)
                            .is_err()
                    );
                } else {
                    owner
                        .receive_submission(&mut db, &store, &policy, code, stream)
                        .unwrap();
                }
                if step==1 {
                    db.write(|tx|tx.execute_batch("DROP TRIGGER fail")).unwrap();
                }
            }
        });
        assert_eq!(
            client.submit(&request),
            Err(RuntimeCode::IdempotencyConflict)
        );
        println!("failed finalization denied");
        assert_eq!(client.submit(&conflict), Err(RuntimeCode::InvalidRequest));
        println!("conflicting key denied");
        assert_eq!(client.submit(&request), Err(RuntimeCode::Unavailable));
        println!("admission response lost");
        assert_eq!(client.resume(&request).unwrap().operation_id, "operation-1");
        server.join().unwrap();
    });
    let count = db
        .write(|tx| tx.query_row("SELECT count(*) FROM pending", [], |r| r.get::<_, i64>(0)))
        .unwrap();
    assert_eq!(count, 1);
    println!("operation-1 recovered, one pending operation");
}

#[test]
fn serial_requests_have_distinct_approved_identities() {
    let signer = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let mut identities = std::collections::BTreeSet::new();
    for i in [1, 2] {
        let (p, context) = serial(
            Encrypted {
                evaluation: vec![i; 128],
                ciphertext: vec![3; 40],
            },
            i,
        );
        let wire = sign_for(&p, &signer, "COMPUTE", "0");
        p.authorize(&wire, signer.public_key().as_ref()).unwrap();
        let other = sign_for(&p, &signer, "RELEASE", "0");
        let a: Value = serde_json::from_slice(&other).unwrap();
        for field in ["logical_job_id", "operation_id", "key_context_digest"] {
            assert!(identities.insert(a["approval"][field].clone().to_string()));
        }
        assert_eq!(
            a["approval"]["key_context_digest"],
            digest("key-context/v1", context.to_string().as_bytes())
        );
        assert!(p.authorize(&other, signer.public_key().as_ref()).is_err());
    }
}

#[path = "serial.rs"]
mod installed;
