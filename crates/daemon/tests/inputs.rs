use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use kryvola_daemon::{
    db::Database,
    store::{
        Staged, Store,
        inputs::{Principal, initialize, reconcile},
    },
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::{fs::PermissionsExt, net::UnixStream},
};

const OWNER: Principal<'static> = Principal {
    tenant: "tenant-1",
    identity: "owner-1",
};
fn hash(domain: &[u8], bytes: &[u8]) -> String {
    blake3::Hasher::new()
        .update(domain)
        .update(bytes)
        .finalize()
        .to_hex()
        .to_string()
}
fn chunk() -> blake3::Hash {
    blake3::Hasher::new()
        .update(b"kryvola/chunk/v1\0")
        .update(&0u64.to_le_bytes())
        .update(&4u64.to_le_bytes())
        .update(b"data")
        .finalize()
}
fn stage(store: &Store) -> Staged<'_> {
    let (mut writer, reader) = UnixStream::pair().unwrap();
    writer.write_all(b"data").unwrap();
    drop(writer);
    store
        .reserve(4)
        .unwrap()
        .chunk(4, *chunk().as_bytes(), reader)
        .unwrap()
        .finish()
        .unwrap()
}
fn fixture() -> (tempfile::TempDir, Database, Store, Value, Value) {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let mut db = Database::open(dir.path()).unwrap();
    db.write(initialize).unwrap();
    let store = Store::open(dir.path(), 8).unwrap();
    let corpus: Value =
        serde_json::from_str(include_str!("../../../spec/fixtures/canonical/corpus.json")).unwrap();
    let context = &corpus["objects"][3];
    let mut value = context["value"].clone();
    value["parameters"]["parameter_set_digest"] = json!(kryvola_plan::PARAMETERS);
    value["evaluation_key_blob_digest"] = json!(hash(b"kryvola/blob/v1\0", b"data"));
    let digest = hash(
        b"kryvola/key-context/v1\0",
        &serde_json::to_vec(&value).unwrap(),
    );
    let reference = json!({"schema_version":"1","tenant_scope":OWNER.tenant,"key_context_id":value["key_context_id"],"key_epoch":value["key_epoch"],"key_context_digest":json!(digest),"immutable_version":"v1"});
    let registration = json!({"schema_version":"1","key_context_ref":reference,"key_context_base64url":B64.encode(serde_json::to_vec(&value).unwrap())});
    OWNER
        .register(&mut db, &serde_json::to_vec(&registration).unwrap())
        .unwrap();
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../spec/fixtures/canonical/modular-v2.json"
    ))
    .unwrap();
    let mut m = fixture["objects"][0]["value"].clone();
    m["tenant_scope"] = json!(OWNER.tenant);
    m["key_context_digest"] = json!(digest).clone();
    m["parameters"] = value["parameters"].clone();
    m["native_codec_version"] = value["native_codec_version"].clone();
    m["full_blob_digest"] = json!(hash(b"kryvola/blob/v1\0", b"data"));
    m["ordered_chunk_entries"][0]["chunk_digest"] = json!(chunk().to_hex().as_str());
    (dir, db, store, reference, m)
}

#[test]
fn rejects_cross_context_or_wrong_owner_before_link() {
    let (dir, mut db, store, reference, m) = fixture();
    let foreign = Principal {
        identity: "foreign",
        ..OWNER
    };
    let mut wrong_key = m.clone();
    wrong_key["artifact_kind"] = json!("EVALUATION_KEY");
    wrong_key["full_blob_digest"] = json!("0".repeat(64));
    assert!(
        OWNER
            .upload(&mut db, stage(&store), &reference, &canonical(&wrong_key))
            .is_err()
    );
    let pending = db
        .write(|tx| tx.query_row("SELECT count(*) FROM inputs", [], |r| r.get::<_, i64>(0)))
        .unwrap();
    assert_eq!(pending, 0);
    for (actor, field, change) in [
        (&foreign, "/producer_identity", "foreign"),
        (&OWNER, "/native_codec_version", "wrong"),
        (&OWNER, "/parameters/message_modulus", "8"),
        (&OWNER, "/producer_identity", "foreign"),
        (&OWNER, "/tenant_scope", "foreign"),
        (
            &OWNER,
            "/key_context_digest",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
    ] {
        let mut bad = m.clone();
        *bad.pointer_mut(field).unwrap() = json!(change);
        let bytes = serde_json::to_vec(&bad).unwrap();
        assert!(
            actor
                .upload(&mut db, stage(&store), &reference, &bytes)
                .is_err(),
            "{field}"
        );
        assert!(
            !dir.path()
                .join(hash(b"kryvola/manifest/v2\0", &bytes))
                .exists()
        );
    }
}

#[test]
fn crash_after_link_reconciles_verified_bytes_only() {
    let (dir, mut db, store, reference, m) = fixture();
    let bytes = serde_json::to_vec(&m).unwrap();
    let id = hash(b"kryvola/manifest/v2\0", &bytes);
    db.write(|tx|tx.execute_batch("CREATE TEMP TRIGGER fail BEFORE UPDATE OF ready ON inputs BEGIN SELECT RAISE(ABORT,'interrupt'); END")).unwrap();
    assert!(
        OWNER
            .upload(&mut db, stage(&store), &reference, &bytes)
            .is_err()
    );
    assert!(dir.path().join(&id).exists());
    drop(db);
    drop(store);
    let mut db = Database::open(dir.path()).unwrap();
    let store = Store::open(dir.path(), 8).unwrap();
    let path = dir.path().join(&id);
    let hidden = dir.path().join("missing");
    fs::rename(&path, &hidden).unwrap();
    assert_eq!(reconcile(&mut db, &store, 0).unwrap().restored, 0);
    fs::rename(&hidden, &path).unwrap();
    assert_eq!(reconcile(&mut db, &store, 0).unwrap().restored, 1);
    for _ in 0..2 {
        assert_eq!(
            OWNER
                .upload(&mut db, stage(&store), &reference, &bytes)
                .unwrap(),
            id
        );
    }
    let counts=db.write(|tx|tx.query_row("SELECT (SELECT count(*) FROM inputs WHERE ready=1),(SELECT count(*) FROM operations),(SELECT count(*) FROM pending)",[],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?)))).unwrap();
    assert_eq!(counts, (1, 0, 0));
}

#[test]
fn bounded_restart_scan_advances_past_invalid_files() {
    let (dir, mut db, store, reference, mut manifest) = fixture();
    db.write(|tx|tx.execute_batch("CREATE TEMP TRIGGER fail BEFORE UPDATE OF ready ON inputs BEGIN SELECT RAISE(ABORT,'interrupt'); END")).unwrap();
    for i in 1..=9 {
        manifest["shape"] = json!([i.to_string()]);
        let bytes = serde_json::to_vec(&manifest).unwrap();
        assert!(
            OWNER
                .upload(&mut db, stage(&store), &reference, &bytes)
                .is_err()
        );
        if i == 1 {
            let file = dir.path().join(hash(b"kryvola/manifest/v2\0", &bytes));
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
            fs::write(&file, b"oops").unwrap();
            fs::set_permissions(file, fs::Permissions::from_mode(0o400)).unwrap();
        }
    }
    drop(db);
    let mut db = Database::open(dir.path()).unwrap();
    let first = reconcile(&mut db, &store, 0).unwrap();
    assert_eq!((first.restored, first.unresolved), (7, 1));
    let next = reconcile(&mut db, &store, first.last_sequence).unwrap();
    assert_eq!((next.restored, next.unresolved), (1, 0));
    let repeat = reconcile(&mut db, &store, 0).unwrap();
    assert_eq!((repeat.restored, repeat.unresolved), (0, 1));
}

fn canonical(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}
#[test]
fn signed_admission_requires_both_files_and_commits_pins_with_work() {
    use kryvola_daemon::store::inputs::ComputePolicy;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let (dir, mut db, store, reference, mut m) = fixture();
    m["shape"] = json!(["2"]);
    let input = OWNER
        .upload(&mut db, stage(&store), &reference, &canonical(&m))
        .unwrap();
    m["artifact_kind"] = json!("EVALUATION_KEY");
    let eval = OWNER
        .upload(&mut db, stage(&store), &reference, &canonical(&m))
        .unwrap();
    let consent: Value = serde_json::from_str(include_str!(
        "../../../spec/generated/fixtures/fhe-q1-consent.json"
    ))
    .unwrap();
    let mut plan: Value = serde_json::from_str(include_str!("../../plan/tests/plan.json")).unwrap();
    plan["tenant_scope"] = json!(OWNER.tenant);
    plan["key_context_digest"] = reference["key_context_digest"].clone();
    plan["input_manifest_digests"] = json!([input]);
    plan["consent_digest"] = json!(hash(b"kryvola/blob/v1\0", &canonical(&consent)));
    let digest = hash(b"kryvola/plan/v2\0", &canonical(&plan));
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../spec/fixtures/canonical/approval-receipt-v3.json"
    ))
    .unwrap();
    let mut approval = corpus["objects"][0]["value"].clone();
    for field in [
        "tenant_scope",
        "key_context_digest",
        "consent_digest",
        "model_digest",
        "program_digest",
        "evidence_policy_digest",
    ] {
        approval[field] = plan[field].clone();
    }
    approval["plan_digest"] = json!(digest);
    approval["subject_digest"] = json!(digest);
    approval["subject_kind"] = json!("plan");
    approval["purpose"] = json!("COMPUTE");
    let controls: Value = serde_json::from_str(include_str!(
        "../../../spec/generated/fixtures/control.json"
    ))
    .unwrap();
    let mut op = controls["Operation"].clone();
    for field in ["workflow_epoch", "policy_digest", "tenant_scope"] {
        op[field] = approval[field].clone();
    }
    op["plan_ref"]["tenant_scope"] = json!(OWNER.tenant);
    op["disclosure_identity"]["tenant_scope"] = json!(OWNER.tenant);
    op["plan_ref"]["plan_digest"] = json!(digest);
    op["key_context_ref"] = reference;
    op["deadline_unix_ms"] = json!("4102444800000");
    let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let mut header = corpus["objects"][0]["envelope"].clone();
    header.as_object_mut().unwrap().remove("signature");
    let id = hash(b"kryvola/approval/v3\0", &canonical(&approval));
    header["payload_digest"] = json!(id);
    let mut message = b"kryvola/signature/approval/v3\0".to_vec();
    for data in [canonical(&header), canonical(&approval)] {
        message.extend((data.len() as u64).to_le_bytes());
        message.extend(data);
    }
    header["signature"] = json!(B64.encode(key.sign(&message).as_ref()));
    let registration = json!({"schema_version":"1","plan_ref":op["plan_ref"],"approval_digest":id,"plan_base64url":B64.encode(canonical(&plan)),"approval_base64url":B64.encode(canonical(&approval)),"consent_base64url":B64.encode(canonical(&consent)),"signature_base64url":B64.encode(canonical(&header))});
    let request = json!({"schema_version":"1","operation":op,"approval_digest":id,"evaluation_key_manifest_digest":eval,"input_manifest_digests":[input]});
    let policy = ComputePolicy {
        trust: kryvola_protocol::Trust {
            key: key.public_key().as_ref(),
            key_id: "rfc8032-test-1",
            key_epoch: "1",
            signer: "owner-1",
        },
        policy_digest: approval["policy_digest"].as_str().unwrap(),
        policy_epoch: "2",
        session_epoch: "1",
        engine_digest: plan["engine_digest"].as_str().unwrap(),
    };
    let submit = |db: &mut Database, body: &Value, reg: &Value| {
        OWNER.admit_verified(
            db,
            &store,
            &policy,
            &canonical(body),
            &canonical(reg),
            || Some(1),
        )
    };
    let mut changed = request.clone();
    changed["approval_digest"] = json!("f".repeat(64));
    assert!(submit(&mut db, &changed, &registration).is_err());
    let mut altered = registration.clone();
    altered["plan_base64url"] = json!(B64.encode(b"{}"));
    assert!(submit(&mut db, &request, &altered).is_err());
    let mut wrong_signature = registration.clone();
    header["signature"] = json!(B64.encode([0; 64]));
    wrong_signature["signature_base64url"] = json!(B64.encode(canonical(&header)));
    assert!(submit(&mut db, &request, &wrong_signature).is_err());
    assert!(
        OWNER
            .admit_verified(
                &mut db,
                &store,
                &policy,
                &canonical(&request),
                &canonical(&registration),
                || Some(u64::MAX)
            )
            .is_err()
    );
    let path = dir.path().join(&input);
    let hidden = dir.path().join("hidden");
    fs::rename(&path, &hidden).unwrap();
    assert!(submit(&mut db, &request, &registration).is_err());
    fs::rename(&hidden, &path).unwrap();
    let counts = |db: &mut Database| {
        db.write(|tx| {
            tx.query_row(
                "SELECT (SELECT count(*) FROM operations),
                (SELECT count(*) FROM pending),(SELECT count(*) FROM pins)",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
        })
        .unwrap()
    };
    db.write(|tx| {
        tx.execute_batch(
            "CREATE TRIGGER fail BEFORE INSERT ON pins BEGIN SELECT RAISE(ABORT,'test'); END",
        )
    })
    .unwrap();
    assert!(submit(&mut db, &request, &registration).is_err());
    assert_eq!(counts(&mut db), (0, 0, 0));
    db.write(|tx| tx.execute_batch("DROP TRIGGER fail"))
        .unwrap();
    let deliver = |db: &mut Database, approval: &Value, lost: bool| {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        for v in [&request, approval] {
            let frame = canonical(v);
            writer
                .write_all(&(frame.len() as u32).to_le_bytes())
                .unwrap();
            writer.write_all(&frame).unwrap();
        }
        writer.shutdown(std::net::Shutdown::Write).unwrap();
        if lost {
            drop(writer);
            assert!(
                OWNER
                    .receive_submission(db, &store, &policy, 6, reader)
                    .is_err()
            );
            return Value::Null;
        }
        OWNER
            .receive_submission(db, &store, &policy, 6, reader)
            .unwrap();
        serde_json::from_reader(writer).unwrap()
    };
    assert_eq!(
        deliver(&mut db, &wrong_signature, false)["code"],
        "INVALID_REQUEST"
    );
    assert_eq!(counts(&mut db), (0, 0, 0));
    deliver(&mut db, &registration, true);
    assert_eq!(counts(&mut db), (1, 1, 2));
    assert_eq!(
        deliver(&mut db, &registration, false)["operation_id"],
        "operation-1"
    );
    assert_eq!(counts(&mut db), (1, 1, 2));
    for _ in 0..2 {
        assert_eq!(
            submit(&mut db, &request, &registration).unwrap(),
            "operation-1"
        );
        assert_eq!(counts(&mut db), (1, 1, 2));
    }
}

use kryvola_daemon::store::retention::{Mode, scan};

#[test]
fn report_only_and_repeated_sweep() {
    let (dir, mut db, store, reference, m) = fixture();
    let id = OWNER
        .upload(&mut db, stage(&store), &reference, &canonical(&m))
        .unwrap();
    assert_eq!(scan(&mut db, 0).unwrap().eligible(), 0);
    let foreign = Principal {
        identity: "foreign",
        ..OWNER
    };
    assert!(foreign.abandon(&mut db, &id).is_err());
    OWNER.abandon(&mut db, &id).unwrap();
    let batch = scan(&mut db, 0).unwrap();
    assert_eq!(batch.eligible(), 1);
    assert_eq!(batch.apply(&mut db, &store, Mode::default()).unwrap(), 0);
    assert!(dir.path().join(&id).exists());
    assert_eq!(batch.apply(&mut db, &store, Mode::Authorized).unwrap(), 1);
    assert!(!dir.path().join(&id).exists());
    assert_eq!(batch.apply(&mut db, &store, Mode::Authorized).unwrap(), 0);
    assert_eq!(scan(&mut db, 0).unwrap().eligible(), 0);
}

#[test]
fn late_pins_survive_restart_and_invalidate_scan() {
    let (dir, mut db, store, reference, m) = fixture();
    let id = OWNER
        .upload(&mut db, stage(&store), &reference, &canonical(&m))
        .unwrap();
    OWNER.abandon(&mut db, &id).unwrap();
    let batch = scan(&mut db, 0).unwrap();
    assert_eq!(batch.eligible(), 1);
    let mut writer = Database::open(dir.path()).unwrap();
    writer.write(|tx|tx.execute_batch("INSERT INTO operations SELECT tenant,'op','key',principal,reference,'test',x'00' FROM inputs")).unwrap();
    for kind in ["workflow", "selected", "disclosed", "owner"] {
        writer
            .write(|tx| {
                tx.execute(
                    "INSERT INTO pins VALUES ('tenant-1','op',?1,?2,'0')",
                    [&id, kind],
                )
            })
            .unwrap();
        drop(db);
        db = Database::open(dir.path()).unwrap();
        assert_eq!(batch.apply(&mut db, &store, Mode::Authorized).unwrap(), 0);
        assert_eq!(scan(&mut db, 0).unwrap().eligible(), 0);
        assert!(dir.path().join(&id).exists());
        writer
            .write(|tx| tx.execute("DELETE FROM pins", []))
            .unwrap();
    }
    OWNER
        .upload(&mut db, stage(&store), &reference, &canonical(&m))
        .unwrap();
    assert_eq!(batch.apply(&mut db, &store, Mode::Authorized).unwrap(), 0);
    assert!(dir.path().join(&id).exists());
}

#[test]
fn interrupted_sweep_is_resumable_and_scans_are_bounded() {
    let (dir, mut db, store, reference, mut m) = fixture();
    for i in 1..=5 {
        m["shape"] = json!([i.to_string()]);
        let id = OWNER
            .upload(&mut db, stage(&store), &reference, &canonical(&m))
            .unwrap();
        OWNER.abandon(&mut db, &id).unwrap();
    }
    let batch = scan(&mut db, 0).unwrap();
    assert_eq!(batch.eligible(), 4);
    assert_eq!(scan(&mut db, batch.cursor()).unwrap().eligible(), 1);
    db.write(|tx|tx.execute_batch("CREATE TEMP TRIGGER fail BEFORE DELETE ON tombstones BEGIN SELECT RAISE(ABORT,'test'); END")).unwrap();
    assert!(batch.apply(&mut db, &store, Mode::Authorized).is_err());
    drop(db);
    let mut db = Database::open(dir.path()).unwrap();
    for _ in 0..3 {
        scan(&mut db, 0)
            .unwrap()
            .apply(&mut db, &store, Mode::Authorized)
            .unwrap();
    }
    assert_eq!(scan(&mut db, 0).unwrap().eligible(), 0);
    assert_eq!(
        db.write(|tx| tx.query_row("SELECT count(*) FROM inputs", [], |r| r.get::<_, i64>(0)))
            .unwrap(),
        0
    );
}

#[test]
fn sweep_refuses_another_store_with_identical_bytes() {
    let (_first, mut db, store, reference, m) = fixture();
    let id = OWNER
        .upload(&mut db, stage(&store), &reference, &canonical(&m))
        .unwrap();
    let (other, mut another, wrong, reference, m) = fixture();
    assert_eq!(
        OWNER
            .upload(&mut another, stage(&wrong), &reference, &canonical(&m))
            .unwrap(),
        id
    );
    OWNER.abandon(&mut db, &id).unwrap();
    let batch = scan(&mut db, 0).unwrap();
    assert!(batch.apply(&mut db, &wrong, Mode::Authorized).is_err());
    assert!(other.path().join(&id).exists());
    assert_eq!(batch.apply(&mut db, &store, Mode::Authorized).unwrap(), 1);
}

#[test]
fn streamed_finalization_never_accepts_incomplete_or_extra_bytes() {
    let (_root, mut db, store, reference, mut m) = fixture();
    m["ordered_chunk_entries"] = json!([]);
    for (i, pair) in b"data".chunks(2).enumerate() {
        let digest = blake3::Hasher::new()
            .update(b"kryvola/chunk/v1\0")
            .update(&(i as u64).to_le_bytes())
            .update(&2u64.to_le_bytes())
            .update(pair)
            .finalize();
        m["ordered_chunk_entries"]
            .as_array_mut()
            .unwrap()
            .push(json!({
            "index":i.to_string(),"byte_length":"2","byte_offset":(i*2).to_string(),
            "chunk_digest":digest.to_hex().as_str()}));
    }
    let policy = kryvola_daemon::store::inputs::ComputePolicy {
        trust: kryvola_protocol::Trust {
            key: &[8; 32],
            signer: "owner-1",
            key_id: "key-1",
            key_epoch: "1",
        },
        policy_digest: "",
        policy_epoch: "1",
        session_epoch: "0",
        engine_digest: "",
    };
    for (body, ok) in [
        (b"dat".as_slice(), false),
        (b"data!".as_slice(), false),
        (b"data".as_slice(), true),
    ] {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        for v in [&reference, &m] {
            let frame = canonical(v);
            writer
                .write_all(&(frame.len() as u32).to_le_bytes())
                .unwrap();
            writer.write_all(&frame).unwrap();
        }
        writer.write_all(body).unwrap();
        writer.shutdown(std::net::Shutdown::Write).unwrap();
        OWNER
            .receive_submission(&mut db, &store, &policy, 5, reader)
            .unwrap();
        let reply: Value = serde_json::from_reader(writer).unwrap();
        if ok {
            assert_eq!(
                reply["manifest_digest"],
                hash(b"kryvola/manifest/v2\0", &canonical(&m))
            );
        } else {
            assert!(reply.get("code").is_some());
        }
        let n: i64 = db
            .write(|tx| {
                tx.query_row("SELECT count(*) FROM inputs WHERE ready=1", [], |r| {
                    r.get(0)
                })
            })
            .unwrap();
        assert_eq!(n, i64::from(ok));
    }
}
