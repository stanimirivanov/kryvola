use super::*;
use crate::attempt::release::{Decision, ReleasePolicy};
use kryvola_protocol::verify_release;

struct Case {
    race: Race,
    owner: Ed25519KeyPair,
    engine: Ed25519KeyPair,
    signer: Ed25519KeyPair,
    approval: Value,
    target: Selected,
}

impl Case {
    fn new() -> Self {
        Self::for_race(Race::new())
    }
    fn for_race(mut race: Race) -> Self {
        let target = race.choose(0).unwrap();
        Self::with_target(race, target)
    }
    fn with_target(mut race: Race, target: Selected) -> Self {
        let raw: Vec<u8> = race
            .db
            .write(|tx| tx.query_row("SELECT registration FROM approvals", [], |r| r.get(0)))
            .unwrap();
        let reg: Value = serde_json::from_slice(&raw).unwrap();
        let mut approval: Value = serde_json::from_slice(
            &B64.decode(reg["approval_base64url"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        approval["purpose"] = json!("RELEASE");
        approval["expires_unix_ms"] = json!("4102444800000");
        let key = |i| Ed25519KeyPair::from_seed_unchecked(&[i; 32]).unwrap();
        Self {
            race,
            owner: key(7),
            engine: key(8),
            signer: key(9),
            approval,
            target,
        }
    }
    fn wire(&self) -> Vec<u8> {
        let (_, sig) = signed(&self.owner, &self.approval);
        let envelope: Value = serde_json::from_slice(&B64.decode(sig).unwrap()).unwrap();
        bytes(
            &json!({"approval":self.approval,"assurance":"CONFIDENTIALITY_ONLY","envelope":envelope}),
        )
    }
    fn commit(&mut self) -> Result<Decision> {
        self.submit(&self.wire(), clock)
    }
    fn submit(&mut self, wire: &[u8], now: impl Fn() -> Option<u64>) -> Result<Decision> {
        let policy = ReleasePolicy {
            release: trust(&self.signer, "release-1"),
            engine: trust(&self.engine, "engine-1"),
            capability: &"ab".repeat(32),
            compute: ComputePolicy {
                trust: trust(&self.owner, "owner-1"),
                policy_digest: &"d".repeat(64),
                policy_epoch: "2",
                session_epoch: "0",
                engine_digest: &"3".repeat(64),
            },
        };
        policy.commit(
            &mut self.race.db,
            &operation(),
            &self.target,
            wire,
            |preimage| Ok(self.signer.sign(preimage).as_ref().to_vec()),
            now,
        )
    }
    fn count(&mut self) -> i64 {
        self.race
            .db
            .write(|tx| tx.query_row("SELECT count(*) FROM disclosures", [], |r| r.get(0)))
            .unwrap()
    }
    fn revoke(&mut self) {
        let id = signed(&self.owner, &self.approval).0;
        ReleasePolicy::revoke(&mut self.race.db, &id).unwrap();
    }
}

#[test]
fn disclosure_is_signed_pinned_and_replayed_once() {
    let mut c = Case::new();
    let decision = c.commit().unwrap();
    let verified = verify_release(
        &decision.payload,
        &decision.signature,
        "tenant-1",
        &trust(&c.signer, "release-1"),
    )
    .unwrap();
    assert_eq!(decision.id, verified.disclosure_id);
    let value: Value = serde_json::from_slice(&decision.payload).unwrap();
    assert_eq!(value["recipient"], "owner-1");
    assert_eq!(value["receipt_digest"], c.target.receipt);
    assert_eq!(value["output_manifest_digest"], c.target.digest);
    c.race.db = Database::open(c.race.root.path()).unwrap();
    assert_eq!(c.commit().unwrap(), decision);
    assert!(
        c.race
            .db
            .write(|tx| tx.execute("DELETE FROM selected", []))
            .is_err()
    );
    c.approval["valid_from_unix_ms"] = json!("1");
    assert!(c.commit().is_err());
    c.approval["valid_from_unix_ms"] = json!("0");
    c.revoke();
    assert!(c.commit().is_err());
    assert_eq!(c.count(), 1);
}

#[test]
fn release_rechecks_current_policy_and_exact_receipt() {
    let mut c = Case::new();
    for (field, wrong) in [
        ("recipient", json!("foreign")),
        ("policy_epoch", json!("9")),
        ("purpose", json!("COMPUTE")),
        ("expires_unix_ms", json!("1")),
        ("plan_digest", json!("f".repeat(64))),
        ("session_epoch", json!("1")),
    ] {
        let original = c.approval[field].clone();
        c.approval[field] = wrong;
        assert!(c.commit().is_err(), "{field}");
        c.approval[field] = original;
    }
    c.target = c.race.candidates[1].clone();
    assert!(c.commit().is_err());
    c.target = c.race.candidates[0].clone();
    c.target.digest = "f".repeat(64);
    assert!(c.commit().is_err());
    c.target = c.race.candidates[0].clone();
    std::mem::swap(&mut c.owner, &mut c.engine);
    assert!(c.commit().is_err());
    std::mem::swap(&mut c.owner, &mut c.engine);
    c.race
        .db
        .write(|tx| {
            tx.execute_batch(
                "CREATE TRIGGER interrupt AFTER INSERT ON disclosures
        BEGIN SELECT RAISE(ABORT,'test'); END",
            )
        })
        .unwrap();
    assert!(c.commit().is_err());
    c.race
        .db
        .write(|tx| tx.execute_batch("DROP TRIGGER interrupt"))
        .unwrap();
    assert_eq!(c.count(), 0);
    c.commit().unwrap();
}

#[test]
fn revoked_before_decision_and_cancelling_writer_win() {
    let mut c = Case::new();
    c.revoke();
    assert!(c.commit().is_err());
    assert_eq!(c.count(), 0);
    let mut c = Case::new();
    let mut writer = Database::open(c.race.root.path()).unwrap();
    std::thread::scope(|s| {
        let (ready, start) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel();
        let cancel = s.spawn(move || {
            writer.write(|tx| {
                operation().cancel_in_test(tx)?;
                ready.send(()).unwrap();
                wait.recv().unwrap();
                Ok(())
            })
        });
        start.recv().unwrap();
        assert_eq!(
            c.commit().unwrap_err().sqlite_error_code(),
            Some(rusqlite::ErrorCode::DatabaseBusy)
        );
        go.send(()).unwrap();
        cancel.join().unwrap().unwrap();
    });
    assert!(c.commit().is_err());
    assert_eq!(c.count(), 0);
}

#[test]
fn corrupted_owner_signature_or_expiry_during_signing_rolls_back() {
    let mut c = Case::new();
    let wire = c.wire();
    let mut bad: Value = serde_json::from_slice(&wire).unwrap();
    bad["envelope"]["signature"] = json!(B64.encode([0; 64]));
    assert!(c.submit(&bytes(&bad), clock).is_err());
    let now = std::cell::Cell::new(1);
    assert!(
        c.submit(&wire, || Some(now.replace(4102444800000)))
            .is_err()
    );
    assert_eq!(c.count(), 0);
    c.commit().unwrap();
}

#[path = "read.rs"]
mod read;

#[path = "recovery.rs"]
mod recovery;

#[test]
fn local_release_requires_the_selected_unit_and_independent_approval() {
    use crate::runner::Runtime;
    let mut c = Case::new();
    let instance = "1".repeat(32);
    let root = [3; 32];
    let seed = blake3::keyed_hash(
        &root,
        format!("kryvola/local-execution/v1\0{instance}").as_bytes(),
    );
    let engine = Ed25519KeyPair::from_seed_unchecked(seed.as_bytes()).unwrap();
    let engine_pin = Trust {
        key_id: &instance,
        ..trust(&engine, "engine-1")
    };
    let wire = c.wire();
    let wrong = Ed25519KeyPair::from_seed_unchecked(&[4; 32]).unwrap();
    let runtime = Runtime {
        compute: ComputePolicy {
            trust: trust(&c.owner, "owner-1"),
            policy_digest: &"d".repeat(64),
            policy_epoch: "2",
            session_epoch: "0",
            engine_digest: &"3".repeat(64),
        },
        engine_root: &root,
        release_key: c.signer.public_key().as_ref().try_into().unwrap(),
        capability: &"ab".repeat(32),
    };
    let deliver = |db: &mut Database, role, signer, approval: &[u8]| {
        let (peer, mut client) = Peer::fixture(role);
        client.write_all(&[8, 1]).unwrap();
        client
            .write_all(&(approval.len() as u32).to_le_bytes())
            .unwrap();
        client.write_all(approval).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        runtime
            .serve(db, peer, "tenant-1", &c.race.store, signer)
            .ok()?;
        serde_json::from_reader::<_, Value>(client).ok()
    };
    let db = &mut c.race.db;
    db.write(crate::supervisor::initialize).unwrap();
    let owner = Role::Owner;
    let signer = Some(&c.signer);
    assert!(deliver(db, Role::Worker, signer, &wire).is_none());
    assert!(deliver(db, owner, None, &wire).is_none());
    assert_eq!(
        deliver(db, owner, signer, &wire).unwrap()["code"],
        "FORBIDDEN"
    );
    db.write(|tx| {
        tx.execute(
            "INSERT INTO units(instance,run,parent,phase,epoch,fence)
        SELECT ?1,e.execution,e.parent,'DONE',a.epoch,a.fence FROM executions e
        JOIN attempts a ON a.execution=e.parent WHERE e.execution=?2",
            params![instance, c.target.execution],
        )?;
        let old: Vec<u8> = tx.query_row(
            "SELECT wire FROM receipts WHERE execution=?1",
            [&c.target.execution],
            |r| r.get(0),
        )?;
        let checked =
            kryvola_protocol::verify_receipt(&old, "tenant-1", &trust(&c.engine, "engine-1"))
                .unwrap();
        let claim = serde_json::from_slice(&checked.payload).unwrap();
        let raw =
            kryvola_protocol::sign_receipt(&claim, &c.target.upload, &engine, &engine_pin).unwrap();
        tx.execute(
            "UPDATE receipts SET wire=?1 WHERE execution=?2",
            params![raw, c.target.execution],
        )?;
        Ok(())
    })
    .unwrap();
    assert_eq!(
        deliver(db, owner, Some(&wrong), &wire).unwrap()["code"],
        "FORBIDDEN"
    );
    assert_eq!(
        deliver(db, owner, signer, b"{}").unwrap()["code"],
        "FORBIDDEN"
    );
    let count = db
        .write(|tx| {
            tx.query_row("SELECT count(*) FROM disclosures", [], |r| {
                r.get::<_, i64>(0)
            })
        })
        .unwrap();
    assert_eq!(count, 0);
    let value = deliver(db, owner, signer, &wire).unwrap();
    assert_eq!(value["release"]["output_manifest_digest"], c.target.digest);
    assert_eq!(value["receipt"]["execution_id"], c.target.execution);
    assert_eq!(value, deliver(db, owner, signer, &wire).unwrap());
    let request = json!({"schema_version":"1","tenant_scope":"tenant-1","recipient":"owner-1",
        "disclosure_id":value["disclosure_id"],"output_manifest_digest":c.target.digest});
    let read = |db: &mut Database, role, code, mode| {
        use std::io::Read;
        let (peer, mut client) = Peer::fixture(role);
        let wire = bytes(&request);
        client.write_all(&[code, 1]).unwrap();
        client
            .write_all(&(wire.len() as u32).to_le_bytes())
            .unwrap();
        client.write_all(&wire).unwrap();
        std::thread::scope(|s| {
            let task = s.spawn(|| runtime.serve(db, peer, "tenant-1", &c.race.store, None));
            let mut token = [0; 64];
            let mut response = Vec::new();
            if client.read_exact(&mut token).is_ok() {
                assert!(token.iter().all(u8::is_ascii_hexdigit));
                if mode == "wrong-token" {
                    token[0] = b'Z';
                }
                client.write_all(&token).unwrap();
                let mut echo = wire;
                if mode == "changed-scope" {
                    echo[0] = b' ';
                }
                client.write_all(&echo).unwrap();
                if mode == "surplus" {
                    client.write_all(&[0]).unwrap();
                }
                client.shutdown(Shutdown::Write).unwrap();
                client.read_to_end(&mut response).unwrap();
            }
            (task.join().unwrap().is_ok(), response)
        })
    };
    let (ok, manifest) = read(db, owner, 10, "valid");
    assert!(ok);
    assert_eq!(manifest_id(&manifest), c.target.digest);
    let (ok, raw) = read(db, owner, 9, "valid");
    assert!(ok);
    assert_eq!(
        raw,
        [
            &(manifest.len() as u32).to_le_bytes()[..],
            &manifest,
            b"data"
        ]
        .concat()
    );
    for code in [9, 10] {
        assert_eq!(read(db, Role::Worker, code, "valid"), (false, vec![]));
        for mode in ["wrong-token", "changed-scope", "surplus"] {
            assert_eq!(read(db, owner, code, mode), (false, vec![]));
        }
    }
    ReleasePolicy::revoke(db, value["release"]["approval_digest"].as_str().unwrap()).unwrap();
    for code in [9, 10] {
        assert_eq!(read(db, owner, code, "valid"), (false, vec![]));
    }
    assert_eq!(
        deliver(db, owner, signer, &wire).unwrap()["code"],
        "FORBIDDEN"
    );
    assert_eq!(c.count(), 1);
}

#[path = "recovery_start.rs"]
mod recovery_start;

#[path = "recovery_finish.rs"]
mod recovery_finish;

#[path = "cancel_cases.rs"]
mod cancel_cases;
