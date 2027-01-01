use super::*;
use crate::attempt::selection::Selected;
use kryvola_oracle::Model;
use std::sync::Barrier;

struct Race {
    root: tempfile::TempDir,
    db: Database,
    store: Store,
    lease: Lease,
    candidates: Vec<Selected>,
    steps: Vec<Value>,
}

impl Race {
    fn new() -> Self {
        let (root, mut db, store, lease, _) = fixture();
        let data = Self::register(&mut db);
        Self::complete(root, db, store, lease, &["1-1", "1-2"], data)
    }
    fn register(db: &mut Database) -> (Value, Value) {
        let owner = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let mut output: Value = serde_json::from_slice(&manifest("engine-1")).unwrap();
        output["shape"] = json!(["2"]);
        output["parameters"]["parameter_set_digest"] = json!(kryvola_plan::PARAMETERS);
        let claim = registration(db, &owner, &output);
        (output, claim)
    }
    fn complete(
        root: tempfile::TempDir,
        db: Database,
        store: Store,
        lease: Lease,
        names: &[&str],
        (output, mut claim): (Value, Value),
    ) -> Self {
        let mut race = Self {
            root,
            db,
            store,
            lease: Lease {
                attempt: lease.attempt.clone(),
                expires: lease.expires,
            },
            candidates: vec![],
            steps: vec![],
        };
        // Claim combines authorization and ensure in one transaction.
        let mut state = race.snapshot();
        state["attempts"][0]["until"] = Value::Null;
        state["attempts"][0]["intent"] = json!(false);
        race.steps
            .push(json!({"action":"workflow-authorize","outcome":"AUTHORIZED","state":state}));
        race.record("ensure:1", "ENSURED");
        let owner = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let engine = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        let policy = ReceiptPolicy {
            engine: trust(&engine, "engine-1"),
            release_key: &[9; 32],
            capability: &"ab".repeat(32),
            compute: ComputePolicy {
                trust: trust(&owner, "owner-1"),
                policy_digest: &"d".repeat(64),
                policy_epoch: "2",
                session_epoch: "0",
                engine_digest: &"3".repeat(64),
            },
        };
        for &name in names {
            let (peer, mut remote) = Peer::fixture(Role::Worker);
            let exec = Execution::bind(&mut race.db, operation(), &lease, name, &peer).unwrap();
            race.record("launch:1", "LAUNCHED");
            let mut grants = Grants::default();
            let token = grants.issue(exec.write_scope(), lease.expires).unwrap();
            remote.write_all(b"data").unwrap();
            remote.shutdown(Shutdown::Write).unwrap();
            let digest = exec
                .receive(
                    &mut race.db,
                    &race.store,
                    &mut grants,
                    &token,
                    &bytes(&output),
                )
                .unwrap();
            claim["execution_id"] = json!(name);
            let wire = request(&engine, &claim, &exec.upload);
            let receipt = exec
                .commit_receipt(&mut race.db, &race.store, &policy, &wire)
                .unwrap();
            race.candidates.push(Selected {
                execution: name.into(),
                upload: exec.upload,
                digest,
                receipt,
            });
            race.record(&format!("complete:{name}"), "COMPLETED");
        }
        race
    }

    fn snapshot(&mut self) -> Value {
        self.db.write(|tx|{
            let (epoch,fence,expires,retired,pending):(i64,i64,i64,bool,bool)=tx.query_row(
                "SELECT epoch,fence,expires,retired,EXISTS(SELECT 1 FROM pending) FROM attempts",[],
                |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
            assert_eq!(u64::try_from(expires).unwrap(),self.lease.expires);
            let mut q=tx.prepare("SELECT execution,r.digest IS NOT NULL FROM executions
                LEFT JOIN receipts r USING(execution) ORDER BY execution")?;
            let executions=q.query_map([],|r|{
                let id:String=r.get(0)?;
                let done:bool=r.get(1)?;
                Ok(json!({"id":id,"epoch":epoch,"fence":fence,"done":done}))
            })?.collect::<Result<Vec<_>>>()?;
            let selected=operation().selected(tx)?.map(|s|json!({"id":s.execution,"epoch":epoch,"fence":fence}));
            Ok(json!({"now":u8::from(retired),"attempts":[{"epoch":epoch,"fence":fence,
                "until":1,"retired":retired,"intent":pending}],"executions":executions,"selected":selected}))
        }).unwrap()
    }
    fn record(&mut self, action: &str, outcome: &str) {
        let state = self.snapshot();
        self.steps
            .push(json!({"action":action,"outcome":outcome,"state":state}));
    }
    fn choose(&mut self, index: usize) -> Result<Selected> {
        operation().select(&mut self.db, &self.store, &self.candidates[index], clock)
    }
}

#[test]
fn concurrent_selection_matches_oracle() {
    let mut race = Race::new();
    let mut other = Database::open(race.root.path()).unwrap();
    let gate = Barrier::new(2);
    let results = std::thread::scope(|s| {
        let run = |db: &mut Database, index: usize| {
            gate.wait();
            // A lock timeout has no model outcome. Retry the entire decision
            // from a fresh transaction, never treating contention as conflict.
            let select = |db: &mut Database| {
                operation().select(db, &race.store, &race.candidates[index], clock)
            };
            let mut result = select(db);
            for _ in 0..5 {
                if result.as_ref().err().and_then(Error::sqlite_error_code)
                    != Some(rusqlite::ErrorCode::DatabaseBusy)
                {
                    break;
                }
                result = select(db);
            }
            result
        };
        let a = s.spawn(move || run(&mut other, 0));
        let b = run(&mut race.db, 1);
        [a.join().unwrap(), b]
    });
    let winner = usize::from(results[1].is_ok());
    let loser = 1 - winner;
    assert_eq!(results[winner].as_ref().unwrap(), &race.candidates[winner]);
    assert!(
        matches!(results[loser], Err(Error::InvalidQuery)),
        "{results:?}"
    );
    // Acknowledge pending work and select are atomic. Linearize the two
    // model actions at the winning commit, before the rejected writer.
    let mut ack = race.snapshot();
    ack["selected"] = Value::Null;
    race.steps
        .push(json!({"action":"ack:1","outcome":"ACKNOWLEDGED","state":ack}));
    let select = |i: usize| format!("select:1-{}", i + 1);
    race.record(&select(winner), "SELECTED");
    race.record(&select(loser), "CONFLICT");
    assert_eq!(race.choose(winner).unwrap(), race.candidates[winner]);
    race.record(&select(winner), "SELECTED");
    assert!(
        !race
            .db
            .write(|tx| operation().current(tx, &race.lease.attempt, race.lease.expires))
            .unwrap()
    );
    race.record("tick", "TIME_ADVANCED");
    race.db = Database::open(race.root.path()).unwrap();
    assert_eq!(
        race.db
            .write(|tx| operation().selected(tx))
            .unwrap()
            .unwrap(),
        race.candidates[winner]
    );
    race.record("lookup", "SELECTED");
    let actions = [
        "workflow-authorize",
        "ensure:1",
        "launch:1",
        "complete:1-1",
        "launch:1",
        "complete:1-2",
        "ack:1",
        &select(winner),
        &select(loser),
        &select(winner),
        "tick",
        "lookup",
    ];
    let trace = json!({"model":"attempts","format":"kryvola-state-trace-v1",
        "oracle_sha256":"10e8edebd861aa18a75e3ce80efb6af8c97b17aefea459cd9cf97807e3bde9ee",
        "steps":race.steps});
    Model::Attempts.check(&trace, &actions).unwrap();
}

#[test]
fn both_orders_preserve_pins_and_winner() {
    for first in [0, 1] {
        let mut race = Race::new();
        let expected = race.candidates[first].clone();
        race.candidates[first].receipt = race.candidates[1 - first].receipt.clone();
        assert!(race.choose(first).is_err());
        race.candidates[first] = expected.clone();
        race.db
            .write(|tx| {
                tx.execute_batch(
                    "CREATE TRIGGER interrupt AFTER DELETE ON pending
            BEGIN SELECT RAISE(ABORT,'test'); END",
                )
            })
            .unwrap();
        assert!(race.choose(first).is_err());
        assert!(
            race.db
                .write(|tx| operation().selected(tx))
                .unwrap()
                .is_none()
        );
        race.db
            .write(|tx| tx.execute_batch("DROP TRIGGER interrupt"))
            .unwrap();
        assert_eq!(race.choose(first).unwrap(), expected);
        assert!(race.choose(1 - first).is_err());
        assert!(operation().claim(&mut race.db, "primary", clock).is_err());
        assert!(
            operation()
                .claim(&mut race.db, "fresh", || Some(race.lease.expires))
                .is_err()
        );
        assert_eq!(
            operation()
                .select(&mut race.db, &race.store, &expected, || Some(
                    race.lease.expires
                ))
                .unwrap(),
            expected
        );
        let pins: i64 = race
            .db
            .write(|tx| tx.query_row("SELECT count(*) FROM pins", [], |r| r.get(0)))
            .unwrap();
        assert_eq!(pins, 1);
        assert!(
            race.db
                .write(|tx| tx.execute(
                    "DELETE FROM receipts WHERE execution=?1",
                    [&expected.execution]
                ))
                .is_err()
        );
    }
}

#[test]
fn expiry_cancellation_and_missing_output_prevent_selection() {
    for cancel in [true, false] {
        let mut race = Race::new();
        let path = race.root.path().join(&race.candidates[0].digest);
        let hidden = race.root.path().join("hidden");
        std::fs::rename(&path, &hidden).unwrap();
        assert!(race.choose(0).is_err());
        std::fs::rename(hidden, path).unwrap();
        if cancel {
            operation().cancel(&mut race.db, "cancel").unwrap();
        } else {
            assert!(
                operation()
                    .select(&mut race.db, &race.store, &race.candidates[0], || Some(
                        race.lease.expires
                    ))
                    .is_err()
            );
        }
        assert!(race.choose(1).is_err());
        assert!(
            race.db
                .write(|tx| operation().selected(tx))
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn signed_candidate_cannot_follow_a_changed_fence() {
    let mut race = Race::new();
    race.db
        .write(|tx| tx.execute("UPDATE attempts SET fence=fence+1", []))
        .unwrap();
    assert!(race.choose(0).is_err());
    assert!(
        race.db
            .write(|tx| operation().selected(tx))
            .unwrap()
            .is_none()
    );
}

#[path = "release.rs"]
mod release;
