use super::super::recovery_start::prepare;
use super::*;
use crate::{
    attempt::workflow::{Effect, Report},
    pending::Scanner,
};
use std::time::Instant;

fn run(name: &str) {
    let (root, mut db, store, _) = pending_fixture();
    db.write(crate::supervisor::initialize).unwrap();
    let data = Race::register(&mut db);
    assert_eq!(
        Scanner::default()
            .poll(&mut db, Instant::now(), clock)
            .unwrap(),
        1
    );
    let lease = prepare(&mut db);
    let mut events = vec![];
    let mut restarts = 0;
    let rollover = name == "rollover-recovery";
    if rollover {
        for _ in 0..2 {
            let step = operation().advance(&mut db, None, clock).unwrap();
            drop(db);
            db = Database::open(root.path()).unwrap();
            let next = operation()
                .advance(&mut db, Some((step.version, Report::Running)), clock)
                .unwrap();
            assert_eq!(next.version, step.version + 1);
            assert_eq!(next.effect, Effect::Wait("run-1".into()));
            restarts += 1;
        }
        events.push(("continue-as-new", "CONTINUED"));
    }
    let mut c = Case::for_race(Race::complete(root, db, store, lease, &["run-1"], data));
    let original = c.target.clone();
    events.push(("select:0:1-1", "SELECTED"));
    let step = operation().advance(&mut c.race.db, None, clock).unwrap();
    assert_eq!(step.effect, Effect::Release(original.clone()));
    let wire = c.wire();
    kryvola_protocol::verify_release_approval(&wire, &trust(&c.owner, "owner-1")).unwrap();
    events.push(("verify", "VERIFIED"));
    let mut replayed = false;
    let mut disconnected = false;
    let mut fresh = false;
    let terminal;
    if name == "revoke-before" {
        c.revoke();
        events.push(("revoke", "REVOKED"));
        assert!(c.commit().is_err());
        events.push(("authorize-release", "REJECTED"));
        assert_eq!(
            operation()
                .advance(&mut c.race.db, Some((step.version, Report::Failed)), clock)
                .unwrap()
                .effect,
            Effect::Failed
        );
        terminal = "FAILED";
    } else {
        let saved = c.commit().unwrap();
        events.extend([
            ("authorize-release", "RELEASE_AUTHORIZED"),
            ("release:0", "GRANTED"),
        ]);
        assert_eq!(
            operation()
                .advance(&mut c.race.db, None, clock)
                .unwrap()
                .effect,
            Effect::Released
        );
        terminal = "COMPLETED";
        c.race.db = Database::open(c.race.root.path()).unwrap();
        assert_eq!(saved, c.commit().unwrap());
        let mut reader = Reader::from_decision(c, &saved);
        let token = reader.issue();
        assert_eq!(
            reader.fetch(&token).unwrap().chunk().unwrap().unwrap(),
            b"data"
        );
        replayed = reader.fetch(&token).is_ok();
        let prior = reader.issue();
        match name {
            "release-before-cancel" => {
                events.push(("cancel-request", "CANCEL_PENDING"));
                assert_eq!(
                    operation()
                        .cancel(&mut reader.case.race.db, "stop")
                        .unwrap(),
                    2
                );
                events.extend([
                    ("cancel-commit", "CANCEL_COMMITTED"),
                    ("cancel-ack", "CANCELLED"),
                ]);
            }
            "revoke-after" => {
                reader.case.revoke();
                events.push(("revoke", "REVOKED"));
            }
            "owner-reconnect" => {
                reader.grants = Grants::default();
                reader.peer = Peer::fixture(Role::Owner).0;
            }
            "rollover-recovery" => {
                let db = &mut reader.case.race.db;
                assert_eq!(operation().recover(db).unwrap(), (2, 1));
                events.push(("recover", "RECOVERING"));
                *db = Database::open(reader.case.race.root.path()).unwrap();
                assert!(operation().claim(db, "lease-1", clock).is_err());
                assert!(
                    Operation {
                        workflow: 1,
                        ..operation()
                    }
                    .claim(db, "replacement", clock)
                    .is_err()
                );
                events.push(("reconcile", "RECONCILED"));
            }
            _ => unreachable!(),
        }
        disconnected = reader.fetch(&prior).is_ok();
        if let Ok(mut fetch) = reader.fresh() {
            assert_eq!(fetch.chunk().unwrap().unwrap(), b"data");
            fresh = true;
        }
        c = reader.case;
        if name != "owner-reconnect" {
            assert!(c.commit().is_err());
        }
        let history = c
            .race
            .db
            .write(|tx| {
                tx.query_row("SELECT id,payload,signature FROM disclosures", [], |r| {
                    Ok(Decision {
                        id: r.get(0)?,
                        payload: r.get(1)?,
                        signature: r.get(2)?,
                    })
                })
            })
            .unwrap();
        assert_eq!(history, saved);
    }
    Model::Release.check_events(&events).unwrap();
    c.race.db = Database::open(c.race.root.path()).unwrap();
    let mut other = original.clone();
    other.execution = "run-2".into();
    assert!(
        operation()
            .select(&mut c.race.db, &c.race.store, &other, clock)
            .is_err()
    );
    let selected = c
        .race
        .db
        .write(|tx| operation().selected(tx))
        .unwrap()
        .unwrap();
    assert_eq!(selected, original);
    let report = json!({"case":name,"original":original.execution,"selected":selected.execution,
        "disclosures":c.count(),"terminal":terminal,"replayed":replayed,"disconnected_read":disconnected,
        "fresh":fresh,"restarts":restarts,"events":events});
    println!("DISCLOSURE_CASE {report}");
}

#[test]
#[ignore = "disposable disclosure registry"]
fn campaign() {
    for case in [
        "release-before-cancel",
        "revoke-before",
        "revoke-after",
        "owner-reconnect",
        "rollover-recovery",
    ] {
        run(case)
    }
}
