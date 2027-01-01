use super::*;

fn send(s: &mut UnixStream, raw: &[u8]) {
    s.write_all(&(raw.len() as u32).to_le_bytes()).unwrap();
    s.write_all(raw).unwrap();
}
fn read(s: &mut UnixStream) -> Vec<u8> {
    let mut size = [0; 4];
    s.read_exact(&mut size).unwrap();
    let n = u32::from_le_bytes(size);
    assert!((1..=65536).contains(&n));
    let mut bytes = vec![0; n as usize];
    s.read_exact(&mut bytes).unwrap();
    bytes
}
#[derive(Clone, Copy, PartialEq)]
enum Case {
    Commit,
    LostAck,
    WrongRead,
    WrongWrite,
    Cancelled,
    WrongSeed,
}

fn run(case: Case) {
    let (root, mut db, store, mut lease, _) = fixture();
    let owner = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let engine = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
    let mut output: Value = serde_json::from_slice(&manifest("engine-1")).unwrap();
    output["parameters"]["parameter_set_digest"] = json!(kryvola_plan::PARAMETERS);
    output["shape"] = json!(["2"]);
    registration(&mut db, &owner, &output);
    let mut key: Value = serde_json::from_slice(&manifest("owner")).unwrap();
    key["artifact_kind"] = json!("EVALUATION_KEY");
    let raw = bytes(&key);
    let id = manifest_id(&raw);
    let (mut w, r) = UnixStream::pair().unwrap();
    w.write_all(b"data").unwrap();
    drop(w);
    store
        .reserve(4)
        .unwrap()
        .chunk(4, *hash().as_bytes(), r)
        .unwrap()
        .finish()
        .unwrap()
        .publish(&id, &raw)
        .unwrap();
    db.write(|tx| {
        tx.execute(
            "INSERT INTO inputs(digest,tenant,principal,reference,manifest,ready)
        SELECT ?1,tenant,principal,reference,?2,1 FROM operations",
            params![id, raw],
        )?;
        tx.execute(
            "INSERT INTO pins VALUES('tenant-1','operation-1',?1,'workflow','4102444800000')",
            [&id],
        )?;
        tx.execute(
            "UPDATE operations SET intent=CAST(json_set(CAST(intent AS TEXT),
            '$.evaluation_key_manifest_digest',?1) AS BLOB)",
            [&id],
        )?;
        Ok(())
    })
    .unwrap();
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
    if case == Case::LostAck {
        db.write(crate::supervisor::initialize).unwrap();
        db.write(|tx| tx.execute("UPDATE attempts SET execution='lease-1'", []))
            .unwrap();
        lease.attempt.execution = "lease-1".into();
        crate::pending::Scanner::default()
            .poll(&mut db, std::time::Instant::now(), clock)
            .unwrap();
        operation().advance(&mut db, None, clock).unwrap();
    }
    let (peer, mut remote) = Peer::fixture(Role::Worker);
    let exec = Execution::bind(&mut db, operation(), &lease, "run-1", &peer).unwrap();
    let mut other = Database::open(root.path()).unwrap();
    let worker = std::thread::spawn(move || {
        remote
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        remote.write_all(b"WORKER_ISOLATED\n").unwrap();
        if case == Case::WrongSeed {
            assert_eq!(remote.read(&mut [0]).unwrap(), 0);
            return;
        }
        let mut greeting = [0; 2];
        remote.read_exact(&mut greeting).unwrap();
        assert_eq!(&greeting, b"V1");
        let mut tokens = [[0; 32]; 3];
        for t in &mut tokens {
            remote.read_exact(t).unwrap();
        }
        let task: Value = serde_json::from_slice(&read(&mut remote)).unwrap();
        if case == Case::WrongRead {
            remote.write_all(&tokens[1]).unwrap();
            assert_eq!(remote.read(&mut [0]).unwrap(), 0);
            return;
        }
        for (i, m) in [raw, manifest("owner")].iter().enumerate() {
            remote.write_all(&tokens[i]).unwrap();
            assert_eq!(read(&mut remote), *m);
            assert_eq!(read(&mut remote), b"data");
        }
        if case == Case::Cancelled {
            operation().cancel(&mut other, "stop").unwrap();
        }
        let sent = remote.write_all(&tokens[if case == Case::WrongWrite { 1 } else { 2 }]);
        if case == Case::Cancelled {
            // Cancellation can win at the daemon's final input EOF check.
            // Closing with a queued grant resets the stream on Linux.
            if let Err(e) = sent {
                assert!(matches!(
                    e.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                ));
            }
            match remote.read(&mut [0]) {
                Ok(n) => assert_eq!(n, 0),
                Err(e) => assert_eq!(e.kind(), io::ErrorKind::ConnectionReset),
            }
            return;
        }
        sent.unwrap();
        if case == Case::WrongWrite {
            assert_eq!(remote.read(&mut [0]).unwrap(), 0);
            return;
        }
        let mut seed = [0; 32];
        remote.read_exact(&mut seed).unwrap();
        assert_eq!(seed, [8; 32]);
        let engine = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let mut claim = task["claim"].clone();
        claim["started_unix_ms"] = json!("1");
        claim["completed_unix_ms"] = json!("2");
        claim["output_manifest_digests"] = json!([manifest_id(&bytes(&output))]);
        let wire = request(&engine, &claim, task["upload"].as_str().unwrap());
        send(&mut remote, &bytes(&output));
        send(&mut remote, &wire);
        remote.write_all(b"data").unwrap();
        remote.shutdown(Shutdown::Write).unwrap();
        if case == Case::LostAck {
            return;
        }
        let mut ack = [0; 32];
        remote.read_exact(&mut ack).unwrap();
        assert_eq!(ack, *blake3::hash(&wire).as_bytes());
    });
    let seed = if case == Case::WrongSeed {
        [7; 32]
    } else {
        [8; 32]
    };
    let outcome = exec.exchange(&mut db, &store, &policy, &seed);
    drop(peer);
    worker.join().unwrap();
    drop(db);
    let mut db = Database::open(root.path()).unwrap();
    let count: i64 = db
        .write(|tx| tx.query_row("SELECT count(*) FROM receipts", [], |r| r.get(0)))
        .unwrap();
    assert_eq!(
        count,
        i64::from(matches!(case, Case::Commit | Case::LostAck))
    );
    assert_eq!(outcome.is_ok(), case == Case::Commit);
    if case == Case::LostAck {
        for _ in 0..3 {
            let mut db = Database::open(root.path()).unwrap();
            crate::runner::drive(
                &mut db,
                &store,
                &mut crate::supervisor::Systemd::System,
                |_, _, _, _, _, _| panic!("committed work must not relaunch"),
            )
            .unwrap();
            let target = db.write(|tx| operation().selected(tx)).unwrap().unwrap();
            assert_eq!(target.execution, "run-1");
            assert_eq!(
                operation().status(&mut db).unwrap().result,
                Some("COMPUTE_SELECTED")
            );
        }
    }
}

#[test]
fn signed_exchange_commits_before_ack() {
    run(Case::Commit);
}
#[test]
fn dropped_ack_keeps_receipt() {
    run(Case::LostAck);
}
#[test]
fn wrong_token_or_retired_attempt_gets_no_signing_material() {
    for case in [Case::WrongRead, Case::WrongWrite, Case::Cancelled] {
        run(case);
    }
}

#[test]
fn owner_seed_never_crosses_worker_socket() {
    run(Case::WrongSeed);
}
