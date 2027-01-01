//! Test-only output producer and selection coordinator. All fault data is public.
use super::recovery_start::{kill_at, prepare, rows};
use super::*;
use crate::{
    attempt::workflow::{Effect, Report},
    pending::Scanner,
};
use std::{
    fs,
    os::{
        fd::OwnedFd,
        unix::{fs::PermissionsExt, process::ExitStatusExt},
    },
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[test]
#[ignore = "child only"]
fn producer() {
    let mut socket = UnixStream::from(rustix::io::dup(std::io::stdin()).unwrap());
    socket.write_all(b"data").unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    std::thread::sleep(Duration::from_secs(15));
}

#[test]
#[ignore = "child only"]
fn selector() {
    let root = std::env::var_os("RECOVERY_FIXTURE").unwrap();
    let root = std::path::Path::new(&root);
    let case = std::env::var("RECOVERY_CASE").unwrap();
    let store = Store::open(root, 64).unwrap();
    let mut db = Database::open(root).unwrap();
    let Effect::Select(target) = operation().advance(&mut db, None, clock).unwrap().effect else {
        panic!("missing receipt")
    };
    if case == "completion-after" {
        operation().select(&mut db, &store, &target, clock).unwrap();
    }
    fs::write(root.join("ready.tmp"), case).unwrap();
    fs::rename(root.join("ready.tmp"), root.join("ready")).unwrap();
    std::thread::sleep(Duration::from_secs(15));
}

fn report(db: &mut Database, case: &str, signal: Option<i32>, bytes: &[u8]) {
    let outcome = if rows(db, "operations") == 0 {
        "REJECTED".into()
    } else {
        operation().status(db).unwrap().state
    };
    let outputs: i64 = db
        .write(|tx| {
            tx.query_row(
                "SELECT count(*) FROM executions WHERE digest IS NOT NULL",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    let row = json!({"case":case,"outcome":outcome,"signal":signal,"bytes":bytes,
        "executions":rows(db,"executions"),"outputs":outputs,"receipts":rows(db,"receipts"),
        "selections":rows(db,"selected"),"disclosures":rows(db,"disclosures")});
    println!("RECOVERY_FINISH {row}");
}

fn release(mut race: Race, case: &str, signal: i32) {
    let target = &race.candidates[0];
    assert_eq!(
        fs::read(race.root.path().join(&target.digest)).unwrap(),
        b"data"
    );
    race.db = Database::open(race.root.path()).unwrap();
    assert_eq!(
        rows(&mut race.db, "selected"),
        i64::from(case == "completion-after")
    );
    assert_eq!(rows(&mut race.db, "disclosures"), 0);
    let next = operation().advance(&mut race.db, None, clock).unwrap();
    if case == "completion-after" {
        assert_eq!(next.effect, Effect::Release(target.clone()));
    } else {
        assert_eq!(next.effect, Effect::Select(target.clone()));
    }
    let mut c = Case::for_race(race);
    let first = c.commit().unwrap();
    c.race.db = Database::open(c.race.root.path()).unwrap();
    assert_eq!(c.commit().unwrap(), first);
    assert_eq!(
        operation()
            .advance(&mut c.race.db, None, clock)
            .unwrap()
            .effect,
        Effect::Released
    );
    report(&mut c.race.db, case, Some(signal), &[]);
}

fn run(name: &str) {
    let fault = if name.starts_with("corrupt") {
        b"eata".as_slice()
    } else {
        b"data!"
    };
    if matches!(name, "corrupt-before" | "oversized-before") {
        let root = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let store = Store::open(root.path(), 64).unwrap();
        let mut db = Database::open(root.path()).unwrap();
        db.write(crate::supervisor::initialize).unwrap();
        let (mut send, recv) = UnixStream::pair().unwrap();
        send.write_all(fault).unwrap();
        drop(send);
        let mut observed = [0; 5];
        let size = rustix::net::recv(&recv, &mut observed, rustix::net::RecvFlags::PEEK)
            .unwrap()
            .0;
        assert!(
            store
                .reserve(4)
                .unwrap()
                .chunk(4, *hash().as_bytes(), recv)
                .is_err()
        );
        assert_eq!(rows(&mut db, "inputs"), 0);
        report(&mut db, name, None, &observed[..size]);
        return;
    }
    let (root, mut db, store, input) = pending_fixture();
    db.write(crate::supervisor::initialize).unwrap();
    let (output, mut claim) = Race::register(&mut db);
    assert_eq!(
        Scanner::default()
            .poll(&mut db, Instant::now(), clock)
            .unwrap(),
        1
    );
    let lease = prepare(&mut db);
    if name.starts_with("completion") {
        let mut race = Race::complete(root, db, store, lease, &["run-1"], (output, claim));
        drop(race.store);
        let (marker, signal) = kill_at(race.root.path(), name, "recovery_finish::selector");
        assert_eq!(marker, name);
        race.store = Store::open(race.root.path(), 64).unwrap();
        release(race, name, signal);
        return;
    }
    let (peer, remote) = Peer::fixture(Role::Worker);
    let exec = Execution::bind(&mut db, operation(), &lease, "run-1", &peer).unwrap();
    let mut grants = Grants::default();
    let fail = |db: &mut Database| {
        let step = operation().advance(db, None, clock).unwrap();
        assert_eq!(
            operation()
                .advance(db, Some((step.version, Report::Failed)), clock)
                .unwrap()
                .effect,
            Effect::Failed
        );
    };
    if name.ends_with("after") && name != "worker-after" {
        let path = root
            .path()
            .join(blake3::Hash::from_bytes(input).to_hex().as_str());
        assert_eq!(fs::read(&path).unwrap(), b"data");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, fault).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        let token = grants.issue(exec.read_scope(input), lease.expires).unwrap();
        assert!(
            exec.read(&mut db, &store, &mut grants, &token, input)
                .is_err()
        );
        fail(&mut db);
        report(&mut db, name, None, &fs::read(path).unwrap());
        return;
    }
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["recovery_finish::producer", "--ignored", "--nocapture"])
        .stdin(Stdio::from(OwnedFd::from(remote)))
        .spawn()
        .unwrap();
    let token = grants.issue(exec.write_scope(), lease.expires).unwrap();
    let digest = exec
        .receive(&mut db, &store, &mut grants, &token, &bytes(&output))
        .unwrap();
    assert_eq!(fs::read(root.path().join(&digest)).unwrap(), b"data");
    let kill = |child: &mut std::process::Child| {
        child.kill().unwrap();
        child.wait().unwrap().signal().unwrap()
    };
    if name == "worker-before" {
        let signal = kill(&mut child);
        db = Database::open(root.path()).unwrap();
        fail(&mut db);
        report(&mut db, name, Some(signal), &[]);
        return;
    }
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
    claim["execution_id"] = json!("run-1");
    let wire = request(&engine, &claim, &exec.upload);
    let receipt = exec
        .commit_receipt(&mut db, &store, &policy, &wire)
        .unwrap();
    let signal = kill(&mut child);
    let target = Selected {
        execution: "run-1".into(),
        upload: exec.upload,
        digest,
        receipt,
    };
    release(
        Race {
            root,
            db,
            store,
            lease,
            candidates: vec![target],
            steps: vec![],
        },
        name,
        signal,
    );
}

#[test]
#[ignore = "disposable process and artifact campaign"]
fn campaign() {
    for kind in ["worker", "completion", "corrupt", "oversized"] {
        for side in ["before", "after"] {
            run(&format!("{kind}-{side}"));
        }
    }
}
