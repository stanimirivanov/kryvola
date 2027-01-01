//! Serial hosted fixture. Only the owner test process uses the synthetic
//! approval signing key. Never load a user's credential or registry.
use super::*;
use std::{
    fs,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    time::{Duration, Instant},
};
#[path = "../../owner/tests/support/keyring.rs"]
mod keyring;

fn key(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

fn public(seed: u8) -> [u8; 32] {
    key(seed).public_key().as_ref().try_into().unwrap()
}

fn hex(raw: [u8; 32]) -> String {
    blake3::Hash::from_bytes(raw).to_hex().to_string()
}

fn private(parent: &Path, mode: u32) -> tempfile::TempDir {
    let dir = tempfile::tempdir_in(parent).unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
    dir
}

fn write(root: &Path, suffix: &str, value: &Value) {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join(format!("test.{suffix}")))
        .unwrap()
        .write_all(value.to_string().as_bytes())
        .unwrap();
}

fn request(client: &Client, owner: &Path, i: u8) -> String {
    let home = private(Path::new("/var/tmp"), 0o700);
    let root = home.path();
    let start = Instant::now();
    let mut last = start;
    let mut stages = json!({});
    let mut mark = |name: &str| {
        let now = Instant::now();
        stages[name] = json!((now - last).as_nanos() as u64);
        last = now;
    };
    assert!(
        Command::new(owner)
            .arg("init")
            .arg(root)
            .arg("test")
            .stdin(Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    mark("keygen");
    let encrypted = Encrypted::encrypt(owner, root, "test", [255, 17]).unwrap();
    mark("encrypt");
    let input_bytes = encrypted.evaluation_key().len() + encrypted.ciphertext().len();
    let (p, context) = serial(encrypted, i);
    let signer = key(7);
    let compute = sign_for(&p, &signer, "COMPUTE", "0");
    let submit = p.authorize(&compute, &public(7)).unwrap();
    mark("approve");
    let h = client.submit(&submit).expect("durable admission");
    mark("submit");
    assert_eq!(h.operation_id, format!("operation-{i}"));
    println!("request {i} admitted");
    let wait = Instant::now();
    loop {
        assert!(
            wait.elapsed() < Duration::from_secs(60),
            "selection timeout"
        );
        match client.status(&h) {
            Ok(State::ComputeSelected) => break,
            Ok(State::Running) | Err(RuntimeCode::Unavailable) => {
                std::thread::sleep(Duration::from_millis(250))
            }
            other => panic!("selection {other:?}"),
        }
    }
    mark("select");
    let wire = sign_for(&p, &signer, "RELEASE", "0");
    let packet = client
        .release(&h, &wire, &public(8))
        .expect("signed release");
    mark("release");
    let fetched = client
        .fetch(&h, &packet, &public(8))
        .expect("authorized read");
    mark("fetch");
    let approved: Value = serde_json::from_slice(&wire).unwrap();
    let decision: Value = serde_json::from_slice(&packet).unwrap();
    let plan = &serde_json::from_slice::<Value>(&p.approval_request()).unwrap()["plan"];
    let policy = json!({"assurance":"CONFIDENTIALITY_ONLY","approval":approved["approval"],
        "public_key_hex":hex(public(7)),"signer":"owner-1","key_id":"rfc8032-test-1","key_epoch":"1"});
    // Reconstruct the expected execution public key from the disposable
    // fixture seed independently of the public key returned by the daemon.
    let instance = decision["instance"].as_str().unwrap();
    let seed = blake3::keyed_hash(
        &[3; 32],
        format!("kryvola/local-execution/v1\0{instance}").as_bytes(),
    );
    let engine = Ed25519KeyPair::from_seed_unchecked(seed.as_bytes()).unwrap();
    let pin = hex(engine.public_key().as_ref().try_into().unwrap());
    assert_eq!(decision["engine_public"], pin);
    let open = json!({"public_key_hex":hex(public(8)),"signer":"release-1","key_id":"release-1","key_epoch":"1",
        "release_digest":decision["signature"]["payload_digest"],"authority_uid":client.daemon_uid,
        "engine":{"public_key_hex":pin,"signer":"engine-1","key_id":instance,"key_epoch":"1","capability_profile_digest":"06".repeat(32)}});
    let consent: Value = serde_json::from_str(include_str!(
        "../../../spec/generated/fixtures/fhe-q1-consent.json"
    ))
    .unwrap();
    for (name, data) in [
        ("approval-policy", &policy),
        ("approval", &approved),
        ("plan", plan),
        ("consent", &consent),
        ("key-context", &context),
        ("release", &decision["release"]),
        ("release-signature", &decision["signature"]),
        ("open-policy", &open),
        ("receipt", &decision["receipt"]),
    ] {
        write(root, name, data);
    }
    assert_eq!(
        client
            .open(&fetched, owner, root, "test")
            .expect("verified opening"),
        [89, 250]
    );
    mark("open");
    assert_eq!(client.status(&h), Ok(State::Released));
    let peak = fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    let row = json!({"request":i,"plan":approved["approval"]["plan_digest"],"instance":instance,"key":context["evaluation_key_blob_digest"],
        "input_bytes":input_bytes,"output_bytes":fetched.ciphertext().len(),"peak_kib":peak,
        "request_ns":(last-start).as_nanos() as u64,"stages_ns":stages,"matched":true});
    println!("M15_SAMPLE {row}");
    println!("request {i} opened and matched reference");
    context["evaluation_key_blob_digest"]
        .as_str()
        .unwrap()
        .into()
}

struct Daemon(std::process::Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[ignore = "disposable installed daemon, owner and systemd worker"]
fn installed_pair() {
    let candidate = PathBuf::from(std::env::var_os("PROBE_ROOT").unwrap());
    let uid = rustix::process::geteuid().as_raw();
    let scratch = Path::new("/var/tmp");
    let mut child = Command::new(std::env::current_exe().unwrap());
    if uid == 65534 {
        if std::env::var_os("PRIVATE_BUS_READY").is_none() {
            let _keyring = keyring::Keyring::start("open", &mut child);
            assert!(
                child
                    .env("PRIVATE_BUS_READY", "1")
                    .args(["--ignored", "installed_pair", "--nocapture"])
                    .status()
                    .unwrap()
                    .success()
            );
            return;
        }
        let client = Client {
            socket: std::env::var_os("FIXTURE_SOCKET").unwrap().into(),
            daemon_uid: std::env::var("FIXTURE_UID").unwrap().parse().unwrap(),
        };
        let owner = candidate.join("owner/kryvola-owner");
        assert_ne!(request(&client, &owner, 1), request(&client, &owner, 2));
        return;
    }
    assert_eq!(std::env::var("KRYVOLA_DISPOSABLE_PAIR").as_deref(), Ok("1"));
    let root = private(&std::env::current_dir().unwrap(), 0o700);
    let controls = private(scratch, 0o750);
    let config = json!({"profile":"local-development","tenant":"tenant-1","owner_uid":65534,
        "worker_uid":3002,"admin_uid":3004,"control":controls.path(),"owner_public":hex(public(7)),
        "release_public":hex(public(8)),"release_seed":"08".repeat(32),"engine_root":"03".repeat(32),
        "owner":"owner-1","key_id":"rfc8032-test-1","key_epoch":"1","policy_digest":"1".repeat(64),
        "policy_epoch":"2","engine_digest":"3".repeat(64),"capability":"06".repeat(32)});
    let mut daemon = Daemon(
        Command::new(candidate.join("daemon/kryvola-daemon"))
            .arg("run-local")
            .arg(root.path())
            .stdin(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    daemon
        .0
        .stdin
        .take()
        .unwrap()
        .write_all(config.to_string().as_bytes())
        .unwrap();
    let socket = controls.path().join("control.sock");
    let start = Instant::now();
    while !socket.exists() {
        assert!(
            daemon.0.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(10)
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let exe = controls.path().join("client");
    fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o550)).unwrap();
    let gid = rustix::process::getegid().as_raw();
    let result = Command::new("sudo")
        .args([
            "-n",
            "/usr/bin/setpriv",
            "--reuid=65534",
            &format!("--regid={gid}"),
            "--clear-groups",
            "--no-new-privs",
            "--",
            "/usr/bin/env",
            "-i",
            "PATH=/usr/bin",
            &format!("PROBE_ROOT={}", candidate.display()),
            &format!("FIXTURE_SOCKET={}", socket.display()),
            &format!("FIXTURE_UID={uid}"),
        ])
        .arg(exe)
        .args(["--ignored", "installed_pair", "--nocapture"])
        .current_dir(scratch)
        .status()
        .unwrap();
    assert!(daemon.0.try_wait().unwrap().is_none());
    assert!(result.success());
}
