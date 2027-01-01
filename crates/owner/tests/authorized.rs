use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use kryvola_owner_agent::{Store, approval::Policy};
use kryvola_owner_crypto::{OwnerKey, blob_digest};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    net::Shutdown,
    os::fd::OwnedFd,
    os::unix::fs::PermissionsExt,
    os::unix::net::UnixStream,
    process::{Command, Stdio},
};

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

fn sign(kind: &str, payload: &Value, seed: u8, signer: &str) -> (Value, Value) {
    let key = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
    let data = bytes(payload);
    let mut sig = json!({"schema_version":"3","algorithm":"Ed25519","payload_kind":kind,
        "payload_digest":digest(&format!("kryvola/{kind}/v3\0"),&data),"key_epoch":"1","key_id":if kind=="release-authorization"{"release-1"}else{kind},"signer":signer});
    let mut pre = format!("kryvola/signature/{kind}/v3\0").into_bytes();
    for b in [bytes(&sig), data] {
        pre.extend((b.len() as u64).to_le_bytes());
        pre.extend(b);
    }
    sig["signature"] = json!(B64.encode(key.sign(&pre)));
    (
        sig,
        json!({"public_key_hex":hex::encode(key.public_key()),"key_id":if kind=="release-authorization"{"release-1"}else{kind},"signer":signer,"key_epoch":"1"}),
    )
}

fn exercise(live: bool, sdk: bool, reconnect: bool) {
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let write = |suffix: &str, data: &[u8]| {
        let path = root.path().join(format!("test.{suffix}"));
        fs::write(&path, data).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    };
    let mut plan: Value = serde_json::from_str(include_str!("../../plan/tests/plan.json")).unwrap();
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../spec/fixtures/canonical/approval-receipt-v3.json"
    ))
    .unwrap();
    let consent: Value = serde_json::from_str(include_str!(
        "../../../spec/generated/fixtures/fhe-q1-consent.json"
    ))
    .unwrap();
    let base: Value =
        serde_json::from_str(include_str!("../../../spec/fixtures/canonical/corpus.json")).unwrap();
    let modular: Value = serde_json::from_str(include_str!(
        "../../../spec/fixtures/canonical/modular-v2.json"
    ))
    .unwrap();
    let mut context = base["objects"][3]["value"].clone();
    let mut manifest = modular["objects"][0]["value"].clone();
    let pair = if live {
        let key = OwnerKey::generate().unwrap();
        context["evaluation_key_blob_digest"] =
            json!(hex::encode(blob_digest(key.evaluation_key())));
        write(
            "key",
            &key.seal(
                &[3; 32],
                blake3::hash(b"kryvola/owner-custody/v1\0test").as_bytes(),
            )
            .unwrap(),
        );
        key.encrypt_pair([7, 9]).unwrap()
    } else {
        b"fixture".to_vec()
    };
    for v in [&mut context, &mut manifest] {
        v["native_codec_version"] = json!("tfhe-rs-1.8.1");
        for k in ["tenant_scope", "parameters"] {
            v[k] = plan[k].clone();
        }
    }
    plan["key_context_digest"] = json!(digest("kryvola/key-context/v1\0", &bytes(&context)));
    plan["consent_digest"] = json!(hex::encode(blob_digest(&bytes(&consent))));
    for k in ["key_context_digest", "precision", "arithmetic"] {
        manifest[k] = plan[k].clone();
    }
    manifest["shape"] = json!(["2"]);
    manifest["serialized_bytes"] = json!(pair.len().to_string());
    manifest["full_blob_digest"] = json!(hex::encode(blob_digest(&pair)));
    manifest["max_expanded_bytes"] = json!("2097168");
    let mut a = corpus["objects"][0]["value"].clone();
    for k in [
        "tenant_scope",
        "key_context_digest",
        "model_digest",
        "program_digest",
        "consent_digest",
        "evidence_policy_digest",
    ] {
        a[k] = plan[k].clone();
    }
    a["subject_kind"] = json!("plan");
    a["plan_digest"] = json!(digest("kryvola/plan/v2\0", &bytes(&plan)));
    a["subject_digest"] = a["plan_digest"].clone();
    let mut owner = sign("approval", &a, 7, "owner").1;
    owner["approval"] = a.clone();
    owner["assurance"] = json!("CONFIDENTIALITY_ONLY");
    let identity = json!({"schema_version":"1","tenant_scope":a["tenant_scope"],"logical_job_id":a["logical_job_id"],"recipient":a["recipient"],"output_stage":a["output_stage"],"disclosure_index":a["disclosure_index"]});
    let mut r = corpus["objects"][1]["value"].clone();
    for (k, v) in a.as_object().unwrap() {
        if r.get(k).is_some() && k != "object_type" {
            r[k] = v.clone();
        }
    }
    for k in [
        "input_manifest_digests",
        "engine_digest",
        "leakage_profile_digest",
    ] {
        r[k] = plan[k].clone();
    }
    r["stage_id"] = a["output_stage"].clone();
    r["evidence_journal_digests"] = json!([]);
    let output = digest("kryvola/manifest/v2\0", &bytes(&manifest));
    r["output_manifest_digests"] = json!([output]);
    let (sig, mut engine) = sign("receipt", &r, 9, "engine-1");
    engine["capability_profile_digest"] = r["capability_profile_digest"].clone();
    let mut attempt = json!({"schema_version":"1"});
    for k in [
        "tenant_scope",
        "operation_id",
        "workflow_epoch",
        "attempt_epoch",
        "fence",
    ] {
        attempt[k] = r[k].clone();
    }
    let mut wire = json!({"schema_version":"1","attempt":attempt,"execution_id":r["execution_id"],"output_upload_id":"upload-1",
        "receipt_base64url":B64.encode(bytes(&r)),"signature_base64url":B64.encode(bytes(&sig))});
    let mut release = a.clone();
    for k in ["purpose", "subject_kind", "subject_digest"] {
        release.as_object_mut().unwrap().remove(k);
    }
    for k in ["execution_id", "attempt_epoch", "fence", "assurance"] {
        release[k] = r[k].clone();
    }
    release["object_type"] = json!("release-authorization");
    release["receipt_digest"] = sig["payload_digest"].clone();
    release["approval_digest"] = json!(digest("kryvola/approval/v3\0", &bytes(&a)));
    release["output_manifest_digest"] = json!(output);
    let (signature, mut policy) = sign("release-authorization", &release, 8, "release-1");
    policy["release_digest"] = signature["payload_digest"].clone();
    policy["engine"] = engine;
    policy["authority_uid"] = json!(rustix::process::geteuid().as_raw());
    for (suffix, v) in [
        ("approval-policy", &owner),
        ("plan", &plan),
        ("consent", &consent),
        ("key-context", &context),
        ("release", &release),
        ("release-signature", &signature),
        ("open-policy", &policy),
        ("receipt", &wire),
    ] {
        write(suffix, &bytes(v));
    }
    let store = Store::open(root.path()).unwrap();
    let approved = Policy::load(&store, "test")
        .unwrap()
        .sign(
            &store,
            &bytes(&json!({"approval":a,"assurance":"CONFIDENTIALITY_ONLY"})),
            &[7; 32],
            100,
        )
        .unwrap();
    drop(store);
    write("approval", &approved);
    write("ciphertext", &pair);
    let scope = json!({"schema_version":"1","tenant_scope":a["tenant_scope"],"recipient":a["recipient"],"output_manifest_digest":output,
        "disclosure_id":digest("kryvola/disclosure-identity/v3\0",&bytes(&identity))});
    if sdk {
        let packet = bytes(&json!({"release":release,"signature":signature}));
        fs::remove_file(root.path().join("test.ciphertext")).unwrap();
        let listener =
            std::os::unix::net::UnixListener::bind(root.path().join("control.sock")).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut commands = vec![("release", vec![8]), ("fetch", vec![9])];
        if reconnect {
            commands.extend(
                ["unavailable", "malformed", "substituted"].map(|mode| (mode, vec![9, 10])),
            );
        }
        commands.push(("open", vec![9, 10]));
        for (mode, codes) in commands {
            let command = if matches!(mode, "release" | "fetch") {
                mode
            } else {
                "open"
            };
            let mut cmd = Command::new(std::env::var_os("KRYVOLA_SDK_TEST").unwrap());
            cmd.arg(command)
                .arg(root.path().join("control.sock"))
                .arg(rustix::process::geteuid().as_raw().to_string());
            for k in ["tenant_scope", "operation_id", "workflow_epoch"] {
                cmd.arg(release[k].as_str().unwrap());
            }
            cmd.arg(policy["public_key_hex"].as_str().unwrap());
            let output = root.path().join("result");
            if command == "open" {
                let owner = std::env::var_os("KRYVOLA_OWNER_TEST")
                    .unwrap_or_else(|| env!("CARGO_BIN_EXE_kryvola-owner").into());
                cmd.arg(owner).arg(root.path()).arg("test").arg(&output);
            }
            if command == "release" {
                cmd.arg(root.path().join("decision"));
            }
            if command == "fetch" {
                cmd.arg(root.path().join("fetched"));
            }
            let _keyring = (command == "open" && reconnect).then(|| Keyring::start(mode, &mut cmd));
            let mut child = cmd
                .stdin(Stdio::piped())
                .stderr(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(if command == "release" {
                    &approved
                } else {
                    &packet
                })
                .unwrap();
            for code in codes {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
                let mut socket = loop {
                    if let Ok((s, _)) = listener.accept() {
                        break s;
                    }
                    assert!(child.try_wait().unwrap().is_none());
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::sleep(std::time::Duration::from_millis(5));
                };
                if code == 8 {
                    let mut msg = Vec::new();
                    socket.read_to_end(&mut msg).unwrap();
                    assert_eq!(
                        msg,
                        [
                            &[8, 1][..],
                            &(approved.len() as u32).to_le_bytes(),
                            &approved
                        ]
                        .concat()
                    );
                    socket.write_all(&packet).unwrap();
                    continue;
                }
                let expected = bytes(&scope);
                let mut header = vec![0; 6 + expected.len()];
                socket.read_exact(&mut header).unwrap();
                assert_eq!(
                    header,
                    [
                        &[code, 1][..],
                        &(expected.len() as u32).to_le_bytes(),
                        &expected
                    ]
                    .concat()
                );
                socket.write_all(&[b'a'; 64]).unwrap();
                let mut echoed = Vec::new();
                socket.read_to_end(&mut echoed).unwrap();
                assert_eq!(echoed, [&[b'a'; 64][..], &expected].concat());
                let m = bytes(&manifest);
                if code == 9 {
                    socket.write_all(&(m.len() as u32).to_le_bytes()).unwrap();
                }
                socket.write_all(&m).unwrap();
                if code == 9 {
                    socket.write_all(&pair).unwrap();
                }
            }
            let out = child.wait_with_output().unwrap();
            if mode != command {
                assert!(
                    !out.status.success() && !output.exists() && out.stdout.is_empty(),
                    "{mode}"
                );
                println!("owner {mode} rejected after fetch");
                continue;
            }
            assert!(out.status.success());
            assert!(out.stderr.is_empty());
            if command == "release" {
                assert_eq!(out.stdout, b"RELEASED\n");
                assert_eq!(fs::read(root.path().join("decision")).unwrap(), packet);
            } else if command == "open" {
                assert_eq!(out.stdout, b"OPENED\n");
                assert_eq!(fs::read(&output).unwrap(), [7, 9]);
                assert_eq!(
                    fs::metadata(&output).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            } else {
                assert_eq!(out.stdout, b"FETCHED\n");
                assert!(!output.exists());
                assert!(fs::read(root.path().join("fetched")).unwrap() == pair);
            }
        }
        return;
    }
    let open = |request: &Value, contact: bool, success: bool| {
        let (mut client, child) = UnixStream::pair().unwrap();
        let (mut server, authority) = UnixStream::pair().unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kryvola-owner"));
        if !live {
            cmd.env_clear();
        }
        let process = cmd
            .arg("open-result")
            .arg(root.path())
            .arg("test")
            .stdin(OwnedFd::from(child))
            .stdout(OwnedFd::from(authority))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(cmd);
        client.write_all(&[b'a'; 64]).unwrap();
        client.write_all(&bytes(request)).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut sent = Vec::new();
        server.read_to_end(&mut sent).unwrap();
        if contact {
            assert!(sent == [&[b'a'; 64][..], &bytes(&scope)].concat());
            server.write_all(&bytes(&manifest)).unwrap();
            server.shutdown(Shutdown::Write).unwrap();
        } else {
            assert!(sent.is_empty());
        }
        let result = process.wait_with_output().unwrap();
        let mut output = Vec::new();
        client.read_to_end(&mut output).unwrap();
        assert_eq!(result.status.success(), success);
        if success {
            assert_eq!(output, [7, 9]);
        } else {
            assert!(output.is_empty());
        }
    };
    open(&scope, true, live);
    policy["authority_uid"] = json!(u64::MAX);
    write("open-policy", &bytes(&policy));
    open(&scope, false, false);
    policy["authority_uid"] = json!(rustix::process::geteuid().as_raw());
    write("open-policy", &bytes(&policy));
    let mut wrong = scope.clone();
    wrong["recipient"] = json!("different");
    open(&wrong, false, false);
    write("ciphertext", b"altered");
    open(&scope, true, false);
    write("ciphertext", &pair);
    let valid = wire.clone();
    wire["signature_base64url"] = json!(B64.encode(bytes(&signature)));
    write("receipt", &bytes(&wire));
    open(&scope, false, false);
    write("receipt", &bytes(&valid));
    open(&scope, true, live);
}

#[test]
fn rejects_substitution_before_disclosure() {
    exercise(false, false, false);
}

#[test]
#[ignore = "disposable Secret Service with fixture wrapping material only"]
fn opens_original_only() {
    exercise(true, false, false);
}

#[test]
#[ignore = "disposable Secret Service fixture and KRYVOLA_SDK_TEST binary"]
fn separate_sdk_process_opens_fetched_pair() {
    exercise(true, true, false);
}

#[test]
#[ignore = "disposable bus, real GNOME keyring and installed SDK"]
fn owner_reconnect() {
    exercise(true, true, true);
}

// Never use a desktop session or its key store for qualification.
struct Keyring {
    bus: std::process::Child,
    daemon: Option<std::process::Child>,
    _home: tempfile::TempDir,
}

impl Drop for Keyring {
    fn drop(&mut self) {
        if let Some(mut child) = self.daemon.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = self.bus.kill();
        let _ = self.bus.wait();
    }
}

impl Keyring {
    fn start(mode: &str, sdk: &mut Command) -> Self {
        use std::io::BufRead;
        let home = tempfile::tempdir().unwrap();
        fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let bus_path = format!("unix:path={}", home.path().join("bus").display());
        let command = |name: &str| {
            let mut cmd = Command::new(name);
            cmd.env_clear()
                .env("PATH", "/usr/bin")
                .env("HOME", home.path())
                .env("XDG_RUNTIME_DIR", home.path())
                .env("DBUS_SESSION_BUS_ADDRESS", &bus_path);
            cmd
        };
        let mut bus = command("/usr/bin/dbus-daemon")
            .args(["--session", "--nofork", "--print-address=1"])
            .arg(format!("--address={bus_path}"))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        std::io::BufReader::new(bus.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert!(line.starts_with(&bus_path));
        let mut daemon = command("/usr/bin/gnome-keyring-daemon")
            .args(["--unlock", "--foreground", "--components=secrets"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        daemon
            .stdin
            .take()
            .unwrap()
            .write_all(b"disposable")
            .unwrap();
        assert!(
            command("/usr/bin/gdbus")
                .args([
                    "wait",
                    "--session",
                    "--timeout",
                    "10",
                    "org.freedesktop.secrets"
                ])
                .status()
                .unwrap()
                .success()
        );
        let value = match mode {
            "malformed" => "not-hex".into(),
            "substituted" => "04".repeat(32),
            _ => "03".repeat(32),
        };
        let mut put = command("/usr/bin/secret-tool")
            .args([
                "store",
                "--label=disposable",
                "application",
                "kryvola-owner-v1",
                "slot",
                "test",
            ])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        put.stdin
            .take()
            .unwrap()
            .write_all(value.as_bytes())
            .unwrap();
        assert!(put.wait().unwrap().success());
        sdk.env("DBUS_SESSION_BUS_ADDRESS", &bus_path);
        let mut keyring = Self {
            bus,
            daemon: Some(daemon),
            _home: home,
        };
        if mode == "unavailable" {
            let mut child = keyring.daemon.take().unwrap();
            child.kill().unwrap();
            child.wait().unwrap();
            keyring.bus.kill().unwrap();
            keyring.bus.wait().unwrap();
        }
        keyring
    }
}
