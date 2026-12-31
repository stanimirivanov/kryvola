use std::{fs, os::unix::fs::PermissionsExt, process::Command};

#[test]
fn approval_requires_local_policy() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    for (action, code) in [
        ("approve", "OWNER_FILE"),
        ("verify-approval", "OWNER_FILE"),
        ("revoke-approval", "OWNER_FILE"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_kryvola-owner"))
            .env_clear()
            .arg(action)
            .arg(dir.path())
            .arg("fixture")
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert_eq!(String::from_utf8(out.stderr).unwrap().trim(), code);
        assert!(out.stdout.is_empty());
    }
}

use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use std::{io::Write, path::Path, process::Stdio};

fn bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

fn provision(root: &Path) -> Value {
    let mut plan: Value = serde_json::from_str(include_str!("../../plan/tests/plan.json")).unwrap();
    let consent: Value = serde_json::from_str(include_str!(
        "../../../spec/generated/fixtures/fhe-q1-consent.json"
    ))
    .unwrap();
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../spec/fixtures/canonical/approval-receipt-v3.json"
    ))
    .unwrap();
    let controls: Value = serde_json::from_str(include_str!(
        "../../../spec/generated/fixtures/control.json"
    ))
    .unwrap();
    let mut operation = controls["Operation"].clone();
    let mut approval = corpus["objects"][0]["value"].clone();
    plan["consent_digest"] = json!(hex::encode(kryvola_owner_crypto::blob_digest(&bytes(
        &consent
    ))));
    for k in [
        "tenant_scope",
        "key_context_digest",
        "model_digest",
        "program_digest",
        "consent_digest",
        "evidence_policy_digest",
    ] {
        approval[k] = plan[k].clone();
    }
    let digest = blake3::Hasher::new()
        .update(b"kryvola/plan/v2\0")
        .update(&bytes(&plan))
        .finalize()
        .to_hex()
        .to_string();
    approval["subject_kind"] = json!("plan");
    approval["plan_digest"] = json!(digest);
    approval["subject_digest"] = json!(digest);
    operation["plan_ref"]["plan_digest"] = json!(digest);
    operation["key_context_ref"]["key_context_digest"] = plan["key_context_digest"].clone();
    operation["workflow_epoch"] = approval["workflow_epoch"].clone();
    operation["policy_digest"] = approval["policy_digest"].clone();
    operation["deadline_unix_ms"] = approval["expires_unix_ms"].clone();
    let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let owner = json!({"assurance":"CONFIDENTIALITY_ONLY","approval":approval,"key_id":"approval","key_epoch":"1","signer":"owner","public_key_hex":hex::encode(key.public_key())});
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    for (suffix, value) in [
        ("approval-policy", &owner),
        ("plan", &plan),
        ("consent", &consent),
    ] {
        let path = root.join(format!("test.{suffix}"));
        fs::write(&path, bytes(value)).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    json!({"operation":operation,"purpose":"RELEASE","plan":plan})
}

fn run(root: &Path, action: &str, data: &[u8], live: bool) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kryvola-owner"));
    if !live {
        cmd.env_clear();
    }
    let mut p = cmd
        .arg(action)
        .arg(root)
        .arg("test")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    p.stdin.take().unwrap().write_all(data).unwrap();
    p.wait_with_output().unwrap()
}

#[test]
fn rejects_substitutions_before_signing() {
    let root = tempfile::tempdir().unwrap();
    let request = provision(root.path());
    let approve = |v: &Value| run(root.path(), "approve", &bytes(v), false);
    assert_eq!(approve(&request).stderr, b"OWNER_KEYSTORE\n");
    for pointer in [
        "/operation/stage_id",
        "/operation/key_context_ref/key_context_digest",
        "/operation/plan_ref/tenant_scope",
        "/operation/operation_id",
        "/operation/disclosure_identity/recipient",
        "/purpose",
        "/plan/program_digest",
    ] {
        let mut bad = request.clone();
        *bad.pointer_mut(pointer).unwrap() = json!("changed");
        let out = approve(&bad);
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"OWNER_APPROVAL_POLICY\n", "{pointer}");
    }
    let mut changed = request["plan"].clone();
    changed["program_digest"] = json!("a".repeat(64));
    assert!(kryvola_plan::verify_fixed(&changed).is_err());
}

#[test]
#[ignore = "disposable Secret Service with fixture signing material only"]
fn sign_verify_and_revoke() {
    let root = tempfile::tempdir().unwrap();
    let request = provision(root.path());
    let invoke = |action, data: &[u8]| run(root.path(), action, data, true);
    let signed = invoke("approve", &bytes(&request));
    assert!(signed.status.success());
    assert!(invoke("verify-approval", &signed.stdout).status.success());
    let mut value: Value = serde_json::from_slice(&signed.stdout).unwrap();
    value["envelope"]["signature"] = json!("A".repeat(86));
    assert!(!invoke("verify-approval", &bytes(&value)).status.success());
    assert!(invoke("revoke-approval", &[]).status.success());
    assert!(!invoke("verify-approval", &signed.stdout).status.success());
    assert!(!invoke("approve", &bytes(&request)).status.success());
}
