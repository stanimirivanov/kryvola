//! Disposable hosted coordinator. Keep the owner fixture outside the worker graph.
use kryvola_owner_crypto::{OpenBinding, OwnerKey, blob_digest};
use kryvola_protocol::{Trust, parse_manifest, verify_receipt};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    process::Command,
    time::{Duration, Instant},
};

fn bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}
fn id(raw: &[u8]) -> String {
    blake3::Hasher::new()
        .update(b"kryvola/manifest/v2\0")
        .update(raw)
        .finalize()
        .to_hex()
        .to_string()
}
fn manifest(kind: &str, claim: &Value, data: &[u8]) -> Vec<u8> {
    let objects: Value = serde_json::from_str(include_str!(
        "../../../spec/fixtures/canonical/modular-v2.json"
    ))
    .unwrap();
    let mut m = objects["objects"][0]["value"].clone();
    m["tenant_scope"] = claim["tenant_scope"].clone();
    m["key_context_digest"] = claim["key_context_digest"].clone();
    m["artifact_kind"] = json!(kind);
    m["native_codec_version"] = json!("tfhe-rs-1.8.1");
    m["parameters"]["parameter_set_digest"] =
        json!("cda9e129d55cc6a17060d8913f6e0d554c5a990e62c967514db86bf57a524674");
    m["shape"] = json!(["2"]);
    m["serialized_bytes"] = json!(data.len().to_string());
    m["max_expanded_bytes"] = m["serialized_bytes"].clone();
    m["full_blob_digest"] = json!(hex::encode(blob_digest(data)));
    m["ordered_chunk_entries"][0]["byte_length"] = m["serialized_bytes"].clone();
    let chunk = blake3::Hasher::new()
        .update(b"kryvola/chunk/v1\0")
        .update(&[0; 8])
        .update(&(data.len() as u64).to_le_bytes())
        .update(data)
        .finalize();
    m["ordered_chunk_entries"][0]["chunk_digest"] = json!(chunk.to_hex().as_str());
    let raw = bytes(&m);
    parse_manifest(&raw).unwrap();
    raw
}

fn send(s: &mut UnixStream, buf: &[u8]) {
    s.write_all(&(buf.len() as u32).to_le_bytes()).unwrap();
    s.write_all(buf).unwrap();
}
fn frame(s: &mut UnixStream) -> Vec<u8> {
    let mut len = [0; 4];
    s.read_exact(&mut len).unwrap();
    let n = u32::from_le_bytes(len);
    assert!((1..=65536).contains(&n));
    let mut v = vec![0; n as usize];
    s.read_exact(&mut v).unwrap();
    v
}

#[test]
#[ignore = "disposable installed systemd worker only"]
fn installed_worker_candidate() {
    assert_eq!(
        std::env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted")
    );
    let owner = OwnerKey::generate().unwrap();
    let input = owner.encrypt_pair([255, 17]).unwrap();
    let key = owner.evaluation_key();
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../spec/fixtures/canonical/approval-receipt-v3.json"
    ))
    .unwrap();
    let mut claim = corpus["objects"][1]["value"].clone();
    claim
        .as_object_mut()
        .unwrap()
        .remove("output_manifest_digests");
    claim["program_digest"] =
        json!("52687303e4a13081f0f40c15bfa0fafbf35812fb96a3d30f99206ee534c010f5");
    let km = manifest("EVALUATION_KEY", &claim, key);
    let im = manifest("CIPHERTEXT", &claim, &input);
    claim["input_manifest_digests"] = json!([id(&im)]);
    let task = bytes(
        &json!({"claim":claim,"evaluation_key_manifest_digest":id(&km),"upload":"upload-1",
        "key_epoch":"1","key_id":"key-1","signer":"engine-1"}),
    );
    let path = "/run/kryvola-ipc/qualify";
    let listener = UnixListener::bind(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o666)).unwrap();
    for _ in 0..3 {
        let start = Instant::now();
        let mut service = Command::new("sudo")
            .args([
                "-n",
                "systemctl",
                "--wait",
                "start",
                "kryvola-worker@qualify.service",
            ])
            .spawn()
            .unwrap();
        let (mut s, _) = listener.accept().unwrap();
        let uid = rustix::net::sockopt::socket_peercred(&s).unwrap().uid;
        assert_ne!(uid, rustix::process::geteuid());
        assert_ne!(uid.as_raw(), 0);
        s.set_read_timeout(Some(Duration::from_secs(320))).unwrap();
        let mut greeting = [0; 16];
        s.read_exact(&mut greeting).unwrap();
        assert_eq!(&greeting, b"WORKER_ISOLATED\n");
        s.write_all(b"V1").unwrap();
        for token in 1..=3 {
            s.write_all(&[token; 32]).unwrap();
        }
        send(&mut s, &task);
        let mut token = [0; 32];
        for (i, m, data) in [(1, &km, key), (2, &im, input.as_slice())] {
            s.read_exact(&mut token).unwrap();
            assert_eq!(token, [i; 32]);
            send(&mut s, m);
            send(&mut s, data);
        }
        s.read_exact(&mut token).unwrap();
        assert_eq!(token, [3; 32]);
        let seed = [7; 32];
        s.write_all(&seed).unwrap();
        let output = frame(&mut s);
        let wire = frame(&mut s);
        let mut result = Vec::new();
        (&s).take(2097169).read_to_end(&mut result).unwrap();
        assert!(result.len() <= 2097168);
        let engine = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let trust = Trust {
            key: engine.public_key().as_ref(),
            signer: "engine-1",
            key_id: "key-1",
            key_epoch: "1",
        };
        let signed = verify_receipt(&wire, "tenant-1", &trust).unwrap();
        let v: Value = serde_json::from_slice(&signed.payload).unwrap();
        assert_eq!(v["output_manifest_digests"], json!([id(&output)]));
        assert_eq!(v["input_manifest_digests"], claim["input_manifest_digests"]);
        let m = parse_manifest(&output).unwrap();
        assert_eq!(m["full_blob_digest"], hex::encode(blob_digest(&result)));
        s.write_all(blake3::hash(&wire).as_bytes()).unwrap();
        assert!(service.wait().unwrap().success());
        println!(
            "installed worker elapsed {} ms",
            start.elapsed().as_millis()
        );
        assert_eq!(
            owner
                .open_result(
                    OpenBinding {
                        evaluation_key_digest: blob_digest(key),
                        result_blob_digest: blob_digest(&result)
                    },
                    &result
                )
                .unwrap(),
            [89, 250]
        );
    }
}
