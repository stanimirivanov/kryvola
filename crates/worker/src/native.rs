//! One authenticated connection, one execution. The daemon redeems each grant
//! against the connected peer and active fence before serving that capability.
use super::{Duration, Read, UnixStream, Write, fs, io, require};
use kryvola_cpu_evaluator::{
    CAPABILITY, EvaluationBinding, KEY_MAX, PAIR_MAX, blob_digest, evaluate_program,
};
use kryvola_protocol::{Trust, parse_manifest, runtime::CONTROL_BYTES};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use std::{
    net::Shutdown,
    process::{Child, Command},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn now() -> io::Result<Value> {
    Ok(json!(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_millis()
            .to_string()
    ))
}

fn read_frame(r: &mut impl Read, max: usize) -> io::Result<Vec<u8>> {
    let mut size = [0; 4];
    r.read_exact(&mut size)?;
    let size = u32::from_le_bytes(size) as usize;
    require((1..=max).contains(&size))?;
    let mut buf = vec![0; size];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

fn send(w: &mut UnixStream, bytes: &[u8]) -> io::Result<()> {
    w.write_all(&(bytes.len() as u32).to_le_bytes())?;
    w.write_all(bytes)
}

fn compatible(m: &Value, kind: &str) -> io::Result<()> {
    require(
        m["artifact_kind"] == kind
            && m["native_codec_id"] == "tfhe-rs-safe"
            && m["native_codec_version"] == "tfhe-rs-1.8.1"
            && m["parameters"]
                == json!({"scheme":"TFHE","parameter_set_digest":CAPABILITY.parameter_set_digest,
            "radix_bits":"8","message_modulus":"4","carry_modulus":"4"})
            && m["precision"] == json!({"dtype":"uint8","fractional_bits":"0","overflow":"WRAP"})
            && m["arithmetic"] == "EXACT_MODULAR"
            && (kind != "CIPHERTEXT" || m["shape"] == json!(["2"])),
    )
}

fn put(name: &str, data: &[u8]) -> io::Result<()> {
    fs::File::create_new(name)?.write_all(data)
}

fn load(name: &str, max: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(name)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    require((1..=max).contains(&bytes.len()))?;
    Ok(bytes)
}

pub(super) fn child() -> io::Result<()> {
    let hashes = load("bindings", 64)?;
    require(hashes.len() == 64)?;
    let binding = EvaluationBinding {
        evaluation_key_digest: hashes[..32].try_into().map_err(|_| invalid())?,
        input_blob_digest: hashes[32..].try_into().map_err(|_| invalid())?,
    };
    let pair = evaluate_program(
        CAPABILITY.program_digest,
        binding,
        &load("key", KEY_MAX)?,
        &load("input", PAIR_MAX)?,
    )
    .map_err(|_| invalid())?;
    put("result", &pair)
}

fn wait(child: &mut Child, deadline: Instant) -> io::Result<()> {
    loop {
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait()?;
            return Err(io::ErrorKind::TimedOut.into());
        }
        if let Some(status) = child.try_wait()? {
            return require(status.success());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn text(v: &Value) -> io::Result<&str> {
    v.as_str().ok_or_else(invalid)
}

pub(super) fn execute(s: &mut UnixStream) -> io::Result<()> {
    let mut grants = [[0u8; 32]; 3];
    for grant in &mut grants {
        s.read_exact(grant)?;
    }
    require(grants[0] != grants[1] && !grants[..2].contains(&grants[2]))?;
    let task: Value =
        serde_json::from_slice(&read_frame(s, CONTROL_BYTES)?).map_err(io::Error::other)?;
    let mut claim = task["claim"].clone();
    require(
        claim["program_digest"] == CAPABILITY.program_digest
            && claim["assurance"] == CAPABILITY.assurance,
    )?;
    claim["started_unix_ms"] = now()?;
    let mut hashes = Vec::with_capacity(64);
    let mut input = Vec::new();
    for (grant, id, kind, path, max) in [
        (
            &grants[0],
            &task["evaluation_key_manifest_digest"],
            "EVALUATION_KEY",
            "key",
            KEY_MAX,
        ),
        (
            &grants[1],
            &claim["input_manifest_digests"][0],
            "CIPHERTEXT",
            "input",
            PAIR_MAX,
        ),
    ] {
        s.write_all(grant)?;
        let raw = read_frame(s, 65536)?;
        let m = parse_manifest(&raw).map_err(|_| invalid())?;
        compatible(&m, kind)?;
        let digest = blake3::Hasher::new()
            .update(b"kryvola/manifest/v2\0")
            .update(&raw)
            .finalize();
        require(
            id == digest.to_hex().as_str()
                && m["tenant_scope"] == claim["tenant_scope"]
                && m["key_context_digest"] == claim["key_context_digest"],
        )?;
        let data = read_frame(s, max)?;
        let hash = blob_digest(&data);
        require(
            text(&m["serialized_bytes"])?.parse::<usize>().ok() == Some(data.len())
                && m["full_blob_digest"] == blake3::Hash::from_bytes(hash).to_hex().as_str(),
        )?;
        hashes.extend_from_slice(&hash);
        put(path, &data)?;
        if path == "input" {
            input = raw;
        }
    }
    put("bindings", &hashes)?;
    let deadline = Instant::now() + Duration::from_secs(300);
    let mut process = Command::new("/worker")
        .arg("--evaluate")
        .env_clear()
        .env("RAYON_NUM_THREADS", "1")
        .spawn()?;
    wait(&mut process, deadline)?;
    let result = load("result", PAIR_MAX)?;
    kryvola_worker::check_pair(&result).map_err(|_| invalid())?;
    claim["completed_unix_ms"] = now()?;

    // Only the parent receives the execution-specific signing seed, after
    // reaping the evaluator. Never persist it in scratch or pass it via argv.
    s.write_all(&grants[2])?;
    let mut seed = [0; 32];
    s.read_exact(&mut seed)?;
    let key = Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|_| invalid())?;
    seed.fill(0);
    let trust = Trust {
        key: key.public_key().as_ref(),
        signer: text(&task["signer"])?,
        key_id: text(&task["key_id"])?,
        key_epoch: text(&task["key_epoch"])?,
    };
    let candidate =
        kryvola_worker::candidate(&input, &result, claim, text(&task["upload"])?, &key, &trust)
            .map_err(|_| invalid())?;
    send(s, &candidate.manifest)?;
    send(s, &candidate.wire)?;
    s.write_all(&result)?;
    s.shutdown(Shutdown::Write)?;
    let mut ack = [0; 32];
    s.read_exact(&mut ack)?;
    require(ack == *blake3::hash(&candidate.wire).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expired_child_is_killed_and_reaped() {
        let mut child = Command::new("/usr/bin/sleep").arg("60").spawn().unwrap();
        assert_eq!(
            wait(&mut child, Instant::now()).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(!child.try_wait().unwrap().unwrap().success());
    }
    #[test]
    fn parameters_and_complete_framing_are_mandatory() {
        let mut manifest: Value = serde_json::from_str::<Value>(include_str!(
            "../../../spec/fixtures/canonical/modular-v2.json"
        ))
        .unwrap()["objects"][0]["value"]
            .clone();
        manifest["shape"] = json!(["2"]);
        manifest["native_codec_version"] = json!("tfhe-rs-1.8.1");
        assert!(compatible(&manifest, "CIPHERTEXT").is_err());
        manifest["parameters"]["parameter_set_digest"] = json!(CAPABILITY.parameter_set_digest);
        compatible(&manifest, "CIPHERTEXT").unwrap();
        assert!(read_frame(&mut &[4, 0, 0, 0, 1, 2][..], 4).is_err());
        assert!(read_frame(&mut &[255; 4][..], PAIR_MAX).is_err());
    }
}
