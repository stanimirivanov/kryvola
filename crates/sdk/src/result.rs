//! Confidentiality-only output. Signature checks never replace live authorization.
use super::{Client, Handle, RuntimeCode, digest};
use RuntimeCode::{Forbidden, InvalidRequest, Unavailable};
use kryvola_protocol::{Trust, runtime::CONTROL_BYTES};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::Shutdown,
    os::{fd::OwnedFd, unix::net::UnixStream},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
type Result<T> = std::result::Result<T, RuntimeCode>;
const PAIR: usize = 2097168;

pub struct Fetched {
    scope: Vec<u8>,
    release: [u8; 32],
    ciphertext: Vec<u8>,
}
impl Fetched {
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
}

fn unavailable<T>(_: T) -> RuntimeCode {
    Unavailable
}
fn challenge(client: &Client, code: u8, scope: &[u8]) -> Result<(UnixStream, [u8; 64])> {
    let mut s = client.connect()?;
    let timeout = Some(Duration::from_secs(5));
    s.set_read_timeout(timeout).map_err(unavailable)?;
    s.set_write_timeout(timeout).map_err(unavailable)?;
    s.write_all(&[code, 1]).map_err(unavailable)?;
    s.write_all(&(scope.len() as u32).to_le_bytes())
        .map_err(unavailable)?;
    s.write_all(scope).map_err(unavailable)?;
    let mut token = [0; 64];
    s.read_exact(&mut token).map_err(unavailable)?;
    Ok((s, token))
}

impl Client {
    fn decision(
        h: &Handle,
        packet: &[u8],
        key: &[u8; 32],
    ) -> Result<(Value, kryvola_protocol::Release)> {
        if packet.len() > CONTROL_BYTES {
            return Err(RuntimeCode::PayloadTooLarge);
        }
        let doc: Value = serde_json::from_slice(packet).map_err(|_| InvalidRequest)?;
        let r = &doc["release"];
        let trust = Trust {
            key,
            signer: "release-1",
            key_id: "release-1",
            key_epoch: "1",
        };
        let decision = kryvola_protocol::verify_release(
            r.to_string().as_bytes(),
            doc["signature"].to_string().as_bytes(),
            &h.tenant_scope,
            &trust,
        )
        .map_err(|_| Forbidden)?;
        if doc.to_string().as_bytes() != packet
            || r["operation_id"] != h.operation_id
            || r["workflow_epoch"].as_str().and_then(|v| v.parse().ok()) != Some(h.workflow_epoch)
            || r["assurance"] != "CONFIDENTIALITY_ONLY"
        {
            return Err(Forbidden);
        }
        Ok((r.clone(), decision))
    }
    /// Submit only a separately signed RELEASE approval for this exact handle.
    pub fn release(&self, h: &Handle, wire: &[u8], key: &[u8; 32]) -> Result<Vec<u8>> {
        if wire.len() > CONTROL_BYTES {
            return Err(RuntimeCode::PayloadTooLarge);
        }
        let doc: Value = serde_json::from_slice(wire).map_err(|_| InvalidRequest)?;
        let a = &doc["approval"];
        if a["purpose"] != "RELEASE"
            || a["tenant_scope"] != h.tenant_scope
            || a["operation_id"] != h.operation_id
            || a["workflow_epoch"].as_str().and_then(|v| v.parse().ok()) != Some(h.workflow_epoch)
        {
            return Err(Forbidden);
        }
        let packet = self.exchange(8, &[wire], &[])?;
        let (r, _) = Self::decision(h, &packet, key)?;
        if r["approval_digest"] != digest("approval/v3", a.to_string().as_bytes()) {
            return Err(Forbidden);
        }
        Ok(packet)
    }
    /// Supply the caller's independent local release public key, never a key
    /// taken from the packet. Only the exact signed handle may initiate a read.
    pub fn fetch(&self, h: &Handle, packet: &[u8], key: &[u8; 32]) -> Result<Fetched> {
        let (r, decision) = Self::decision(h, packet, key)?;
        let scope=json!({"schema_version":"1","tenant_scope":h.tenant_scope,"disclosure_id":decision.disclosure_id,
            "output_manifest_digest":r["output_manifest_digest"],"recipient":r["recipient"]}).to_string().into_bytes();
        let (mut s, token) = challenge(self, 9, &scope)?;
        s.write_all(&token).map_err(unavailable)?;
        s.write_all(&scope).map_err(unavailable)?;
        s.shutdown(Shutdown::Write).map_err(unavailable)?;
        let end = Instant::now() + Duration::from_secs(10);
        let mut data = Vec::new();
        let mut block = [0; 16384];
        loop {
            s.set_read_timeout(Some(
                end.checked_duration_since(Instant::now())
                    .ok_or(Unavailable)?,
            ))
            .map_err(unavailable)?;
            let n = s.read(&mut block).map_err(unavailable)?;
            if n == 0 {
                break;
            }
            if data.len() + n > PAIR + 4 + CONTROL_BYTES {
                return Err(RuntimeCode::PayloadTooLarge);
            }
            data.extend_from_slice(&block[..n]);
        }
        let (len, body) = data.split_first_chunk::<4>().ok_or(Unavailable)?;
        let (manifest, pair) = body
            .split_at_checked(u32::from_le_bytes(*len) as usize)
            .ok_or(Unavailable)?;
        let m = kryvola_protocol::parse_manifest(manifest).map_err(|_| InvalidRequest)?;
        if r["output_manifest_digest"] != digest("manifest/v2", manifest)
            || m["tenant_scope"] != r["tenant_scope"]
            || m["artifact_kind"] != "CIPHERTEXT"
            || m["key_context_digest"] != r["key_context_digest"]
            || !(1..=PAIR).contains(&pair.len())
            || m["serialized_bytes"].as_str().and_then(|v| v.parse().ok()) != Some(pair.len())
            || m["full_blob_digest"] != digest("blob/v1", pair)
        {
            return Err(Forbidden);
        }
        Ok(Fetched {
            scope,
            ciphertext: pair.to_vec(),
            release: *blake3::Hash::from_hex(decision.signed.digest)
                .map_err(|_| InvalidRequest)?
                .as_bytes(),
        })
    }

    /// The child checks the private slot policy, approval, decision and receipt
    /// and redeems a new challenge directly over the inherited daemon socket.
    pub fn open(
        &self,
        fetched: &Fetched,
        owner: &Path,
        root: &Path,
        slot: &str,
    ) -> Result<[u8; 2]> {
        if !owner.is_absolute() || !root.is_absolute() {
            return Err(InvalidRequest);
        }
        let bus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").ok_or(Unavailable)?;
        let (authority, token) = challenge(self, 10, &fetched.scope)?;
        let (mut local, child) = UnixStream::pair().map_err(unavailable)?;
        local
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(unavailable)?;
        local
            .set_read_timeout(Some(Duration::from_secs(85)))
            .map_err(unavailable)?;
        let mut process = Command::new("/usr/bin/timeout")
            .env_clear()
            .env("DBUS_SESSION_BUS_ADDRESS", bus)
            .args(["--kill-after=2s", "80s"])
            .arg(owner)
            .arg("open-fetched")
            .arg(root)
            .arg(slot)
            .stdin(OwnedFd::from(child))
            .stdout(OwnedFd::from(authority))
            .stderr(Stdio::null())
            .spawn()
            .map_err(unavailable)?;
        let mut pair = [0; 2];
        let transfer = (|| -> std::io::Result<bool> {
            local.write_all(&token)?;
            local.write_all(&fetched.release)?;
            local.write_all(&(fetched.ciphertext.len() as u32).to_le_bytes())?;
            local.write_all(&fetched.ciphertext)?;
            local.write_all(&fetched.scope)?;
            local.shutdown(Shutdown::Write)?;
            local.read_exact(&mut pair)?;
            Ok(local.read(&mut [0])? == 0)
        })();
        drop(local);
        if !process.wait().map_err(unavailable)?.success() || !transfer.unwrap_or(false) {
            return Err(Forbidden);
        }
        Ok(pair)
    }
}

#[test]
fn signed_result_must_match_handle_and_independent_pin() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../spec/fixtures/canonical/disclosure-v3.json"
    ))
    .unwrap();
    let mut header = fixture["header"].clone();
    header["signer"] = json!("release-1");
    header["key_id"] = json!("release-1");
    let r = &fixture["authorization"];
    let signer = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let key = signer.public_key().as_ref().try_into().unwrap();
    let msg =
        kryvola_protocol::release_preimage(r.to_string().as_bytes(), header.to_string().as_bytes())
            .unwrap();
    header["signature"] = json!(B64.encode(signer.sign(&msg).as_ref()));
    let mut doc = json!({"release":r,"signature":header});
    let mut h = Handle {
        operation_id: "op".into(),
        workflow_epoch: 1,
        tenant_scope: "tenant".into(),
    };
    let raw = doc.to_string();
    assert!(Client::decision(&h, raw.as_bytes(), key).is_ok());
    assert!(Client::decision(&h, raw.as_bytes(), &[0; 32]).is_err());
    doc["release"]["output_manifest_digest"] = json!("f".repeat(64));
    assert!(Client::decision(&h, doc.to_string().as_bytes(), key).is_err());
    h.workflow_epoch += 1;
    assert!(Client::decision(&h, raw.as_bytes(), key).is_err());
}
