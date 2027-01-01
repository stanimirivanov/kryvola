//! Exact owner-local approval. Signer trust comes only from the private store.
use kryvola_owner_agent::{
    Store,
    approval::{self, CONTROL, Policy},
    opening, validate_slot,
};
use kryvola_protocol::{Trust, runtime::Envelope, verify_receipt};
use rustix::net::{AddressFamily, SocketType, sockopt};
use serde_json::{Value, json};
use std::{
    io::{self, Read, Write},
    path::Path,
};
use std::{
    net::Shutdown,
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
const OPEN_DENIED: &str = "OWNER_OPEN_REJECTED";

type Result<T> = std::result::Result<T, &'static str>;
const DENY: &str = "OWNER_APPROVAL_FORMAT";

fn control(input: impl Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input
        .take(CONTROL as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| DENY)?;
    if bytes.is_empty() || bytes.len() > CONTROL {
        return Err(DENY);
    }
    Ok(bytes)
}

fn exact_request(policy: &Policy, input: &[u8]) -> Result<Vec<u8>> {
    let request: Value = serde_json::from_slice(input).map_err(|_| DENY)?;
    if serde_json::to_vec(&request).map_err(|_| DENY)? != input {
        return Err(DENY);
    }
    let operation = &request["operation"];
    let identity = &operation["disclosure_identity"];
    let approval = policy.approval();
    let schema: Value = serde_json::from_str(include_str!(
        "../../../spec/generated/control/Operation.schema.json"
    ))
    .map_err(|_| DENY)?;
    if !jsonschema::validator_for(&schema)
        .map_err(|_| DENY)?
        .is_valid(operation)
        || request.as_object().is_none_or(|o| o.len() != 3)
        || operation["key_context_ref"]["key_context_digest"] != approval["key_context_digest"]
        || operation["stage_id"] != approval["output_stage"]
        || ["key_context_ref", "plan_ref"]
            .iter()
            .any(|k| operation[*k]["tenant_scope"] != approval["tenant_scope"])
        || operation["deadline_unix_ms"] != approval["expires_unix_ms"]
        || request["plan"] != *policy.plan()
        || request["purpose"] != approval["purpose"]
        || operation["plan_ref"]["plan_digest"] != approval["plan_digest"]
        || [
            "tenant_scope",
            "logical_job_id",
            "operation_id",
            "workflow_epoch",
            "policy_digest",
        ]
        .iter()
        .any(|k| operation[*k] != approval[*k])
        || [
            "tenant_scope",
            "logical_job_id",
            "recipient",
            "output_stage",
            "disclosure_index",
        ]
        .iter()
        .any(|k| identity[*k] != approval[*k])
    {
        return Err("OWNER_APPROVAL_POLICY");
    }
    serde_json::to_vec(&json!({"approval":approval,"assurance":"CONFIDENTIALITY_ONLY"}))
        .map_err(|_| DENY)
}

pub fn approval_command(action: &str, root: &Path, slot: &str) -> Result<()> {
    let store = Store::open(root)?;
    let policy = Policy::load(&store, slot)?;
    if action == "revoke-approval" {
        return policy.revoke(&store);
    }
    kryvola_plan::verify_fixed(policy.plan())?;
    let data = control(io::stdin().lock())?;
    if action == "verify-approval" {
        return policy.verify(&store, &data, approval::now_unix_ms()?);
    }
    let signed = approval::local_sign(&policy, &store, slot, &exact_request(&policy, &data)?)?;
    policy.verify(&store, &signed, approval::now_unix_ms()?)?;
    io::stdout()
        .write_all(&signed)
        .map_err(|_| "OWNER_APPROVAL_OUTPUT")
}

fn string<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().ok_or(OPEN_DENIED)
}

fn receipt(policy: &Value, release: &Value, plan: &Value, wire: &[u8]) -> Result<()> {
    kryvola_plan::verify_fixed(plan)?;
    let engine = &policy["engine"];
    let key = hex::decode(string(engine, "public_key_hex")?).map_err(|_| OPEN_DENIED)?;
    let trust = Trust {
        key: &key,
        signer: string(engine, "signer")?,
        key_id: string(engine, "key_id")?,
        key_epoch: string(engine, "key_epoch")?,
    };
    let checked =
        verify_receipt(wire, string(release, "tenant_scope")?, &trust).map_err(|_| OPEN_DENIED)?;
    let claim: Value = serde_json::from_slice(&checked.payload).map_err(|_| OPEN_DENIED)?;
    if release["receipt_digest"] != checked.digest
        || release["assurance"] != "CONFIDENTIALITY_ONLY"
        || [
            "tenant_scope",
            "logical_job_id",
            "operation_id",
            "execution_id",
            "session_epoch",
            "workflow_epoch",
            "attempt_epoch",
            "fence",
            "policy_epoch",
            "policy_digest",
            "plan_digest",
            "program_digest",
            "model_digest",
            "consent_digest",
            "key_context_digest",
            "evidence_policy_digest",
            "assurance",
        ]
        .iter()
        .any(|k| claim[*k] != release[*k])
        || [
            "engine_digest",
            "input_manifest_digests",
            "leakage_profile_digest",
        ]
        .iter()
        .any(|k| claim[*k] != plan[*k])
        || claim["capability_profile_digest"] != engine["capability_profile_digest"]
        || claim["stage_id"] != release["output_stage"]
        || claim["output_manifest_digests"] != json!([release["output_manifest_digest"]])
        || claim["evidence_status"] != "NOT_REQUESTED"
        || claim["evidence_journal_digests"] != json!([])
    {
        return Err(OPEN_DENIED);
    }
    Ok(())
}

fn read_frame(mut socket: &UnixStream) -> Result<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut frame = Vec::new();
    let mut block = [0; 4096];
    loop {
        let left = deadline
            .checked_duration_since(Instant::now())
            .ok_or(OPEN_DENIED)?;
        socket
            .set_read_timeout(Some(left))
            .map_err(|_| OPEN_DENIED)?;
        let n = socket.read(&mut block).map_err(|_| OPEN_DENIED)?;
        if n == 0 {
            return Ok(frame);
        }
        if frame.len() + n > CONTROL {
            return Err(OPEN_DENIED);
        }
        frame.extend_from_slice(&block[..n]);
    }
}

// The launcher connects a separate one-shot stream to the local authority.
// Never send a credential on a terminal, redirected file or unpinned socket.
fn manifest(policy: &Value, token: &[u8], request: &[u8]) -> Result<Vec<u8>> {
    let fd = io::stdout();
    let uid = sockopt::socket_peercred(&fd).map_err(|_| OPEN_DENIED)?.uid;
    if Some(u64::from(uid.as_raw())) != policy["authority_uid"].as_u64()
        || sockopt::socket_domain(&fd) != Ok(AddressFamily::UNIX)
        || sockopt::socket_type(&fd) != Ok(SocketType::STREAM)
    {
        return Err(OPEN_DENIED);
    }
    let mut socket = UnixStream::from(rustix::io::dup(fd).map_err(|_| OPEN_DENIED)?);
    let timeout = Some(Duration::from_secs(5));
    socket.set_write_timeout(timeout).map_err(|_| OPEN_DENIED)?;
    socket.set_read_timeout(timeout).map_err(|_| OPEN_DENIED)?;
    socket
        .write_all(token)
        .and_then(|_| socket.write_all(request))
        .and_then(|_| socket.shutdown(Shutdown::Write))
        .map_err(|_| OPEN_DENIED)?;
    read_frame(&socket)
}

pub fn open(root: &Path, slot: &str, fetched: bool) -> Result<()> {
    validate_slot(slot)?;
    let mut client = opening::peer(io::stdin())?;
    let mut token = Zeroizing::new([0; 64]);
    client.read_exact(&mut *token).map_err(|_| OPEN_DENIED)?;
    if !token
        .iter()
        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(OPEN_DENIED);
    }
    let mut digest = [0; 32];
    let mut pair = Vec::new();
    if fetched {
        let mut size = [0; 4];
        client.read_exact(&mut digest).map_err(|_| OPEN_DENIED)?;
        client.read_exact(&mut size).map_err(|_| OPEN_DENIED)?;
        let n = u32::from_le_bytes(size) as usize;
        if !(1..=2097168).contains(&n) {
            return Err(OPEN_DENIED);
        }
        pair.resize(n, 0);
        client.read_exact(&mut pair).map_err(|_| OPEN_DENIED)?;
    }
    let wire = read_frame(&client)?;
    let expected = Envelope::ReadReleasedOutputRequest
        .decode(&wire)
        .map_err(|_| OPEN_DENIED)?;
    let store = Store::open(root)?;
    let plaintext = opening::open_native_with_pair(
        &store,
        slot,
        fetched.then_some(pair.as_slice()),
        |policy, scope, release, plan, bytes| {
            if &expected != scope || (fetched && policy["release_digest"] != hex::encode(digest)) {
                return Err(OPEN_DENIED);
            }
            receipt(policy, release, plan, bytes)?;
            manifest(
                policy,
                &*token,
                &serde_json::to_vec(scope).map_err(|_| OPEN_DENIED)?,
            )
        },
        |frame| super::invoke("open-result", frame).map_err(|_| OPEN_DENIED),
    )?;
    client.write_all(&plaintext).map_err(|_| OPEN_DENIED)
}
