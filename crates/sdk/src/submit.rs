use super::{Encrypted, RuntimeCode, digest};
use RuntimeCode::{InvalidRequest, Unavailable};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use kryvola_protocol::runtime::{CHUNK_BYTES, CONTROL_BYTES};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    path::PathBuf,
    time::{Duration, Instant},
};
type Result<T> = std::result::Result<T, RuntimeCode>;

pub struct Prepared {
    encrypted: Encrypted,
    registration: Vec<u8>,
    manifests: [Vec<u8>; 2],
    plan: Value,
    op: Value,
    consent: Value,
}
pub struct Submission<'a> {
    prepared: &'a Prepared,
    admission: Vec<u8>,
    approval: Vec<u8>,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Handle {
    pub operation_id: String,
    pub workflow_epoch: u64,
    pub tenant_scope: String,
}
pub struct Client {
    pub socket: PathBuf,
    pub daemon_uid: u32,
}

fn bytes(v: &Value) -> Vec<u8> {
    v.to_string().into_bytes()
}
fn field(v: &Value, k: &str) -> Result<String> {
    v[k].as_str().map(String::from).ok_or(InvalidRequest)
}

fn manifest(data: &[u8], evaluation: bool, c: &Value, r: &Value) -> Result<Vec<u8>> {
    let (kind, max, shape) = if evaluation {
        ("EVALUATION_KEY", 64 << 20, "1")
    } else {
        ("CIPHERTEXT", 2097168, "2")
    };
    let entries=data.chunks(CHUNK_BYTES).enumerate().map(|(i,part)|{
        let hash=blake3::Hasher::new().update(b"kryvola/chunk/v1\0").update(&(i as u64).to_le_bytes())
            .update(&(part.len() as u64).to_le_bytes()).update(part).finalize();
        json!({"index":i.to_string(),"byte_offset":(i*CHUNK_BYTES).to_string(),"byte_length":part.len().to_string(),"chunk_digest":hash.to_hex().as_str()})
    }).collect::<Vec<_>>();
    let raw = bytes(&json!({
        "schema_version":"2","object_type":"manifest","tenant_scope":c["tenant_scope"],
        "artifact_kind":kind,"producer_identity":c["owner_identity"],"key_context_digest":r["key_context_digest"],
        "native_codec_id":"tfhe-rs-safe","native_codec_version":c["native_codec_version"],"parameters":c["parameters"],
        "precision":{"dtype":"uint8","fractional_bits":"0","overflow":"WRAP"},"shape":[shape],
        "serialized_bytes":data.len().to_string(),"max_expanded_bytes":max.to_string(),"ordered_chunk_entries":entries,
        "full_blob_digest":digest("blob/v1",data),"arithmetic":"EXACT_MODULAR"
    }));
    kryvola_protocol::parse_manifest(&raw).map_err(|_| InvalidRequest)?;
    Ok(raw)
}
impl Encrypted {
    pub fn prepare(self, model: &Value, context: Value, mut op: Value) -> Result<Prepared> {
        let r = &op["key_context_ref"];
        let registration = bytes(
            &json!({"schema_version":"1","key_context_ref":r,"key_context_base64url":B64.encode(bytes(&context))}),
        );
        kryvola_protocol::key_context(&registration).map_err(|_| InvalidRequest)?;
        let d = &op["disclosure_identity"];
        if context["evaluation_key_blob_digest"] != digest("blob/v1", &self.evaluation)
            || context["native_codec_version"] != "tfhe-rs-1.8.1"
            || context["parameters"]["parameter_set_digest"] != kryvola_plan::PARAMETERS
            || [r, d, &op["plan_ref"]]
                .iter()
                .any(|v| v["tenant_scope"] != op["tenant_scope"])
            || d["logical_job_id"] != op["logical_job_id"]
            || d["output_stage"] != op["stage_id"]
        {
            return Err(InvalidRequest);
        }
        let manifests = [
            manifest(&self.evaluation, true, &context, r)?,
            manifest(&self.ciphertext, false, &context, r)?,
        ];
        let consent: Value = serde_json::from_str(include_str!(
            "../../../spec/generated/fixtures/fhe-q1-consent.json"
        ))
        .map_err(|_| InvalidRequest)?;
        let bindings = kryvola_plan::Bindings {
            tenant_scope: field(&op, "tenant_scope")?,
            key_context_digest: field(r, "key_context_digest")?,
            model_digest: field(&model["workload"], "model_digest")?,
            engine_digest: field(&model["workload"], "engine_digest")?,
            input_manifest_digest: digest("manifest/v2", &manifests[1]),
            consent_digest: digest("blob/v1", &bytes(&consent)),
        };
        let compiled = kryvola_plan::compile(
            model,
            include_bytes!("../../../ml/fixtures/fhe-q1/program.txt"),
            &bindings,
            "CONFIDENTIALITY_ONLY",
        )
        .map_err(|_| InvalidRequest)?;
        op["plan_ref"]["plan_digest"] = json!(compiled.digest);
        let plan = serde_json::from_slice(&compiled.bytes).map_err(|_| InvalidRequest)?;
        Ok(Prepared {
            encrypted: self,
            registration,
            manifests,
            plan,
            op,
            consent,
        })
    }
}
impl Prepared {
    pub fn approval_request(&self) -> Vec<u8> {
        bytes(&json!({"operation":self.op,"plan":self.plan,"purpose":"COMPUTE"}))
    }
    pub fn authorize(&self, bundle: &[u8], public_key: &[u8]) -> Result<Submission<'_>> {
        if bundle.len() > CONTROL_BYTES {
            return Err(RuntimeCode::PayloadTooLarge);
        }
        let b: Value = serde_json::from_slice(bundle).map_err(|_| InvalidRequest)?;
        let a = &b["approval"];
        let op = &self.op;
        let id = &b["envelope"]["payload_digest"];
        if bytes(&b) != bundle
            || b["assurance"] != "CONFIDENTIALITY_ONLY"
            || a["purpose"] != "COMPUTE"
            || a["subject_kind"] != "plan"
            || a["subject_digest"] != op["plan_ref"]["plan_digest"]
            || a["expires_unix_ms"] != op["deadline_unix_ms"]
            || [
                "tenant_scope",
                "logical_job_id",
                "operation_id",
                "workflow_epoch",
                "policy_digest",
            ]
            .iter()
            .any(|k| op[*k] != a[*k])
            || [
                "model_digest",
                "program_digest",
                "consent_digest",
                "key_context_digest",
                "evidence_policy_digest",
            ]
            .iter()
            .any(|k| self.plan[*k] != a[*k])
            || ["recipient", "output_stage", "disclosure_index"]
                .iter()
                .any(|k| op["disclosure_identity"][*k] != a[*k])
        {
            return Err(InvalidRequest);
        }
        let approval = bytes(
            &json!({"schema_version":"1","plan_ref":op["plan_ref"],"approval_digest":id,
            "plan_base64url":B64.encode(bytes(&self.plan)),"consent_base64url":B64.encode(bytes(&self.consent)),
            "approval_base64url":B64.encode(bytes(a)),"signature_base64url":B64.encode(bytes(&b["envelope"]))}),
        );
        kryvola_protocol::verify_approval(&approval, &field(op, "tenant_scope")?, public_key)
            .map_err(|_| InvalidRequest)?;
        let admission = bytes(
            &json!({"schema_version":"1","operation":op,"approval_digest":id,
            "input_manifest_digests":self.plan["input_manifest_digests"],"evaluation_key_manifest_digest":digest("manifest/v2",&self.manifests[0])}),
        );
        kryvola_protocol::admission_intent(&admission).map_err(|_| InvalidRequest)?;
        Ok(Submission {
            prepared: self,
            approval,
            admission,
        })
    }
}
impl Client {
    pub(crate) fn connect(&self) -> Result<UnixStream> {
        use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
        // A full AF_UNIX listen queue must not block before the I/O deadline.
        let fd = net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|_| Unavailable)?;
        let addr = SocketAddrUnix::new(&self.socket).map_err(|_| InvalidRequest)?;
        net::connect(&fd, &addr).map_err(|_| Unavailable)?;
        let s = UnixStream::from(fd);
        s.set_nonblocking(false).map_err(|_| Unavailable)?;
        if matches!(self.daemon_uid, 0 | u32::MAX)
            || rustix::net::sockopt::socket_peercred(&s)
                .map_err(|_| Unavailable)?
                .uid
                .as_raw()
                != self.daemon_uid
        {
            return Err(RuntimeCode::Forbidden);
        }
        Ok(s)
    }
    pub(crate) fn exchange(&self, code: u8, controls: &[&[u8]], data: &[u8]) -> Result<Vec<u8>> {
        let mut s = self.connect()?;
        let end = Instant::now() + Duration::from_secs(30);
        let remaining = || {
            end.checked_duration_since(Instant::now())
                .ok_or(Unavailable)
        };
        let mut header = vec![code, 1];
        for control in controls {
            if control.len() > CONTROL_BYTES {
                return Err(RuntimeCode::PayloadTooLarge);
            }
            header.extend((control.len() as u32).to_le_bytes());
            header.extend_from_slice(control);
        }
        for mut part in [header.as_slice(), data] {
            while !part.is_empty() {
                s.set_write_timeout(Some(remaining()?))
                    .map_err(|_| Unavailable)?;
                let n = s.write(part).map_err(|_| Unavailable)?;
                if n == 0 {
                    return Err(Unavailable);
                }
                part = &part[n..];
            }
        }
        s.shutdown(Shutdown::Write).map_err(|_| Unavailable)?;
        let mut reply = Vec::new();
        let mut buf = [0; 1024];
        while reply.len() <= CONTROL_BYTES {
            s.set_read_timeout(Some(remaining()?))
                .map_err(|_| Unavailable)?;
            let n = s.read(&mut buf).map_err(|_| Unavailable)?;
            if n == 0 {
                break;
            }
            reply.extend_from_slice(&buf[..n]);
        }
        if reply.is_empty() || reply.len() > CONTROL_BYTES {
            return Err(Unavailable);
        }
        if let Ok(code) = RuntimeCode::decode(&reply) {
            return Err(code);
        }
        Ok(reply)
    }
    fn send(&self, code: u8, controls: &[&[u8]], data: &[u8], expect: Value) -> Result<()> {
        if self.exchange(code, controls, data)? != bytes(&expect) {
            return Err(Unavailable);
        }
        Ok(())
    }
    pub fn submit(&self, request: &Submission<'_>) -> Result<Handle> {
        let p = request.prepared;
        self.send(
            4,
            &[&p.registration],
            &[],
            json!({"schema_version":"1","registered":true}),
        )?;
        let reference = bytes(&p.op["key_context_ref"]);
        for (m, data) in p
            .manifests
            .iter()
            .zip([&p.encrypted.evaluation, &p.encrypted.ciphertext])
        {
            self.send(
                5,
                &[&reference, m],
                data,
                json!({"schema_version":"1","manifest_digest":digest("manifest/v2",m)}),
            )?;
        }
        self.resume(request)
    }
    pub fn resume(&self, request: &Submission<'_>) -> Result<Handle> {
        let op = &request.prepared.op;
        self.send(
            6,
            &[&request.admission, &request.approval],
            &[],
            json!({"schema_version":"1","operation_id":op["operation_id"]}),
        )?;
        Ok(Handle {
            operation_id: field(op, "operation_id")?,
            tenant_scope: field(op, "tenant_scope")?,
            workflow_epoch: field(op, "workflow_epoch")?
                .parse()
                .map_err(|_| InvalidRequest)?,
        })
    }
}
