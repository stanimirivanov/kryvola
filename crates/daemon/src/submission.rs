//! Owner commands use length-prefixed canonical controls followed by an
//! optional manifest-sized body. One half-close terminates the whole request.
use crate::{
    admission::{ComputePolicy, Principal},
    db::Database,
    peer::clock,
    store::Store,
};
use RuntimeCode::{InvalidRequest, Unavailable};
use kryvola_protocol::runtime::{CONTROL_BYTES, RuntimeCode};
use serde_json::{Value, json};
use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

struct Request {
    stream: UnixStream,
    deadline: Instant,
}
type Result<T> = std::result::Result<T, RuntimeCode>;

fn registry(e: rusqlite::Error) -> RuntimeCode {
    match e {
        rusqlite::Error::InvalidQuery | rusqlite::Error::QueryReturnedNoRows => InvalidRequest,
        rusqlite::Error::SqliteFailure(ref err, _)
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            RuntimeCode::IdempotencyConflict
        }
        _ => Unavailable,
    }
}

impl Request {
    fn read(&mut self, mut buf: &mut [u8]) -> Result<()> {
        while !buf.is_empty() {
            self.stream
                .set_read_timeout(Some(
                    self.deadline
                        .checked_duration_since(Instant::now())
                        .ok_or(Unavailable)?,
                ))
                .map_err(|_| Unavailable)?;
            let n = self.stream.read(buf).map_err(|_| Unavailable)?;
            if n == 0 {
                return Err(InvalidRequest);
            }
            buf = &mut buf[n..];
        }
        Ok(())
    }
    fn frame(&mut self) -> Result<Vec<u8>> {
        let mut size = [0; 4];
        self.read(&mut size)?;
        let n = u32::from_le_bytes(size) as usize;
        if !(1..=CONTROL_BYTES).contains(&n) {
            return Err(RuntimeCode::PayloadTooLarge);
        }
        let mut raw = vec![0; n];
        self.read(&mut raw)?;
        Ok(raw)
    }
    fn end(&mut self) -> Result<()> {
        self.stream
            .set_read_timeout(Some(
                self.deadline
                    .checked_duration_since(Instant::now())
                    .ok_or(Unavailable)?,
            ))
            .map_err(|_| Unavailable)?;
        if self.stream.read(&mut [0]).map_err(|_| Unavailable)? != 0 {
            return Err(InvalidRequest);
        }
        Ok(())
    }
    fn execute(
        &mut self,
        db: &mut Database,
        store: &Store,
        policy: &ComputePolicy<'_>,
        owner: &Principal<'_>,
        code: u8,
    ) -> Result<Value> {
        let first = self.frame()?;
        match code {
            4 => {
                self.end()?;
                owner.register(db, &first).map_err(registry)?;
                Ok(json!({"schema_version":"1","registered":true}))
            }
            5 => {
                let reference: Value =
                    serde_json::from_slice(&first).map_err(|_| InvalidRequest)?;
                if reference["tenant_scope"] != owner.tenant
                    || reference.to_string().as_bytes() != first
                {
                    return Err(InvalidRequest);
                }
                let raw = self.frame()?;
                let m = kryvola_protocol::parse_manifest(&raw).map_err(|_| InvalidRequest)?;
                let number = |v: &Value| {
                    v.as_str()
                        .and_then(|s| s.parse::<u64>().ok())
                        .ok_or(InvalidRequest)
                };
                let length = number(&m["serialized_bytes"])?;
                let limit = match m["artifact_kind"].as_str() {
                    Some("CIPHERTEXT") => 2097168,
                    Some("EVALUATION_KEY") => 64 << 20,
                    _ => return Err(InvalidRequest),
                };
                if length > limit {
                    return Err(RuntimeCode::PayloadTooLarge);
                }
                if m["producer_identity"] != owner.identity
                    || m["tenant_scope"] != owner.tenant
                    || m["key_context_digest"] != reference["key_context_digest"]
                {
                    return Err(RuntimeCode::Forbidden);
                }
                let chunks = m["ordered_chunk_entries"]
                    .as_array()
                    .ok_or(InvalidRequest)?;
                let mut upload = store
                    .reserve(length)
                    .map_err(|_| RuntimeCode::QuotaExceeded)?;
                for (i, c) in chunks.iter().enumerate() {
                    let digest =
                        blake3::Hash::from_hex(c["chunk_digest"].as_str().ok_or(InvalidRequest)?)
                            .map_err(|_| InvalidRequest)?;
                    upload = upload
                        .checked_chunk(
                            number(&c["byte_length"])?,
                            *digest.as_bytes(),
                            self.stream.try_clone().map_err(|_| Unavailable)?,
                            i + 1 == chunks.len(),
                            || {
                                self.deadline
                                    .checked_duration_since(Instant::now())
                                    .ok_or_else(|| io::ErrorKind::TimedOut.into())
                            },
                        )
                        .map_err(|_| InvalidRequest)?;
                }
                let digest = owner
                    .upload(
                        db,
                        upload.finish().map_err(|_| InvalidRequest)?,
                        &reference,
                        &raw,
                    )
                    .map_err(registry)?;
                Ok(json!({"schema_version":"1","manifest_digest":digest}))
            }
            6 => {
                let approval = self.frame()?;
                self.end()?;
                let id = owner
                    .admit_verified(db, store, policy, &first, &approval, clock)
                    .map_err(registry)?;
                Ok(json!({"schema_version":"1","operation_id":id}))
            }
            _ => Err(InvalidRequest),
        }
    }
}

impl Principal<'_> {
    /// Caller supplies the authenticated owner principal and pinned policy.
    pub fn receive_submission(
        &self,
        db: &mut Database,
        store: &Store,
        policy: &ComputePolicy<'_>,
        code: u8,
        stream: UnixStream,
    ) -> io::Result<()> {
        let mut request = Request {
            stream,
            deadline: Instant::now() + Duration::from_secs(30),
        };
        let response = request
            .execute(db, store, policy, self, code)
            .unwrap_or_else(RuntimeCode::body);
        request
            .stream
            .set_write_timeout(Some(Duration::from_secs(5)))?;
        request.stream.write_all(&serde_json::to_vec(&response)?)
    }
}
