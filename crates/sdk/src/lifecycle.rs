//! Reconnect with a fresh scoped grant for each action. Never persist one-use tokens.
use super::{Client, Handle, RuntimeCode};
use RuntimeCode::{InvalidRequest, Unavailable};
use kryvola_protocol::runtime::{CONTROL_BYTES, Envelope};
use serde_json::Value;
use std::{
    io::{Read, Write},
    net::Shutdown,
    time::{Duration, Instant},
};
type Result<T> = std::result::Result<T, RuntimeCode>;

#[derive(Debug, PartialEq, Eq)]
pub enum State {
    Running,
    ComputeSelected,
    Released,
    Cancelled,
    RecoveryFenced,
    Expired,
    Failed,
}
impl State {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Running => "RUNNING",
            Self::ComputeSelected => "COMPUTE_SELECTED",
            Self::Released => "RELEASED",
            Self::Cancelled => "CANCELLED",
            Self::RecoveryFenced => "RECOVERY_FENCED",
            Self::Expired => "EXPIRED",
            Self::Failed => "FAILED",
        }
    }
}

const LIMIT: Duration = Duration::from_secs(5);

impl Client {
    fn control(&self, h: &Handle, action: u8, end: Instant) -> Result<Vec<u8>> {
        let mut header = vec![7, action];
        for field in [&h.tenant_scope, &h.operation_id] {
            if !(1..=128).contains(&field.len()) {
                return Err(InvalidRequest);
            }
            header.push(field.len() as u8);
            header.extend_from_slice(field.as_bytes());
        }
        header.extend(h.workflow_epoch.to_le_bytes());
        let mut s = self.connect()?;
        let timeout = || {
            end.checked_duration_since(Instant::now())
                .ok_or(Unavailable)
        };
        s.set_write_timeout(Some(timeout()?))
            .map_err(|_| Unavailable)?;
        s.write_all(&header).map_err(|_| Unavailable)?;
        let mut proof = [0; 33];
        proof[0] = action;
        let mut offset = 1;
        while offset < proof.len() {
            s.set_read_timeout(Some(timeout()?))
                .map_err(|_| Unavailable)?;
            let n = s.read(&mut proof[offset..]).map_err(|_| Unavailable)?;
            if n == 0 {
                return Err(Unavailable);
            }
            offset += n;
        }
        s.set_write_timeout(Some(timeout()?))
            .map_err(|_| Unavailable)?;
        s.write_all(&proof).map_err(|_| Unavailable)?;
        s.shutdown(Shutdown::Write).map_err(|_| Unavailable)?;
        let mut raw = Vec::new();
        let mut buf = [0; 1024];
        while raw.len() <= CONTROL_BYTES {
            s.set_read_timeout(Some(timeout()?))
                .map_err(|_| Unavailable)?;
            let n = s.read(&mut buf).map_err(|_| Unavailable)?;
            if n == 0 {
                if raw.is_empty() {
                    return Err(Unavailable);
                }
                if let Ok(code) = RuntimeCode::decode(&raw) {
                    return Err(code);
                }
                return Ok(raw);
            }
            raw.extend_from_slice(&buf[..n]);
        }
        Err(RuntimeCode::PayloadTooLarge)
    }
    pub fn status(&self, h: &Handle) -> Result<State> {
        self.observe(h, Instant::now() + LIMIT)
    }
    #[cfg(feature = "status-probe")]
    pub fn status_probe(&self, h: &Handle) -> Result<String> {
        let (_, body) = self.status_body(h, Instant::now() + LIMIT)?;
        projection(
            &body,
            h,
            option_env!("KRYVOLA_STATUS_REVISION").ok_or(InvalidRequest)?,
        )
    }
    fn observe(&self, h: &Handle, end: Instant) -> Result<State> {
        Ok(self.status_body(h, end)?.0)
    }
    fn status_body(&self, h: &Handle, end: Instant) -> Result<(State, Value)> {
        let raw = self.control(h, 1, end)?;
        let body: Value = serde_json::from_slice(&raw).map_err(|_| InvalidRequest)?;
        if body.to_string().as_bytes() != raw || body["schema_version"] != "1" {
            return Err(InvalidRequest);
        }
        let r = Envelope::OperationResponse.decode(body["response"].to_string().as_bytes())?;
        let op = &r["operation"];
        if op["operation_id"] != h.operation_id
            || op["tenant_scope"] != h.tenant_scope
            || op["workflow_epoch"].as_str().and_then(|s| s.parse().ok()) != Some(h.workflow_epoch)
        {
            return Err(InvalidRequest);
        }
        let state = match (body["state"].as_str(), r["public_status"].as_str()) {
            (Some("RELEASED"), Some("RELEASED")) => Ok(State::Released),
            (Some("RECOVERY_FENCED"), Some("CANCELLED")) => Ok(State::RecoveryFenced),
            (Some("CANCELLED"), Some("CANCELLED")) => Ok(State::Cancelled),
            (Some("PARKED" | "EXPIRED"), Some("EXPIRED")) => Ok(State::Expired),
            (Some("FAILED"), None) => Ok(State::Failed),
            (Some("PENDING" | "PREPARE" | "DISPATCH" | "WAIT" | "SELECT" | "BLOCKED"), None) => {
                Ok(State::Running)
            }
            (
                Some("RELEASE" | "SELECT" | "FAILED" | "WAIT" | "DISPATCH"),
                Some("COMPUTE_SELECTED"),
            ) => Ok(State::ComputeSelected),
            _ => Err(InvalidRequest),
        }?;
        Ok((state, body))
    }
    /// None means the local wait elapsed. It never mutates the operation.
    pub fn wait(&self, h: &Handle, timeout: Duration) -> Result<Option<State>> {
        let end = Instant::now().checked_add(timeout).ok_or(InvalidRequest)?;
        while Instant::now() < end {
            match self.observe(h, end.min(Instant::now() + LIMIT)) {
                Ok(State::Running | State::ComputeSelected) => {}
                Err(Unavailable) if Instant::now() >= end => return Ok(None),
                result => return result.map(Some),
            }
            std::thread::sleep(
                end.saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(500)),
            );
        }
        Ok(None)
    }
    pub fn cancel(&self, h: &Handle) -> Result<u64> {
        let response = Envelope::CancelOperationResponse.decode(&self.control(
            h,
            2,
            Instant::now() + LIMIT,
        )?)?;
        if response["outcome"] != "CANCELLED" {
            return Err(Unavailable);
        }
        response["fence"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .filter(|n| *n > 0)
            .ok_or(InvalidRequest)
    }
}

#[test]
fn installed_projection_requires_the_received_revision_and_operation() {
    let h = Handle {
        operation_id: "job".into(),
        tenant_scope: "tenant".into(),
        workflow_epoch: 0,
    };
    let rev = "a".repeat(40);
    let value = serde_json::json!({"status_probe":{"revision":rev,"operation":"job","phase":"CANCELLED"},"state":"CANCELLED"});
    assert_eq!(
        projection(&value, &h, &rev),
        Ok(format!("job CANCELLED {rev}"))
    );
    assert!(projection(&value, &h, &"b".repeat(40)).is_err());
    let mut broken = value.clone();
    broken["status_probe"]["operation"] = "other".into();
    assert!(projection(&broken, &h, &rev).is_err());
    broken["status_probe"] = Value::Null;
    assert!(projection(&broken, &h, &rev).is_err());
}

#[cfg(any(test, feature = "status-probe"))]
fn projection(body: &Value, h: &Handle, rev: &str) -> Result<String> {
    let v = &body["status_probe"];
    let phase = v["phase"].as_str().ok_or(InvalidRequest)?;
    let op = v["operation"].as_str().ok_or(InvalidRequest)?;
    let seen = v["revision"].as_str().ok_or(InvalidRequest)?;
    if op != h.operation_id || body["state"] != phase || seen != rev || rev.len() != 40 {
        return Err(InvalidRequest);
    }
    Ok(format!("{op} {phase} {seen}"))
}
