//! One lifecycle request per authenticated local connection. The caller
//! half-closes after the action byte and opaque 32-byte one-use credential.
//! Operation identifiers and roles are never accepted from the wire.
use super::Operation;
use crate::{
    db::Database,
    peer::{Action, Grants, Peer, clock},
};
use kryvola_protocol::runtime::{Envelope, RuntimeCode};
use rusqlite::{Error, Transaction};
use serde_json::{Value, json};
use std::io::{self, Read, Write};

const STATUS: u8 = 1;
const CANCEL: u8 = 2;
const RECOVER: u8 = 3;

fn checked(schema: Envelope, body: Value) -> rusqlite::Result<Value> {
    let bytes = serde_json::to_vec(&body).map_err(|_| Error::InvalidQuery)?;
    schema.decode(&bytes).map_err(|_| Error::InvalidQuery)
}

impl Operation<'_> {
    fn response(&self, tx: &Transaction<'_>) -> rusqlite::Result<Value> {
        let status = self.read_status(tx)?;
        let raw: Vec<u8> = tx.query_row(
            "SELECT intent FROM operations WHERE tenant=?1 AND operation_id=?2",
            self.key(),
            |r| r.get(0),
        )?;
        let body: Value = serde_json::from_slice(&raw).map_err(|_| Error::InvalidQuery)?;
        let op = &body["operation"];
        if op["tenant_scope"] != self.tenant || op["operation_id"] != self.id {
            return Err(Error::InvalidQuery);
        }
        let response = checked(
            Envelope::OperationResponse,
            json!({
                "schema_version":"1","public_status":status.result,"operation":op
            }),
        )?;
        // Keep local progress distinct from the frozen public result vocabulary.
        let state = match status.result {
            Some("RELEASED") => "RELEASED",
            Some("CANCELLED") if tx.query_row(
                "SELECT successor IS NOT NULL FROM barriers WHERE tenant=?1 AND operation_id=?2",
                self.key(), |r|r.get::<_,bool>(0)
            )? => "RECOVERY_FENCED",
            Some("CANCELLED") => "CANCELLED",
            _ => status.state.as_str(),
        };
        Ok(
            json!({"schema_version":"1","state":state,"response":response,
            "waiting_attempt":status.waiting_attempt.map(|n|n.to_string())}),
        )
    }
}

fn dispatch(
    db: &mut Database,
    g: &mut Grants,
    peer: &Peer,
    request: &[u8],
) -> Result<Value, RuntimeCode> {
    let (&code, bytes) = request.split_first().ok_or(RuntimeCode::InvalidRequest)?;
    let token: &[u8; 32] = bytes.try_into().map_err(|_| RuntimeCode::InvalidRequest)?;
    let scope = g.scope(token).ok_or(RuntimeCode::Forbidden)?;
    if !matches!(
        (code, &scope.action),
        (STATUS, Action::Status) | (CANCEL, Action::Cancel) | (RECOVER, Action::Recover)
    ) {
        return Err(RuntimeCode::Forbidden);
    }
    let expires = g
        .consume(peer, token, &scope)
        .ok_or(RuntimeCode::Forbidden)?;
    let op = Operation {
        tenant: &scope.tenant,
        id: &scope.operation,
        workflow: scope.workflow,
    };
    db.write(|tx| {
        if clock().is_none_or(|now| now >= expires) {
            return Err(Error::InvalidQuery);
        }
        match code {
            STATUS => op.response(tx),
            CANCEL => {
                // A fresh grant after a lost reply repeats this same operation barrier.
                let fence = op.barrier(tx, Some("owner-cancel"), None)?;
                checked(
                    Envelope::CancelOperationResponse,
                    json!({"schema_version":"1","outcome":"CANCELLED","fence":fence.to_string()}),
                )
            }
            RECOVER => {
                let next = op
                    .workflow
                    .checked_add(1)
                    .ok_or(Error::InvalidQuery)?
                    .to_string();
                let fence = op.barrier(tx, None, Some(next.clone()))?;
                checked(
                    Envelope::RecoveryFenceResponse,
                    json!({"schema_version":"1","outcome":"RECOVERY_FENCED",
                    "fence":fence.to_string(),"successor_epoch":next}),
                )
            }
            _ => Err(Error::InvalidQuery),
        }
    })
    .map_err(|e| match e {
        Error::InvalidQuery | Error::QueryReturnedNoRows => RuntimeCode::Forbidden,
        _ => RuntimeCode::Unavailable,
    })
}

/// Serve an already authenticated peer. A write failure never rolls back
/// a committed fence. The peer must obtain a fresh grant before retrying.
pub fn serve_control(db: &mut Database, g: &mut Grants, peer: Peer) -> io::Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut request = [0; 34];
    let mut n = 0;
    while n < request.len() {
        let remaining = deadline
            .checked_duration_since(std::time::Instant::now())
            .ok_or(io::ErrorKind::TimedOut)?;
        peer.stream().set_read_timeout(Some(remaining))?;
        let read = peer.stream().read(&mut request[n..])?;
        if read == 0 {
            break;
        }
        n += read;
    }
    let result = dispatch(db, g, &peer, &request[..n]).unwrap_or_else(RuntimeCode::body);
    peer.stream().write_all(&serde_json::to_vec(&result)?)
}

#[cfg(test)]
#[path = "../tests/control/mod.rs"]
mod tests;
