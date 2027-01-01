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
        let body = json!({"schema_version":"1","state":state,"response":response,
            "waiting_attempt":status.waiting_attempt.map(|n|n.to_string())});
        #[cfg(feature = "status-probe")]
        let body = {
            let mut probe = body;
            probe["status_probe"] = json!({"revision":option_env!("KRYVOLA_STATUS_REVISION"),
                "operation":self.id,"phase":state});
            probe
        };
        Ok(body)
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

/// Resolve a control grant for one authenticated connection. The launcher
/// binds its owner account to one tenant and principal. No tenant, role or
/// signer is accepted from a remote request.
pub fn serve_local(db: &mut Database, peer: Peer, tenant: &str, owner: &str) -> io::Result<()> {
    route(db, peer, tenant, owner, None, None)
}

pub fn serve_request(
    db: &mut Database,
    peer: Peer,
    tenant: &str,
    owner: &str,
    store: &crate::store::Store,
    policy: &crate::admission::ComputePolicy<'_>,
) -> io::Result<()> {
    route(db, peer, tenant, owner, Some((store, policy)), None)
}

use crate::runner::Runtime;
use ring::signature::Ed25519KeyPair;

impl Runtime<'_> {
    pub fn serve(
        &self,
        db: &mut Database,
        peer: Peer,
        tenant: &str,
        store: &crate::store::Store,
        signer: Option<&Ed25519KeyPair>,
    ) -> io::Result<()> {
        route(
            db,
            peer,
            tenant,
            self.compute.trust.signer,
            Some((store, &self.compute)),
            Some((self, signer)),
        )
    }
}

fn route(
    db: &mut Database,
    peer: Peer,
    tenant: &str,
    owner: &str,
    submission: Option<(&crate::store::Store, &crate::admission::ComputePolicy<'_>)>,
    authority: Option<(&Runtime<'_>, Option<&Ed25519KeyPair>)>,
) -> io::Result<()> {
    use crate::peer::{Role, Scope, identifier};
    let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
    let mut stream = peer.stream();
    let mut header = [0; 2];
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut read = |mut buf: &mut [u8]| -> io::Result<()> {
        while !buf.is_empty() {
            stream.set_read_timeout(Some(
                deadline
                    .checked_duration_since(std::time::Instant::now())
                    .ok_or(io::ErrorKind::TimedOut)?,
            ))?;
            let n = stream.read(buf)?;
            if n == 0 {
                return Err(denied());
            }
            buf = &mut buf[n..];
        }
        Ok(())
    };
    read(&mut header)?;
    if header == [8, 1] && peer.role() == Role::Owner {
        let (runtime, Some(signer)) = authority.ok_or_else(denied)? else {
            return Err(denied());
        };
        return runtime.receive_release(db, tenant, signer, stream.try_clone()?);
    }
    if let [code @ (9 | 10), 1] = header {
        if peer.role() != Role::Owner {
            return Err(denied());
        }
        let (runtime, _) = authority.ok_or_else(denied)?;
        let (store, _) = submission.ok_or_else(denied)?;
        return runtime.read_result(db, store, &peer, tenant, code == 10);
    }
    if let [code @ 4..=6, 1] = header {
        let (store, policy) = submission.ok_or_else(denied)?;
        if peer.role() != Role::Owner || policy.trust.signer != owner {
            return Err(denied());
        }
        let principal = crate::admission::Principal {
            tenant,
            identity: owner,
        };
        return principal.receive_submission(db, store, policy, code, peer.stream().try_clone()?);
    }
    // Scoped owner lifecycle. Keep the original local control framing for
    // existing launchers. Never mint a grant for another tenant's handle.
    if let [7, action @ (STATUS | CANCEL)] = header {
        let mut size = [0];
        read(&mut size)?;
        if size[0] == 0 || size[0] as usize != tenant.len() {
            return Err(denied());
        }
        let mut requested = vec![0; tenant.len()];
        read(&mut requested)?;
        if requested != tenant.as_bytes() {
            return Err(denied());
        }
        read(&mut size)?;
        header = [action, size[0]];
    }
    let action = match (header[0], peer.role()) {
        (STATUS, Role::Owner) => Action::Status,
        (CANCEL, Role::Owner) => Action::Cancel,
        (RECOVER, Role::Admin) => Action::Recover,
        _ => return Err(denied()),
    };
    let n = usize::from(header[1]);
    if !(1..=128).contains(&n) {
        return Err(denied());
    }
    let mut id = vec![0; n];
    read(&mut id)?;
    let operation = String::from_utf8(id).map_err(|_| denied())?;
    if !identifier(&operation) {
        return Err(denied());
    }
    let mut epoch = [0; 8];
    read(&mut epoch)?;
    let workflow = u64::from_le_bytes(epoch);
    db.write(|tx| {
        tx.query_row(
            "SELECT 1 FROM operations WHERE tenant=?1 AND operation_id=?2 AND principal=?3
          AND json_extract(CAST(intent AS TEXT),'$.operation.workflow_epoch')=?4",
            [tenant, &operation, owner, &workflow.to_string()],
            |_| Ok(()),
        )
    })
    .map_err(|_| denied())?;
    let mut grants = Grants::default();
    let token = grants
        .issue(
            Scope {
                tenant: tenant.to_owned(),
                operation,
                workflow,
                action,
            },
            clock().ok_or_else(denied)?.saturating_add(5000),
        )
        .ok_or_else(denied)?;
    stream.write_all(&token)?;
    serve_control(db, &mut grants, peer)
}
