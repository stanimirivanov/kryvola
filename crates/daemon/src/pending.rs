//! Durable admission-to-workflow handoff. No process starts in a scan.
//! A committed claim survives a crash even if the caller never sees the count.
use crate::{db::Database, grants};
use rusqlite::{Error, ErrorCode, Transaction, params};
use std::time::{Duration, Instant};

pub(crate) const BATCH: usize = 16;
const INTERVAL: Duration = Duration::from_secs(1);

pub(crate) fn initialize(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    crate::store::inputs::initialize(tx)?;
    grants::initialize(tx)?;
    tx.execute_batch(
        "
    CREATE TABLE IF NOT EXISTS workflow_claims(
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        tenant TEXT NOT NULL, operation_id TEXT NOT NULL, claimed_ms INTEGER NOT NULL,
        state TEXT NOT NULL, UNIQUE(tenant,operation_id),
        FOREIGN KEY(tenant,operation_id) REFERENCES operations
    ) STRICT;
    CREATE TABLE IF NOT EXISTS claim_audit(
        claim INTEGER PRIMARY KEY REFERENCES workflow_claims(seq),
        outcome TEXT NOT NULL CHECK(outcome IN ('PREPARE','EXPIRED','BLOCKED'))
    ) STRICT;",
    )
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Busy,
    Unavailable,
}

#[derive(Default)]
pub(crate) struct Scanner {
    next: Option<Instant>,
}

impl Scanner {
    /// Hints carry no operation identity or authority and naturally coalesce.
    pub(crate) fn hint(&mut self) {
        self.next = None;
    }

    /// Call on startup and on timer or hint. Always yield after one page.
    /// The monotonic timer is separate from the registry's deadline clock.
    pub(crate) fn poll(
        &mut self,
        db: &mut Database,
        now: Instant,
        clock: impl FnOnce() -> Option<u64>,
    ) -> Result<usize, Failure> {
        if self.next.is_some_and(|next| now < next) {
            return Ok(0);
        }
        self.next = now.checked_add(INTERVAL);
        let (scanned, ready) = db
            .write(|tx| {
                let at = clock().ok_or(Error::InvalidQuery)?;
                scan(tx, at)
            })
            .map_err(|error| match error.sqlite_error_code() {
                Some(ErrorCode::DatabaseBusy) => Failure::Busy,
                _ => Failure::Unavailable,
            })?;
        if scanned == BATCH {
            self.hint();
        }
        Ok(ready)
    }
}

fn scan(tx: &Transaction<'_>, at: u64) -> rusqlite::Result<(usize, usize)> {
    // Materialize only keys in insertion order. Do not iterate a live cursor
    // over the same table being drained or filter an unbounded history.
    let mut query =
        tx.prepare("SELECT tenant,operation_id FROM pending ORDER BY rowid LIMIT ?1")?;
    let page = query
        .query_map([BATCH as i64], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut ready = 0;
    for (tenant, id) in &page {
        let key = [tenant, id];
        let (deadline, blocked): (String, bool) = tx.query_row(
            "SELECT json_extract(CAST(intent AS TEXT),'$.operation.deadline_unix_ms'),
             EXISTS(SELECT 1 FROM barriers WHERE tenant=?1 AND operation_id=?2)
             OR EXISTS(SELECT 1 FROM selected WHERE tenant=?1 AND operation_id=?2)
             OR EXISTS(SELECT 1 FROM revoked WHERE approval=o.approval_digest)
             FROM operations o WHERE tenant=?1 AND operation_id=?2",
            key,
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let state = if blocked {
            "BLOCKED"
        } else if at >= deadline.parse::<u64>().map_err(|_| Error::InvalidQuery)? {
            "EXPIRED"
        } else {
            "PREPARE"
        };
        let added = tx.execute(
            "INSERT INTO workflow_claims(tenant,operation_id,claimed_ms,state)
            VALUES(?1,?2,?3,?4) ON CONFLICT(tenant,operation_id) DO NOTHING",
            params![
                tenant,
                id,
                i64::try_from(at).map_err(|_| Error::InvalidQuery)?,
                state
            ],
        )?;
        if added == 1 {
            tx.execute(
                "INSERT INTO claim_audit(claim,outcome) VALUES(?1,?2)",
                params![tx.last_insert_rowid(), state],
            )?;
            ready += usize::from(state == "PREPARE");
        }
        if tx.execute(
            "DELETE FROM pending WHERE tenant=?1 AND operation_id=?2",
            key,
        )? != 1
        {
            return Err(Error::InvalidQuery);
        }
    }
    Ok((page.len(), ready))
}
