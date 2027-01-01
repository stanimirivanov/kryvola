//! Trusted daemon decisions only. The caller authenticates the operation and
//! supplies the daemon clock, sampled after obtaining the writer lock.
use crate::{
    db::Database,
    peer::{Attempt, identifier},
};
use rusqlite::{Error, OptionalExtension, Result, Transaction, params};

fn counter(row: &rusqlite::Row<'_>) -> Result<u64> {
    u64::try_from(row.get::<_, i64>(0)?).map_err(|_| Error::InvalidQuery)
}

fn integer(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| Error::InvalidQuery)
}

#[path = "release.rs"]
pub(crate) mod release;
#[path = "selection.rs"]
pub(crate) mod selection;

const LEASE_MS: u64 = 30_000;

pub(crate) fn initialize(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "
 CREATE TABLE IF NOT EXISTS attempts(
 tenant TEXT NOT NULL, operation_id TEXT NOT NULL, epoch INTEGER NOT NULL,
 fence INTEGER NOT NULL, execution TEXT NOT NULL UNIQUE,
 observed INTEGER NOT NULL, expires INTEGER NOT NULL, retired INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(tenant,operation_id), FOREIGN KEY(tenant,operation_id) REFERENCES operations
 ) STRICT;
 CREATE TABLE IF NOT EXISTS selected(
 tenant TEXT NOT NULL, operation_id TEXT NOT NULL,
 execution TEXT UNIQUE NOT NULL REFERENCES receipts(execution),
 upload TEXT UNIQUE NOT NULL REFERENCES executions(upload),
 digest TEXT NOT NULL, receipt TEXT UNIQUE NOT NULL REFERENCES receipts(digest),
 PRIMARY KEY(tenant,operation_id), FOREIGN KEY(tenant,operation_id) REFERENCES attempts
 ) STRICT;
 CREATE TABLE IF NOT EXISTS revoked(approval TEXT PRIMARY KEY) STRICT;
 CREATE TABLE IF NOT EXISTS disclosures(
 id TEXT PRIMARY KEY, execution TEXT UNIQUE NOT NULL REFERENCES selected(execution),
 approval BLOB NOT NULL, payload BLOB NOT NULL, signature BLOB NOT NULL
 ) STRICT;
 CREATE TABLE IF NOT EXISTS barriers(
 tenant TEXT NOT NULL, operation_id TEXT NOT NULL, fence INTEGER NOT NULL,
 cancel_key TEXT, successor TEXT,
 CHECK((cancel_key IS NULL) != (successor IS NULL)),
 PRIMARY KEY(tenant,operation_id), FOREIGN KEY(tenant,operation_id) REFERENCES operations
 ) STRICT;",
    )
}

pub(crate) struct Operation<'a> {
    pub tenant: &'a str,
    pub id: &'a str,
    pub workflow: u64,
}
pub(crate) struct Lease {
    pub attempt: Attempt,
    pub expires: u64,
}

impl Operation<'_> {
    fn key(&self) -> [&str; 2] {
        [self.tenant, self.id]
    }

    fn deadline(&self, tx: &Transaction<'_>) -> Result<u64> {
        let bytes: Vec<u8> = tx.query_row(
            "SELECT intent FROM operations WHERE tenant=?1 AND operation_id=?2",
            self.key(),
            |r| r.get(0),
        )?;
        let body: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| Error::InvalidQuery)?;
        let op = &body["operation"];
        if op["workflow_epoch"].as_str().and_then(|v| v.parse().ok()) != Some(self.workflow) {
            return Err(Error::InvalidQuery);
        }
        op["deadline_unix_ms"]
            .as_str()
            .and_then(|v| v.parse().ok())
            .ok_or(Error::InvalidQuery)
    }

    fn blocked(&self, tx: &Transaction<'_>) -> Result<bool> {
        tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM barriers WHERE tenant=?1 AND operation_id=?2)",
            self.key(),
            |r| r.get(0),
        )
    }

    /// One physical execution for this admitted epoch. Recovery targets are
    /// never automatic grants. A retry only reattaches to the same execution.
    pub fn claim(
        &self,
        db: &mut Database,
        execution: &str,
        clock: impl FnOnce() -> Option<u64>,
    ) -> Result<Lease> {
        if !identifier(execution) {
            return Err(Error::InvalidQuery);
        }
        db.write(|tx| {
            let deadline = self.deadline(tx)?;
            if self.blocked(tx)? || self.selected(tx)?.is_some() {
                return Err(Error::InvalidQuery);
            }
            let now = clock().ok_or(Error::InvalidQuery)?;
            if now < deadline {
                let expires=now.saturating_add(LEASE_MS).min(deadline);
                tx.execute(
                    "INSERT INTO attempts(tenant,operation_id,epoch,fence,execution,observed,expires)
                     VALUES(?1,?2,1,1,?3,?4,?5) ON CONFLICT(tenant,operation_id) DO NOTHING",
                    params![self.tenant,self.id,execution,integer(now)?,integer(expires)?],
                )?;
            }
            let attempt = Attempt {
                epoch: 1,
                fence: 1,
                execution: execution.to_owned(),
            };
            if !self.current(tx, &attempt, now)? {
                return Ok(None);
            }
            let expires = tx.query_row(
                "SELECT expires FROM attempts WHERE tenant=?1 AND operation_id=?2",
                self.key(),
                counter,
            )?;
            Ok(Some(Lease { attempt, expires }))
        })?
        .ok_or(Error::InvalidQuery)
    }

    /// Run in the same writer transaction as the protected mutation.
    /// Commit a negative decision so expiry cannot be undone by clock rollback.
    pub fn current(&self, tx: &Transaction<'_>, attempt: &Attempt, now: u64) -> Result<bool> {
        self.deadline(tx)?;
        if self.blocked(tx)? {
            return Ok(false);
        }
        tx.execute(
            "UPDATE attempts SET retired=1 WHERE tenant=?1 AND operation_id=?2 AND expires<=?3",
            params![self.tenant, self.id, integer(now)?],
        )?;
        Ok(tx.execute(
            "UPDATE attempts SET observed=?6 WHERE tenant=?1 AND operation_id=?2
 AND epoch=?3 AND fence=?4 AND execution=?5 AND retired=0 AND observed<=?6
 AND NOT EXISTS(SELECT 1 FROM selected WHERE tenant=?1 AND operation_id=?2)",
            params![
                self.tenant,
                self.id,
                integer(attempt.epoch)?,
                integer(attempt.fence)?,
                attempt.execution,
                integer(now)?
            ],
        )? == 1)
    }

    pub fn cancel(&self, db: &mut Database, key: &str) -> Result<u64> {
        if !identifier(key) {
            return Err(Error::InvalidQuery);
        }
        db.write(|tx| self.barrier(tx, Some(key), None))
    }
    pub fn recover(&self, db: &mut Database) -> Result<(u64, u64)> {
        let next = self.workflow.checked_add(1).ok_or(Error::InvalidQuery)?;
        let fence = db.write(|tx| self.barrier(tx, None, Some(next.to_string())))?;
        Ok((fence, next))
    }

    #[cfg(test)]
    pub(crate) fn cancel_in_test(&self, tx: &Transaction<'_>) -> Result<u64> {
        self.barrier(tx, Some("cancel"), None)
    }

    fn barrier(
        &self,
        tx: &Transaction<'_>,
        cancel: Option<&str>,
        next: Option<String>,
    ) -> Result<u64> {
        self.deadline(tx)?;
        let prior=tx.query_row(
 "SELECT fence,cancel_key,successor FROM barriers WHERE tenant=?1 AND operation_id=?2",
 self.key(),
 |r|Ok((counter(r)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?)),
 ).optional()?;
        let previous = match prior {
            Some((fence, key, target)) if key.as_deref() == cancel && target == next => {
                return Ok(fence);
            }
            Some((_, Some(_), _)) => return Err(Error::InvalidQuery),
            Some((fence, None, _)) => fence,
            None => tx
                .query_row(
                    "SELECT fence FROM attempts WHERE tenant=?1 AND operation_id=?2",
                    self.key(),
                    counter,
                )
                .optional()?
                .unwrap_or(0),
        };
        let fence = previous.checked_add(1).ok_or(Error::InvalidQuery)?;
        tx.execute(
            "INSERT INTO barriers VALUES(?1,?2,?3,?4,?5)
 ON CONFLICT(tenant,operation_id) DO UPDATE SET fence=?3,cancel_key=?4,successor=?5",
            params![self.tenant, self.id, integer(fence)?, cancel, next],
        )?;
        tx.execute(
            "UPDATE attempts SET retired=1 WHERE tenant=?1 AND operation_id=?2",
            self.key(),
        )?;
        tx.execute(
            "DELETE FROM pending WHERE tenant=?1 AND operation_id=?2",
            self.key(),
        )?;
        Ok(fence)
    }
}

#[cfg(test)]
#[path = "../tests/attempt/mod.rs"]
mod tests;

#[path = "workflow.rs"]
pub(crate) mod workflow;

#[path = "control.rs"]
pub(crate) mod control;
