//! Single-writer reducer. Only the returned effect may run, after commit.
//! Reports acknowledge a revision. Receipts, selections and disclosures are
//! read directly from the registry even if the corresponding reply was lost.
use super::{Operation, selection::Selected};
use crate::{db::Database, peer::Attempt, pending};
use rusqlite::{Error, OptionalExtension, Result, Transaction, params};

const WINDOW: i64 = 16;
const LIMIT: i64 = 4096;

pub(crate) fn initialize(tx: &Transaction<'_>) -> Result<()> {
    pending::initialize(tx)?;
    tx.execute_batch("
    CREATE TRIGGER IF NOT EXISTS stop_late_prepare BEFORE INSERT ON attempts
    WHEN EXISTS(SELECT 1 FROM workflow_claims WHERE tenant=NEW.tenant
        AND operation_id=NEW.operation_id AND state IN ('FAILED','EXPIRED','BLOCKED'))
    BEGIN SELECT RAISE(ABORT,'workflow stopped'); END;
    CREATE TRIGGER IF NOT EXISTS stop_late_release BEFORE INSERT ON disclosures
    WHEN EXISTS(SELECT 1 FROM selected JOIN workflow_claims USING(tenant,operation_id)
        WHERE execution=NEW.execution AND state='FAILED')
    BEGIN SELECT RAISE(ABORT,'workflow stopped'); END;
    CREATE TABLE IF NOT EXISTS checkpoints(
        claim INTEGER PRIMARY KEY REFERENCES workflow_claims(seq),
        binding BLOB NOT NULL, version INTEGER NOT NULL, observed INTEGER NOT NULL,
        failures INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS workflow_history(
        claim INTEGER NOT NULL REFERENCES checkpoints(claim),
        slot INTEGER NOT NULL, version INTEGER NOT NULL, state TEXT NOT NULL, at_ms INTEGER NOT NULL,
        PRIMARY KEY(claim,slot)
    ) STRICT;")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Effect {
    Prepare(String),
    Dispatch(String),
    Reconcile(String),
    Wait(String),
    Select(Selected),
    Release(Selected),
    Released,
    Expired(u64),
    Failed,
    Cancelled,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Step {
    pub version: i64,
    pub effect: Effect,
}
#[derive(PartialEq, Eq, Clone, Copy)]
pub(crate) enum Report {
    Retry,
    Running,
    Failed,
}

pub(crate) struct Status {
    pub state: String,
    pub result: Option<&'static str>,
    pub waiting_attempt: Option<u64>,
}

struct Snapshot {
    seq: i64,
    state: String,
    version: i64,
    observed: i64,
    failures: i64,
    binding: blake3::Hash,
}

impl Operation<'_> {
    fn snapshot(&self, tx: &Transaction<'_>) -> Result<Snapshot> {
        self.deadline(tx)?;
        let (seq, state, at, intent, key): (i64, String, i64, Vec<u8>, String) = tx.query_row(
            "SELECT seq,state,claimed_ms,intent,request_key FROM workflow_claims
             JOIN operations USING(tenant,operation_id) WHERE tenant=?1 AND operation_id=?2",
            self.key(),
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
        let body: serde_json::Value =
            serde_json::from_slice(&intent).map_err(|_| Error::InvalidQuery)?;
        let op = &body["operation"];
        if op["idempotency_key"] != key
            || op["tenant_scope"] != self.tenant
            || op["operation_id"] != self.id
        {
            return Err(Error::InvalidQuery);
        }
        let binding = blake3::hash(&intent);
        let prior = tx
            .query_row(
                "SELECT version,observed,failures,binding FROM checkpoints WHERE claim=?1",
                [seq],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, Vec<u8>>(3)?)),
            )
            .optional()?;
        let (version, observed, failures) = match prior {
            Some((v, t, f, b)) if b == binding.as_bytes() => (v, t, f),
            None if matches!(state.as_str(), "PREPARE" | "BLOCKED" | "EXPIRED") => (0, at, 0),
            _ => return Err(Error::InvalidQuery),
        };
        Ok(Snapshot {
            seq,
            state,
            version,
            observed,
            failures,
            binding,
        })
    }

    #[cfg(test)]
    pub(crate) fn status(&self, db: &mut Database) -> Result<Status> {
        db.write(|tx| self.read_status(tx))
    }

    pub(super) fn read_status(&self, tx: &Transaction<'_>) -> Result<Status> {
        let state = match self.snapshot(tx) {
            Ok(snapshot) => snapshot.state,
            Err(Error::QueryReturnedNoRows) => {
                self.deadline(tx)?;
                if self.blocked(tx)? {
                    "CANCELLED".to_owned()
                } else {
                    tx.query_row(
                        "SELECT 'PENDING' FROM pending WHERE tenant=?1 AND operation_id=?2",
                        self.key(),
                        |r| r.get(0),
                    )?
                }
            }
            Err(e) => return Err(e),
        };
        let result = if self.disclosed(tx)? {
            Some("RELEASED")
        } else if self.blocked(tx)? {
            Some("CANCELLED")
        } else if self.selected(tx)?.is_some() {
            Some("COMPUTE_SELECTED")
        } else if matches!(state.as_str(), "EXPIRED" | "PARKED") {
            Some("EXPIRED")
        } else {
            None
        };
        let waiting_attempt = if state == "PARKED" && result == Some("EXPIRED") {
            Some(tx.query_row(
                "SELECT epoch FROM attempts WHERE tenant=?1 AND operation_id=?2",
                self.key(),
                super::counter,
            )?)
        } else {
            None
        };
        Ok(Status {
            state,
            result,
            waiting_attempt,
        })
    }

    fn disclosed(&self, tx: &Transaction<'_>) -> Result<bool> {
        tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM disclosures JOIN selected USING(execution)
            WHERE tenant=?1 AND operation_id=?2)",
            self.key(),
            |r| r.get(0),
        )
    }

    pub(crate) fn advance(
        &self,
        db: &mut Database,
        report: Option<(i64, Report)>,
        clock: impl FnOnce() -> Option<u64>,
    ) -> Result<Step> {
        db.write(|tx| {
            let s = self.snapshot(tx)?;
            let now = clock().ok_or(Error::InvalidQuery)?;
            let at = super::integer(now)?;
            if at < s.observed || report.is_some_and(|(v, _)| v != s.version) {
                return Err(Error::InvalidQuery);
            }
            let report = report.map(|(_, r)| r);
            let (mut state, mut effect) = self.decide(tx, &s, now, report)?;
            let same = state == s.state;
            let failures = if same {
                s.failures + i64::from(report == Some(Report::Retry))
            } else {
                0
            };
            if same && matches!(state, "FAILED" | "CANCELLED" | "RELEASED" | "PARKED") {
                return Ok(Step {
                    version: s.version,
                    effect,
                });
            }
            if !matches!(state, "RELEASED" | "CANCELLED" | "PARKED")
                && (s.version >= LIMIT - 1
                    || failures >= (if state == "DISPATCH" { 2 } else { 3 })
                    || (same && report == Some(Report::Failed)))
            {
                state = "FAILED";
                effect = Effect::Failed;
            }
            if state == "FAILED" {
                tx.execute(
                    "UPDATE attempts SET retired=1 WHERE tenant=?1 AND operation_id=?2",
                    self.key(),
                )?;
            }
            let version = s.version.checked_add(1).ok_or(Error::InvalidQuery)?;
            tx.execute(
                "INSERT INTO checkpoints VALUES(?1,?2,?3,?4,?5)
                ON CONFLICT(claim) DO UPDATE SET version=?3,observed=?4,failures=?5",
                params![s.seq, s.binding.as_bytes(), version, at, failures],
            )?;
            tx.execute(
                "UPDATE workflow_claims SET state=?2 WHERE seq=?1",
                params![s.seq, state],
            )?;
            tx.execute(
                "INSERT INTO workflow_history VALUES(?1,?2,?3,?4,?5)
                ON CONFLICT(claim,slot) DO UPDATE SET version=?3,state=?4,at_ms=?5",
                params![s.seq, version % WINDOW, version, state, at],
            )?;
            Ok(Step { version, effect })
        })
    }

    fn decide(
        &self,
        tx: &Transaction<'_>,
        s: &Snapshot,
        now: u64,
        report: Option<Report>,
    ) -> Result<(&'static str, Effect)> {
        if self.disclosed(tx)? {
            return Ok(("RELEASED", Effect::Released));
        }
        if self.blocked(tx)? {
            return Ok(("CANCELLED", Effect::Cancelled));
        }
        let revoked: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM revoked JOIN operations
            ON approval=approval_digest WHERE tenant=?1 AND operation_id=?2)",
            self.key(),
            |r| r.get(0),
        )?;
        if revoked
            || now >= self.deadline(tx)?
            || matches!(s.state.as_str(), "FAILED" | "BLOCKED" | "EXPIRED")
        {
            return Ok(("FAILED", Effect::Failed));
        }
        if let Some(selected) = self.selected(tx)? {
            return Ok(("RELEASE", Effect::Release(selected)));
        }
        let attempt = tx
            .query_row(
                "SELECT execution,epoch,fence FROM attempts WHERE tenant=?1 AND operation_id=?2",
                self.key(),
                |r| {
                    Ok(Attempt {
                        execution: r.get(0)?,
                        epoch: r
                            .get::<_, i64>(1)?
                            .try_into()
                            .map_err(|_| Error::InvalidQuery)?,
                        fence: r
                            .get::<_, i64>(2)?
                            .try_into()
                            .map_err(|_| Error::InvalidQuery)?,
                    })
                },
            )
            .optional()?;
        let Some(attempt) = attempt else {
            if s.state != "PREPARE" {
                return Err(Error::InvalidQuery);
            }
            return Ok(("PREPARE", Effect::Prepare(format!("lease-{}", s.seq))));
        };
        if !self.current(tx, &attempt, now)? {
            return Ok(("PARKED", Effect::Expired(attempt.epoch)));
        }
        let candidate = tx
            .query_row(
                "SELECT e.execution,upload,e.digest,r.digest FROM executions e
            JOIN receipts r USING(execution) WHERE e.parent=?1 ORDER BY e.execution LIMIT 1",
                [&attempt.execution],
                |r| {
                    Ok(Selected {
                        execution: r.get(0)?,
                        upload: r.get(1)?,
                        digest: r.get(2)?,
                        receipt: r.get(3)?,
                    })
                },
            )
            .optional()?;
        if let Some(candidate) = candidate {
            return Ok(("SELECT", Effect::Select(candidate)));
        }
        let run = format!("run-{}", s.seq);
        match s.state.as_str() {
            "PREPARE" if attempt.execution == format!("lease-{}", s.seq) => {
                Ok(("DISPATCH", Effect::Dispatch(run)))
            }
            "DISPATCH" if report != Some(Report::Running) => {
                Ok(("DISPATCH", Effect::Reconcile(run)))
            }
            "DISPATCH" | "WAIT" => Ok(("WAIT", Effect::Wait(run))),
            _ => Err(Error::InvalidQuery),
        }
    }
}

#[cfg(test)]
#[path = "../tests/workflow/mod.rs"]
mod workflow_tests;
