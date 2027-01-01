//! Trusted coordinator only. The selected row pins the output through
//! its receipt and physical execution. Input pins remain independent.
use super::Operation;
use crate::{db::Database, peer::Attempt, store::Store};
use rusqlite::{Error, OptionalExtension, Result, Transaction, params};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Selected {
    pub execution: String,
    pub upload: String,
    pub digest: String,
    pub receipt: String,
}

impl Operation<'_> {
    pub(crate) fn selected(&self, tx: &Transaction<'_>) -> Result<Option<Selected>> {
        self.deadline(tx)?;
        tx.query_row(
            "SELECT execution,upload,digest,receipt FROM selected
            WHERE tenant=?1 AND operation_id=?2",
            self.key(),
            |r| {
                Ok(Selected {
                    execution: r.get(0)?,
                    upload: r.get(1)?,
                    digest: r.get(2)?,
                    receipt: r.get(3)?,
                })
            },
        )
        .optional()
    }

    pub(crate) fn select(
        &self,
        db: &mut Database,
        store: &Store,
        candidate: &Selected,
        clock: impl Fn() -> Option<u64>,
    ) -> Result<Selected> {
        db.write(|tx| {
            if self.blocked(tx)? {
                return Err(Error::InvalidQuery);
            }
            if let Some(saved) = self.selected(tx)? {
                return Ok((saved == *candidate).then_some(saved));
            }
            // Resolve the lease from the signed candidate, never the caller.
            let (attempt, manifest): (Attempt, Vec<u8>) = tx.query_row(
                "SELECT json_extract(CAST(r.wire AS TEXT),'$.attempt.attempt_epoch'),
                        json_extract(CAST(r.wire AS TEXT),'$.attempt.fence'),
                        a.execution,e.manifest FROM attempts a
                 JOIN executions e ON e.parent=a.execution AND e.tenant=a.tenant
                    AND e.operation_id=a.operation_id
                 JOIN receipts r ON r.execution=e.execution
                 WHERE a.tenant=?1 AND a.operation_id=?2 AND e.execution=?3
                    AND e.upload=?4 AND e.digest=?5 AND r.digest=?6
                    AND json_extract(CAST(r.wire AS TEXT),'$.attempt.workflow_epoch')=?7",
                params![
                    self.tenant,
                    self.id,
                    candidate.execution,
                    candidate.upload,
                    candidate.digest,
                    candidate.receipt,
                    self.workflow.to_string()
                ],
                |r| {
                    Ok((
                        Attempt {
                            epoch: r
                                .get::<_, String>(0)?
                                .parse()
                                .map_err(|_| Error::InvalidQuery)?,
                            fence: r
                                .get::<_, String>(1)?
                                .parse()
                                .map_err(|_| Error::InvalidQuery)?,
                            execution: r.get(2)?,
                        },
                        r.get(3)?,
                    ))
                },
            )?;
            if !self.current(tx, &attempt, clock().ok_or(Error::InvalidQuery)?)? {
                return Ok(None);
            }
            store
                .recover(&candidate.digest, &manifest)
                .map_err(|_| Error::InvalidQuery)?;
            if !self.current(tx, &attempt, clock().ok_or(Error::InvalidQuery)?)? {
                // Commit retirement even though the selection failed.
                return Ok(None);
            }
            tx.execute(
                "INSERT INTO selected(tenant,operation_id,execution,upload,digest,receipt)
                VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    self.tenant,
                    self.id,
                    candidate.execution,
                    candidate.upload,
                    candidate.digest,
                    candidate.receipt
                ],
            )?;
            tx.execute(
                "DELETE FROM pending WHERE tenant=?1 AND operation_id=?2",
                self.key(),
            )?;
            Ok(Some(candidate.clone()))
        })?
        .ok_or(Error::InvalidQuery)
    }
}
