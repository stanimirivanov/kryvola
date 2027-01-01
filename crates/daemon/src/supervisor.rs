//! One service-manager instance per physical execution. Never signal a PID.
//! The coordinator controls the instance namespace. The installed image is read-only.
use crate::{
    attempt::{Lease, Operation, workflow},
    db::Database,
    peer::{Attempt, clock},
};
use rusqlite::{Error, OptionalExtension, Result, Transaction, params};
use std::process::Command;

pub(crate) fn initialize(tx: &Transaction<'_>) -> Result<()> {
    workflow::initialize(tx)?;
    tx.execute_batch(
        "
    CREATE TABLE IF NOT EXISTS units(
        instance TEXT PRIMARY KEY, run TEXT NOT NULL UNIQUE,
        parent TEXT UNIQUE NOT NULL REFERENCES attempts(execution),
        phase TEXT NOT NULL CHECK(phase IN ('RESERVED','ISSUED','STOPPING','DONE')),
        epoch INTEGER NOT NULL,fence INTEGER NOT NULL,invocation TEXT,pid INTEGER
    ) STRICT;
    CREATE UNIQUE INDEX IF NOT EXISTS one_worker ON units((1)) WHERE phase!='DONE';",
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    pub invocation: String,
    pub pid: u32,
}

pub(crate) trait Service {
    fn inspect(&mut self, unit: &str) -> Result<Option<Identity>>;
    fn start(&mut self, unit: &str) -> Result<()>;
    fn stop(&mut self, unit: &str) -> Result<()>;
}

#[derive(Default)]
pub(crate) enum Systemd {
    #[default]
    System,
    #[cfg(test)]
    UserProbe,
}

fn valid(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        && value.bytes().any(|b| b != b'0')
}

impl Systemd {
    fn command(&self, action: &str, unit: &str) -> Result<String> {
        let mut cmd = Command::new("/usr/bin/timeout");
        cmd.args(["--kill-after=1", "12"]);
        match self {
            Self::System => {
                cmd.env_clear().arg("/usr/bin/systemctl");
            }
            #[cfg(test)]
            Self::UserProbe if action == "start" => {
                cmd.args([
                    "/usr/bin/systemd-run",
                    "--user",
                    "--collect",
                    "--service-type=exec",
                    "--property=RuntimeMaxSec=25",
                    "--unit",
                    unit,
                    "/usr/bin/sleep",
                    "20",
                ]);
                return output(cmd);
            }
            #[cfg(test)]
            Self::UserProbe => {
                cmd.args(["/usr/bin/systemctl", "--user"]);
            }
        }
        cmd.args(["--no-ask-password", "--no-pager", action]);
        if action == "show" {
            cmd.arg("--property=Id,ActiveState,SubState,LoadState,MainPID,InvocationID,Job");
        }
        output({
            cmd.arg(unit);
            cmd
        })
    }
}
fn output(mut command: Command) -> Result<String> {
    let out = command.output().map_err(|_| Error::InvalidQuery)?;
    if !out.status.success() || out.stdout.len() > 2048 {
        return Err(Error::InvalidQuery);
    }
    String::from_utf8(out.stdout).map_err(|_| Error::InvalidQuery)
}

impl Service for Systemd {
    fn inspect(&mut self, unit: &str) -> Result<Option<Identity>> {
        let text = self.command("show", unit)?;
        let get = |key: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(key))
                .ok_or(Error::InvalidQuery)
        };
        if get("Id=")? != unit || !get("Job=")?.is_empty() {
            return Err(Error::InvalidQuery);
        }
        let pid = get("MainPID=")?
            .parse::<u32>()
            .map_err(|_| Error::InvalidQuery)?;
        let invocation = get("InvocationID=")?;
        match (get("LoadState=")?, get("ActiveState=")?, get("SubState=")?) {
            ("loaded", "active", "running") if pid > 1 && valid(invocation) => Ok(Some(Identity {
                invocation: invocation.into(),
                pid,
            })),
            ("loaded" | "not-found", "inactive", "dead") | ("loaded", "failed", "failed")
                if pid == 0 =>
            {
                Ok(None)
            }
            _ => Err(Error::InvalidQuery),
        }
    }
    fn start(&mut self, unit: &str) -> Result<()> {
        self.command("start", unit).map(drop)
    }
    fn stop(&mut self, unit: &str) -> Result<()> {
        self.command("stop", unit).map(drop)
    }
}

pub(crate) struct Unit {
    pub instance: String,
}

impl Unit {
    pub(crate) fn reserve(
        db: &mut Database,
        op: Operation<'_>,
        lease: &Lease,
        run: &str,
    ) -> Result<Self> {
        db.write(|tx| {
            if !op.current(tx, &lease.attempt, clock().ok_or(Error::InvalidQuery)?)? {
                return Ok(None);
            }
            tx.execute(
                "INSERT INTO units(instance,run,parent,phase,epoch,fence)
                SELECT lower(hex(randomblob(16))),?3,?4,'RESERVED',epoch,fence
                FROM workflow_claims JOIN attempts USING(tenant,operation_id)
                WHERE tenant=?1 AND operation_id=?2 AND state IN ('DISPATCH','WAIT')
                AND ?3='run-'||seq AND ?4='lease-'||seq ON CONFLICT(run) DO NOTHING",
                params![op.tenant, op.id, run, lease.attempt.execution],
            )?;
            tx.query_row(
                "SELECT instance FROM units WHERE run=?1 AND parent=?2
                AND phase IN ('RESERVED','ISSUED')",
                params![run, lease.attempt.execution],
                |r| {
                    Ok(Some(Self {
                        instance: r.get(0)?,
                    }))
                },
            )
        })?
        .ok_or(Error::InvalidQuery)
    }
    pub(crate) fn name(&self) -> Result<String> {
        if !valid(&self.instance) {
            return Err(Error::InvalidQuery);
        }
        Ok(format!("kryvola-worker@{}.service", self.instance))
    }

    fn current(&self, tx: &Transaction<'_>) -> Result<bool> {
        let (tenant,id,epoch,parent,attempt,fence):(String,String,String,String,i64,i64)=tx.query_row(
            "SELECT o.tenant,o.operation_id,json_extract(CAST(o.intent AS TEXT),'$.operation.workflow_epoch'),
             u.parent,u.epoch,u.fence FROM units u JOIN attempts a ON a.execution=u.parent
             JOIN operations o USING(tenant,operation_id) WHERE u.instance=?1",
            [&self.instance],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?)))?;
        Operation {
            tenant: &tenant,
            id: &id,
            workflow: epoch.parse().map_err(|_| Error::InvalidQuery)?,
        }
        .current(
            tx,
            &Attempt {
                execution: parent,
                epoch: attempt.try_into().map_err(|_| Error::InvalidQuery)?,
                fence: fence.try_into().map_err(|_| Error::InvalidQuery)?,
            },
            clock().ok_or(Error::InvalidQuery)?,
        )
    }

    pub(crate) fn attach(&self, db: &mut Database, service: &mut impl Service) -> Result<Identity> {
        let name = self.name()?;
        // Commit the single right to start before crossing the process boundary.
        // An ambiguous start can only be inspected or fenced, never replayed.
        let launch = db
            .write(|tx| {
                if !self.current(tx)? {
                    return Ok(None);
                }
                let first = tx.execute(
                    "UPDATE units SET phase='ISSUED'
                    WHERE instance=?1 AND phase='RESERVED'",
                    [&self.instance],
                )? == 1;
                if first && service.inspect(&name)?.is_some() {
                    return Err(Error::InvalidQuery);
                }
                Ok(Some(first))
            })?
            .ok_or(Error::InvalidQuery)?;
        db.write(|tx| {
            if !self.current(tx)? {
                return Ok(None);
            }
            tx.query_row(
                "SELECT 1 FROM units WHERE instance=?1 AND phase='ISSUED'",
                [&self.instance],
                |_| Ok(()),
            )?;
            if launch {
                service.start(&name)?;
            }
            let live = service.inspect(&name)?.ok_or(Error::InvalidQuery)?;
            if !self.current(tx)? {
                return Ok(None);
            }
            let matched = tx.execute(
                "UPDATE units SET invocation=?2,pid=?3 WHERE instance=?1
                AND (invocation IS NULL OR (invocation=?2 AND pid=?3))",
                params![self.instance, live.invocation, live.pid],
            )?;
            Ok((matched == 1).then_some(live))
        })?
        .ok_or(Error::InvalidQuery)
    }

    pub(crate) fn pending_cleanup(db: &mut Database) -> Result<Option<Self>> {
        db.write(|tx| {
            tx.query_row(
                "SELECT instance FROM units WHERE phase='STOPPING'",
                [],
                |r| {
                    Ok(Self {
                        instance: r.get(0)?,
                    })
                },
            )
            .optional()
        })
    }

    pub(crate) fn cleanup(&self, db: &mut Database, service: &mut impl Service) -> Result<()> {
        let name = self.name()?;
        let unused = db.write(|tx| {
            let changed = tx.execute(
                "UPDATE units SET phase=CASE WHEN phase='RESERVED' THEN 'DONE' ELSE 'STOPPING' END
                WHERE instance=?1 AND phase!='DONE'
                AND EXISTS(SELECT 1 FROM attempts a WHERE a.execution=units.parent
                    AND (a.retired=1 OR EXISTS(SELECT 1 FROM selected s
                        WHERE s.tenant=a.tenant AND s.operation_id=a.operation_id)))",
                [&self.instance],
            )?;
            if changed != 1 {
                return Err(Error::InvalidQuery);
            }
            tx.query_row(
                "SELECT phase='DONE' FROM units WHERE instance=?1",
                [&self.instance],
                |r| r.get::<_, bool>(0),
            )
        })?;
        if unused {
            return Ok(());
        }
        if let Some(live) = service.inspect(&name)? {
            db.write(|tx| {
                let matched = tx.execute(
                    "UPDATE units SET invocation=?2,pid=?3 WHERE instance=?1
                    AND phase='STOPPING' AND (invocation IS NULL OR (invocation=?2 AND pid=?3))",
                    params![self.instance, live.invocation, live.pid],
                )?;
                (matched == 1).then_some(()).ok_or(Error::InvalidQuery)
            })?;
            service.stop(&name)?;
        }
        if service.inspect(&name)?.is_some() {
            return Err(Error::InvalidQuery);
        }
        db.write(|tx| {
            tx.execute(
                "UPDATE units SET phase='DONE' WHERE instance=?1 AND phase='STOPPING'",
                [&self.instance],
            )
        })?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/supervisor/mod.rs"]
mod supervisor_tests;
