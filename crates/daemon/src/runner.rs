//! Single coordinator per locked store. A restart may observe an issued
//! invocation but never creates a second IPC channel for the same execution.
use crate::{
    attempt::{
        Lease, Operation,
        workflow::{Effect, Report},
    },
    db::Database,
    grants::{Execution, receipt::ReceiptPolicy},
    peer::{Peer, clock},
    pending::Scanner,
    store::{Store, inputs::ComputePolicy},
    supervisor::{self, Service, Systemd, Unit},
};
use kryvola_protocol::Trust;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rusqlite::{Error, OptionalExtension, Result};
use std::{
    fs, io,
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        net::UnixListener,
    },
    path::Path,
    time::{Duration, Instant},
};

pub(crate) fn drive<S: Service>(
    db: &mut Database,
    store: &Store,
    service: &mut S,
    launch: impl FnOnce(&mut Database, &mut S, &Unit, Operation<'_>, &Lease, &str) -> Result<()>,
) -> Result<bool> {
    if let Some(unit) = Unit::pending_cleanup(db)? {
        unit.cleanup(db, service)?;
        return Ok(true);
    }
    let finished = db.write(|tx| {
        tx.query_row(
            "SELECT instance FROM units u JOIN attempts a ON a.execution=u.parent
        LEFT JOIN selected s USING(tenant,operation_id)
        WHERE phase!='DONE' AND (a.retired=1 OR s.execution IS NOT NULL)",
            [],
            |r| {
                Ok(Unit {
                    instance: r.get(0)?,
                })
            },
        )
        .optional()
    })?;
    if let Some(unit) = finished {
        unit.cleanup(db, service)?;
        return Ok(true);
    }
    let next = db.write(|tx| {
        tx.query_row(
        "SELECT c.tenant,c.operation_id,json_extract(CAST(o.intent AS TEXT),'$.operation.workflow_epoch')
         FROM workflow_claims c JOIN operations o USING(tenant,operation_id)
         LEFT JOIN attempts a USING(tenant,operation_id)
         LEFT JOIN units u ON u.parent=a.execution AND u.phase!='DONE'
         WHERE c.state IN ('PREPARE','DISPATCH','WAIT','SELECT')
         ORDER BY u.instance IS NULL,c.seq LIMIT 1",
         [], |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?))
        ).optional()
    })?;
    let Some((tenant, id, epoch)) = next else {
        return Ok(false);
    };
    let epoch = epoch.parse::<u64>().map_err(|_| Error::InvalidQuery)?;
    let op = || Operation {
        tenant: &tenant,
        id: &id,
        workflow: epoch,
    };
    let step = op().advance(db, None, clock)?;
    match step.effect {
        Effect::Prepare(parent) => {
            op().claim(db, &parent, clock)?;
        }
        Effect::Dispatch(run) | Effect::Reconcile(run) | Effect::Wait(run) => {
            let parent = format!(
                "lease-{}",
                run.strip_prefix("run-").ok_or(Error::InvalidQuery)?
            );
            let lease = op().claim(db, &parent, clock)?;
            let unit = Unit::reserve(db, op(), &lease, &run)?;
            let issued: bool = db.write(|tx| {
                tx.query_row(
                    "SELECT phase='ISSUED' FROM units WHERE instance=?1",
                    [&unit.instance],
                    |r| r.get(0),
                )
            })?;
            if !issued {
                // A failed call may still have launched or committed. Re-read
                // persisted state before interpreting any transport failure.
                if let Err(e) = launch(db, service, &unit, op(), &lease, &run) {
                    let reserved: bool = db.write(|tx| {
                        tx.query_row(
                            "SELECT phase='RESERVED' FROM units WHERE instance=?1",
                            [&unit.instance],
                            |r| r.get(0),
                        )
                    })?;
                    if reserved {
                        return Err(e);
                    }
                }
            }
            // The child can exit between inspections or while its reply is being
            // consumed. A durable receipt wins over any observed service loss.
            let report = match service.inspect(&unit.name()?)? {
                None => Report::Failed,
                Some(_) => match unit.attach(db, service) {
                    Ok(_) => Report::Running,
                    Err(e) => {
                        let next = op().advance(db, None, clock)?;
                        if !matches!(next.effect, Effect::Wait(_) | Effect::Reconcile(_))
                            || service.inspect(&unit.name()?)?.is_none()
                        {
                            return Ok(true);
                        }
                        return Err(e);
                    }
                },
            };
            op().advance(db, Some((step.version, report)), clock)?;
        }
        Effect::Select(target) => {
            op().select(db, store, &target, clock)?;
            op().advance(db, None, clock)?;
        }
        // Release needs an independent owner decision. Never infer it from success.
        _ => {}
    }
    Ok(true)
}

pub struct Runtime<'a> {
    pub compute: ComputePolicy<'a>,
    pub release_key: &'a [u8; 32],
    pub capability: &'a str,
    pub engine_root: &'a [u8; 32],
}

fn invalid<T>(_: T) -> Error {
    Error::InvalidQuery
}

impl Runtime<'_> {
    fn launch(
        &self,
        db: &mut Database,
        store: &Store,

        unit: &Unit,
        op: Operation<'_>,
        lease: &Lease,
        run: &str,
    ) -> Result<()> {
        let service = &mut Systemd::System;
        let root = Path::new("/run/kryvola-ipc");
        let meta = fs::symlink_metadata(root).map_err(invalid)?;
        if !meta.is_dir()
            || meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o7777 != 0o700
        {
            return Err(Error::InvalidQuery);
        }
        unit.name()?;
        let path = root.join(&unit.instance);
        // Only a RESERVED unit under the exclusive store lock can reach here.
        // Recover a stale bind left by a crash before launch authorization.
        if let Ok(old) = fs::symlink_metadata(&path) {
            use std::os::unix::fs::FileTypeExt;
            if !old.file_type().is_socket() || old.uid() != meta.uid() {
                return Err(Error::InvalidQuery);
            }
            fs::remove_file(&path).map_err(invalid)?;
        }
        let listener = UnixListener::bind(&path).map_err(invalid)?;
        let result = (|| {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).map_err(invalid)?;
            listener.set_nonblocking(true).map_err(invalid)?;
            let identity = unit.attach(db, service)?;
            let until = Instant::now() + Duration::from_secs(5);
            let stream = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    _ => return Err(Error::InvalidQuery),
                }
            };
            let peer = Peer::worker(stream, identity.pid).map_err(invalid)?;
            if unit.attach(db, service)? != identity {
                return Err(Error::InvalidQuery);
            }
            let execution = Execution::bind(db, op, lease, run, &peer)?;
            let seed = blake3::keyed_hash(
                self.engine_root,
                format!("kryvola/local-execution/v1\0{}", unit.instance).as_bytes(),
            );
            let engine = Ed25519KeyPair::from_seed_unchecked(seed.as_bytes()).map_err(invalid)?;
            let policy = ReceiptPolicy {
                compute: ComputePolicy {
                    trust: Trust {
                        ..self.compute.trust
                    },
                    ..self.compute
                },
                capability: self.capability,
                release_key: self.release_key,
                engine: Trust {
                    key: engine.public_key().as_ref(),
                    signer: "engine-1",
                    key_id: &unit.instance,
                    key_epoch: "1",
                },
            };
            execution.exchange(db, store, &policy, seed.as_bytes())
        })();
        fs::remove_file(path).map_err(invalid)?;
        result
    }

    /// Drive scan and recovery on startup and timer. Administrative controls
    /// use a separate registry connection, including while a worker is busy.
    pub fn run(&self, db: &mut Database, store: &Store) -> Result<()> {
        db.write(supervisor::initialize)?;
        let mut scanner = Scanner::default();
        let mut manager = Systemd::System;
        loop {
            if let Err(crate::pending::Failure::Unavailable) =
                scanner.poll(db, Instant::now(), clock)
            {
                return Err(Error::InvalidQuery);
            }
            if let Err(e) = drive(db, store, &mut manager, |db, _, u, op, lease, run| {
                self.launch(db, store, u, op, lease, run)
            }) && e.sqlite_error_code() != Some(rusqlite::ErrorCode::DatabaseBusy)
            {
                return Err(e);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}
