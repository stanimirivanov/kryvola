use crate::{
    admission::tests::admitted,
    attempt::{Lease, Operation},
    db::Database,
    peer::clock,
    pending::Scanner,
    supervisor::*,
};
use rusqlite::{Error, Result};
use std::time::Instant;

fn op() -> Operation<'static> {
    Operation {
        tenant: "tenant-1",
        id: "operation-1",
        workflow: 0,
    }
}
fn fixture() -> (tempfile::TempDir, Database, Lease) {
    let (root, mut db) = admitted();
    db.write(initialize).unwrap();
    db.write(|tx| {
        tx.execute(
            "UPDATE operations SET intent=CAST(json_set(CAST(intent AS TEXT),
        '$.operation.deadline_unix_ms','4102444800000') AS BLOB)",
            [],
        )
    })
    .unwrap();
    Scanner::default()
        .poll(&mut db, Instant::now(), clock)
        .unwrap();
    op().advance(&mut db, None, clock).unwrap();
    let lease = op().claim(&mut db, "lease-1", clock).unwrap();
    op().advance(&mut db, None, clock).unwrap();
    (root, db, lease)
}

#[derive(Default)]
struct Manager {
    live: Option<Identity>,
    starts: usize,
    stops: usize,
    lost: bool,
    partial: bool,
}
impl Service for Manager {
    fn inspect(&mut self, _: &str) -> Result<Option<Identity>> {
        Ok(self.live.clone())
    }
    fn start(&mut self, _: &str) -> Result<()> {
        self.starts += 1;
        self.live = Some(Identity {
            invocation: "a".repeat(32),
            pid: 123,
        });
        if self.lost {
            return Err(Error::InvalidQuery);
        }
        Ok(())
    }
    fn stop(&mut self, _: &str) -> Result<()> {
        self.stops += 1;
        if !self.partial {
            self.live = None;
        }
        Ok(())
    }
}

#[test]
fn lost_start_reply_and_partial_cleanup_survive_restart() {
    let (root, mut db, lease) = fixture();
    let mut manager = Manager {
        lost: true,
        ..Manager::default()
    };
    let unit = Unit::reserve(&mut db, op(), &lease, "run-1").unwrap();
    assert!(unit.attach(&mut db, &mut manager).is_err());
    drop(db);
    let mut db = Database::open(root.path()).unwrap();
    let recovered = Unit::reserve(&mut db, op(), &lease, "run-1").unwrap();
    assert_eq!(unit.instance, recovered.instance);
    let live = recovered.attach(&mut db, &mut manager).unwrap();
    assert_eq!(live, recovered.attach(&mut db, &mut manager).unwrap());
    assert_eq!(manager.starts, 1);
    assert!(unit.cleanup(&mut db, &mut manager).is_err());
    assert_eq!(manager.stops, 0);
    op().cancel(&mut db, "stop").unwrap();
    manager.partial = true;
    assert!(unit.cleanup(&mut db, &mut manager).is_err());
    drop(db);
    let mut db = Database::open(root.path()).unwrap();
    manager.partial = false;
    Unit::pending_cleanup(&mut db)
        .unwrap()
        .unwrap()
        .cleanup(&mut db, &mut manager)
        .unwrap();
    assert!(Unit::pending_cleanup(&mut db).unwrap().is_none());
    assert_eq!(manager.stops, 2);
    assert!(unit.attach(&mut db, &mut manager).is_err());
    assert_eq!(manager.starts, 1);
}

#[test]
fn reused_pid_never_attaches_or_stops_replacement() {
    let (_root, mut db, lease) = fixture();
    let mut manager = Manager::default();
    let unit = Unit::reserve(&mut db, op(), &lease, "run-1").unwrap();
    let original = unit.attach(&mut db, &mut manager).unwrap();
    manager.live = Some(Identity {
        invocation: "b".repeat(32),
        pid: original.pid,
    });
    assert!(unit.attach(&mut db, &mut manager).is_err());
    op().recover(&mut db).unwrap();
    assert!(unit.cleanup(&mut db, &mut manager).is_err());
    assert_eq!(manager.stops, 0);
}

#[test]
fn absent_after_intent_is_never_permission_to_restart() {
    let (_root, mut db, lease) = fixture();
    assert!(Unit::reserve(&mut db, op(), &lease, "other").is_err());
    let unit = Unit::reserve(&mut db, op(), &lease, "run-1").unwrap();
    let mut manager = Manager::default();
    unit.attach(&mut db, &mut manager).unwrap();
    manager.live = None;
    assert!(unit.attach(&mut db, &mut manager).is_err());
    assert_eq!(manager.starts, 1);
}

#[test]
#[ignore = "requires a running user systemd manager"]
fn live_user_manager_rejoins_one_bounded_unit() {
    let (root, mut db, lease) = fixture();
    let unit = Unit::reserve(&mut db, op(), &lease, "run-1").unwrap();
    let mut manager = Systemd::UserProbe;
    let first = unit.attach(&mut db, &mut manager).unwrap();
    drop(db);
    let mut db = Database::open(root.path()).unwrap();
    let again = Unit::reserve(&mut db, op(), &lease, "run-1").unwrap();
    assert_eq!(again.attach(&mut db, &mut manager).unwrap(), first);
    op().cancel(&mut db, "stop").unwrap();
    again.cleanup(&mut db, &mut manager).unwrap();
    assert!(Unit::pending_cleanup(&mut db).unwrap().is_none());
}

#[test]
fn occupied_name_never_becomes_an_accepted_launch() {
    let (_root, mut db, lease) = fixture();
    let unit = Unit::reserve(&mut db, op(), &lease, "run-1").unwrap();
    let mut manager = Manager {
        live: Some(Identity {
            invocation: "c".repeat(32),
            pid: 100,
        }),
        ..Manager::default()
    };
    for _ in 0..2 {
        assert!(unit.attach(&mut db, &mut manager).is_err());
    }
    op().cancel(&mut db, "stop").unwrap();
    unit.cleanup(&mut db, &mut manager).unwrap();
    assert_eq!((manager.starts, manager.stops), (0, 0));
}

#[test]
fn reservation_does_not_follow_a_new_fence() {
    let (_root, mut db, lease) = fixture();
    let unit = Unit::reserve(&mut db, op(), &lease, "run-1").unwrap();
    db.write(|tx| tx.execute("UPDATE attempts SET fence=fence+1", []))
        .unwrap();
    let mut manager = Manager::default();
    assert!(unit.attach(&mut db, &mut manager).is_err());
    assert_eq!(manager.starts, 0);
}

#[test]
fn proven_death_without_receipt_is_terminal_after_restart() {
    let (root, mut db, lease) = fixture();
    let mut service = Manager::default();
    let unit = Unit::reserve(&mut db, op(), &lease, "run-1").unwrap();
    unit.attach(&mut db, &mut service).unwrap();
    let store = crate::store::Store::open(root.path(), 64).unwrap();
    drop(db);
    let mut db = Database::open(root.path()).unwrap();
    let tick = |db: &mut Database, service: &mut Manager| {
        crate::runner::drive(db, &store, service, |_, _, _, _, _, _| {
            panic!("second launch")
        })
    };
    tick(&mut db, &mut service).unwrap();
    assert_eq!(op().status(&mut db).unwrap().state, "WAIT");
    service.live = None;
    tick(&mut db, &mut service).unwrap();
    let mut db = Database::open(root.path()).unwrap();
    tick(&mut db, &mut service).unwrap();
    assert_eq!(op().status(&mut db).unwrap().state, "FAILED");
    assert_eq!(service.starts, 1);
    assert!(unit.attach(&mut db, &mut service).is_err());
    assert!(
        !db.write(|tx| op().current(tx, &lease.attempt, clock().unwrap()))
            .unwrap()
    );
}

#[test]
fn restart_never_adopts_another_invocation() {
    let (root, mut db, lease) = fixture();
    let mut service = Manager::default();
    let unit = Unit::reserve(&mut db, op(), &lease, "run-1").unwrap();
    unit.attach(&mut db, &mut service).unwrap();
    let store = crate::store::Store::open(root.path(), 64).unwrap();
    service.live.as_mut().unwrap().invocation = "f".repeat(32);
    let mut db = Database::open(root.path()).unwrap();
    assert!(
        crate::runner::drive(&mut db, &store, &mut service, |_, _, _, _, _, _| panic!(
            "second launch"
        ))
        .is_err()
    );
    assert_eq!((service.starts, service.stops), (1, 0));
}

#[test]
#[ignore = "requires a running user systemd manager"]
fn live_worker_loss_fails_once_after_registry_restart() {
    let (root, mut db, lease) = fixture();
    let unit = Unit::reserve(&mut db, op(), &lease, "run-1").unwrap();
    let store = crate::store::Store::open(root.path(), 64).unwrap();
    let mut service = Systemd::UserProbe;
    unit.attach(&mut db, &mut service).unwrap();
    drop(db);
    service.stop(&unit.name().unwrap()).unwrap();
    let mut db = Database::open(root.path()).unwrap();
    crate::runner::drive(&mut db, &store, &mut service, |_, _, _, _, _, _| {
        panic!("restarted")
    })
    .unwrap();
    assert_eq!(op().status(&mut db).unwrap().state, "FAILED");
    assert!(unit.attach(&mut db, &mut service).is_err());
}

#[test]
fn fresh_instances_use_installed_image_and_distinct_sockets() {
    let unit = include_str!("../../../../deploy/local/kryvola-worker@.service");
    for line in [
        "RootDirectory=/var/lib/kryvola-workers/image",
        "BindReadOnlyPaths=/run/kryvola-ipc/%i:/ipc",
        "ProtectSystem=strict",
    ] {
        assert!(unit.lines().any(|entry| entry == line), "{line}");
    }
}
