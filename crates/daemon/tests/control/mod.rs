use super::*;
use crate::{
    admission::tests::admitted,
    attempt::workflow,
    peer::{Role, Scope},
    pending::Scanner,
};
use std::{net::Shutdown, time::Instant};

fn setup() -> (tempfile::TempDir, Database, Grants) {
    let (root, mut db) = admitted();
    db.write(workflow::initialize).unwrap();
    (root, db, Grants::default())
}
fn issue(g: &mut Grants, action: Action, workflow: u64) -> [u8; 32] {
    g.issue(
        Scope {
            action,
            tenant: "tenant-1".into(),
            operation: "operation-1".into(),
            workflow,
        },
        clock().unwrap() + 10000,
    )
    .unwrap()
}
fn call(db: &mut Database, g: &mut Grants, role: Role, code: u8, token: &[u8]) -> Value {
    let (peer, mut client) = Peer::fixture(role);
    client.write_all(&[code]).unwrap();
    client.write_all(token).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    serve_control(db, g, peer).unwrap();
    serde_json::from_reader(client).unwrap()
}

#[test]
fn cancel_after_claim_survives_lost_reply_and_reopen() {
    let (root, mut db, mut g) = setup();
    let status = issue(&mut g, Action::Status, 0);
    let response = call(&mut db, &mut g, Role::Owner, 1, &status);
    assert_eq!(response["state"], "PENDING");
    assert_eq!(response["response"]["public_status"], Value::Null);
    Scanner::default()
        .poll(&mut db, Instant::now(), || Some(1))
        .unwrap();
    let token = issue(&mut g, Action::Cancel, 0);
    let (peer, mut socket) = Peer::fixture(Role::Owner);
    socket.write_all(&[2]).unwrap();
    socket.write_all(&token).unwrap();
    drop(socket);
    assert!(serve_control(&mut db, &mut g, peer).is_err());
    drop(db);
    let mut db = Database::open(root.path()).unwrap();
    let mut g = Grants::default();
    let token = issue(&mut g, Action::Cancel, 0);
    let cancelled = call(&mut db, &mut g, Role::Owner, 2, &token);
    assert_eq!(cancelled["fence"], "1");
    assert_eq!(cancelled["outcome"], "CANCELLED");
    let status = issue(&mut g, Action::Status, 0);
    let response = call(&mut db, &mut g, Role::Owner, 1, &status);
    assert_eq!(response["response"]["public_status"], "CANCELLED");
    assert!(!response.to_string().contains("approval_digest"));
}

#[test]
fn admin_fence_is_distinct_scoped_and_one_use() {
    let (root, mut db, mut g) = setup();
    let token = issue(&mut g, Action::Recover, 0);
    for (role, code) in [(Role::Worker, 3), (Role::Owner, 3), (Role::Admin, 2)] {
        assert_eq!(
            call(&mut db, &mut g, role, code, &token)["code"],
            "FORBIDDEN"
        );
    }
    for n in [0, 31, 33] {
        assert_eq!(
            call(&mut db, &mut g, Role::Admin, 3, &vec![0; n])["code"],
            "INVALID_REQUEST"
        );
    }
    let wrong = issue(&mut g, Action::Recover, 1);
    assert_eq!(
        call(&mut db, &mut g, Role::Admin, 3, &wrong)["code"],
        "FORBIDDEN"
    );
    let response = call(&mut db, &mut g, Role::Admin, 3, &token);
    assert_eq!(response["successor_epoch"], "1");
    assert_eq!(response["fence"], "1");
    assert_eq!(
        call(&mut db, &mut g, Role::Admin, 3, &token)["code"],
        "FORBIDDEN"
    );
    let mut db = Database::open(root.path()).unwrap();
    let token = issue(&mut g, Action::Recover, 0);
    assert_eq!(call(&mut db, &mut g, Role::Admin, 3, &token), response);
    let status = issue(&mut g, Action::Status, 0);
    assert_eq!(
        call(&mut db, &mut g, Role::Owner, 1, &status)["state"],
        "RECOVERY_FENCED"
    );
}

#[test]
fn launcher_scope_precedes_credential_issuance() {
    let (_root, mut db, _) = setup();
    for (role, code, owner, ok) in [
        (Role::Owner, 1, "other", false),
        (Role::Admin, 1, "owner-1", false),
        (Role::Owner, 3, "owner-1", false),
        (Role::Worker, 2, "owner-1", false),
        (Role::Owner, 1, "owner-1", true),
        (Role::Admin, 3, "owner-1", true),
    ] {
        let (peer, mut client) = Peer::fixture(role);
        client.write_all(&[code, 11]).unwrap();
        client.write_all(b"operation-1").unwrap();
        client.write_all(&0u64.to_le_bytes()).unwrap();
        std::thread::scope(|s| {
            let task = s.spawn(|| serve_local(&mut db, peer, "tenant-1", owner));
            let mut token = [0; 32];
            if ok {
                client.read_exact(&mut token).unwrap();
                client.write_all(&[code]).unwrap();
                client.write_all(&token).unwrap();
                client.shutdown(Shutdown::Write).unwrap();
                let response: Value = serde_json::from_reader(client).unwrap();
                assert_eq!(response["schema_version"], "1");
                assert!(response.get("code").is_none());
            } else {
                assert!(client.read_exact(&mut token).is_err());
            }
            assert_eq!(task.join().unwrap().is_ok(), ok);
        });
    }
}

#[test]
fn registration_requires_the_configured_owner() {
    use crate::{admission::ComputePolicy, store::Store};
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    let (root, mut db, _) = setup();
    let store = Store::open(root.path(), 64).unwrap();
    let policy = ComputePolicy {
        trust: kryvola_protocol::Trust {
            key: &[0; 32],
            signer: "owner-1",
            key_id: "key-1",
            key_epoch: "1",
        },
        policy_digest: "",
        policy_epoch: "1",
        session_epoch: "0",
        engine_digest: "",
    };
    let context: Vec<u8> = db
        .write(|tx| tx.query_row("SELECT canonical FROM contexts", [], |r| r.get(0)))
        .unwrap();
    let reference: String = db
        .write(|tx| tx.query_row("SELECT reference FROM contexts", [], |r| r.get(0)))
        .unwrap();
    let request=serde_json::to_vec(&json!({"schema_version":"1","key_context_ref":serde_json::from_str::<Value>(&reference).unwrap(),
        "key_context_base64url":B64.encode(context)})).unwrap();
    for role in [Role::Worker, Role::Admin, Role::Owner] {
        let (peer, mut client) = Peer::fixture(role);
        client.write_all(&[4, 1]).unwrap();
        client
            .write_all(&(request.len() as u32).to_le_bytes())
            .unwrap();
        client.write_all(&request).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let reply = serve_request(&mut db, peer, "tenant-1", "owner-1", &store, &policy);
        if role == Role::Owner {
            reply.unwrap();
            assert_eq!(
                serde_json::from_reader::<_, Value>(client).unwrap()["registered"],
                true
            );
        } else {
            assert!(reply.is_err());
        }
    }
}

#[test]
fn scoped_cancel_checks_tenant_before_issuing_token() {
    let (_root, mut db, _) = setup();
    for tenant in ["tenant-2", "tenant-1", "tenant-1"] {
        let (peer, mut client) = Peer::fixture(Role::Owner);
        client.write_all(&[7, 2, 8]).unwrap();
        client.write_all(tenant.as_bytes()).unwrap();
        client.write_all(b"\x0boperation-1").unwrap();
        client.write_all(&0u64.to_le_bytes()).unwrap();
        std::thread::scope(|s| {
            let task = s.spawn(|| serve_local(&mut db, peer, "tenant-1", "owner-1"));
            let mut token = [0; 32];
            if tenant == "tenant-2" {
                assert!(client.read_exact(&mut token).is_err());
                assert!(task.join().unwrap().is_err());
            } else {
                client.read_exact(&mut token).unwrap();
                client.write_all(&[2]).unwrap();
                client.write_all(&token).unwrap();
                client.shutdown(Shutdown::Write).unwrap();
                let value: Value = serde_json::from_reader(client).unwrap();
                assert_eq!(value["fence"], "1");
                assert_eq!(value["outcome"], "CANCELLED");
                task.join().unwrap().unwrap();
            }
        });
    }
}

#[test]
fn offline_namespace_refuses_old_operation() {
    let old = std::env::var("M15_CLOSED_OPERATION")
        .unwrap_or_else(|_| "m1-inference-0123456789abcdef".into());
    let namespace =
        std::env::var("M15_NEW_NAMESPACE").unwrap_or_else(|_| "rust-0123456789ab".into());
    assert!(
        namespace.starts_with("rust-")
            && namespace[5..].len() == 12
            && namespace[5..].bytes().all(|c| c.is_ascii_hexdigit())
    );
    let parent = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let root = parent.path().join(namespace);
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap();
    let mut db = Database::open(&root).unwrap();
    db.write(crate::supervisor::initialize).unwrap();
    let empty = |db: &mut Database| {
        db.write(|tx| {
            for table in [
                "operations",
                "pending",
                "contexts",
                "pins",
                "attempts",
                "workflow_claims",
                "selected",
                "disclosures",
                "tombstones",
                "units",
            ] {
                let count: i64 =
                    tx.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
                assert_eq!(count, 0);
            }
            Ok(())
        })
        .unwrap();
    };
    empty(&mut db);
    for (tenant, owner) in [("tenant-new", "owner-new"), ("tenant-fixture", "owner-1")] {
        for action in [1, 2] {
            let (peer, mut client) = Peer::fixture(Role::Owner);
            client.write_all(&[7, action, 14]).unwrap();
            client.write_all(b"tenant-fixture").unwrap();
            client.write_all(&[old.len().try_into().unwrap()]).unwrap();
            client.write_all(old.as_bytes()).unwrap();
            client.write_all(&1u64.to_le_bytes()).unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            let error = serve_local(&mut db, peer, tenant, owner).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        }
    }
    empty(&mut Database::open(&root).unwrap());
    println!("EMPTY_NAMESPACE_OLD_HANDLE_DENIED");
}
