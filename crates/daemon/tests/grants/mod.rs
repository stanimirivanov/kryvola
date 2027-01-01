use super::*;
use crate::{admission::tests::admitted, peer::Role, store::inputs};
use serde_json::{Value, json};
use std::{io::Write, net::Shutdown, os::unix::net::UnixStream};

fn operation() -> Operation<'static> {
    Operation {
        tenant: "tenant-1",
        id: "operation-1",
        workflow: 0,
    }
}
fn manifest(producer: &str) -> Vec<u8> {
    let v: Value = serde_json::from_str(include_str!(
        "../../../../spec/fixtures/canonical/modular-v2.json"
    ))
    .unwrap();
    let mut m = v["objects"][0]["value"].clone();
    m["producer_identity"] = json!(producer);
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../../spec/fixtures/canonical/corpus.json"
    ))
    .unwrap();
    m["key_context_digest"] = corpus["objects"][3]["digest"].clone();
    m["tenant_scope"] = json!("tenant-1");
    m["full_blob_digest"] = json!(blake3::hash(b"kryvola/blob/v1\0data").to_hex().as_str());
    m["ordered_chunk_entries"][0]["chunk_digest"] = json!(hash().to_hex().as_str());
    serde_json::to_vec(&m).unwrap()
}
fn hash() -> blake3::Hash {
    blake3::Hasher::new()
        .update(b"kryvola/chunk/v1\0")
        .update(&0u64.to_le_bytes())
        .update(&4u64.to_le_bytes())
        .update(b"data")
        .finalize()
}
fn fixture() -> (tempfile::TempDir, Database, Store, Lease, [u8; 32]) {
    let (root, mut db, store, id) = pending_fixture();
    let lease = operation().claim(&mut db, "primary", clock).unwrap();
    (root, db, store, lease, id)
}
fn pending_fixture() -> (tempfile::TempDir, Database, Store, [u8; 32]) {
    let (root, mut db) = admitted();
    db.write(inputs::initialize).unwrap();
    db.write(initialize).unwrap();
    let store = Store::open(root.path(), 64).unwrap();
    let raw = manifest("owner");
    let id = manifest_id(&raw);
    let (mut writer, reader) = UnixStream::pair().unwrap();
    writer.write_all(b"data").unwrap();
    drop(writer);
    store
        .reserve(4)
        .unwrap()
        .chunk(4, *hash().as_bytes(), reader)
        .unwrap()
        .finish()
        .unwrap()
        .publish(&id, &raw)
        .unwrap();
    db.write(|tx| {
        tx.execute(
            "UPDATE operations SET intent=CAST(json_set(CAST(intent AS TEXT),
             '$.operation.deadline_unix_ms','4102444800000','$.input_manifest_digests[0]',?1) AS BLOB)",
            [&id],
        )?;
        tx.execute(
            "INSERT INTO inputs(digest,tenant,principal,reference,manifest,ready)
             SELECT ?1,tenant,principal,reference,?2,1 FROM operations",params![id,raw],
        )?;
        tx.execute(
            "INSERT INTO pins VALUES('tenant-1','operation-1',?1,'workflow','4102444800000')",
            [&id],
        )?;
        Ok(())
    }).unwrap();
    (
        root,
        db,
        store,
        *blake3::Hash::from_hex(id).unwrap().as_bytes(),
    )
}

#[test]
fn shared_input_separate_handles() {
    let (_root, mut db, store, lease, id) = fixture();
    let mut grants = Grants::default();
    let (p, mut remote) = Peer::fixture(Role::Worker);
    let (q, _) = Peer::fixture(Role::Worker);
    let a = Execution::bind(&mut db, operation(), &lease, "a", &p).unwrap();
    let b = Execution::bind(&mut db, operation(), &lease, "b", &q).unwrap();
    assert_ne!(a.upload, b.upload);
    let token = grants.issue(a.read_scope(id), lease.expires).unwrap();
    assert!(b.read(&mut db, &store, &mut grants, &token, id).is_err());
    let mut reader = a.read(&mut db, &store, &mut grants, &token, id).unwrap();
    assert_eq!(reader.block(&mut db).unwrap(), b"data");
    assert!(a.read(&mut db, &store, &mut grants, &token, id).is_err());
    let token = grants.issue(b.read_scope(id), lease.expires).unwrap();
    assert_eq!(
        b.read(&mut db, &store, &mut grants, &token, id)
            .unwrap()
            .block(&mut db)
            .unwrap(),
        b"data"
    );
    let token = grants.issue(a.write_scope(), lease.expires).unwrap();
    assert!(
        b.receive(&mut db, &store, &mut grants, &token, &manifest("engine"))
            .is_err()
    );
    remote.write_all(b"data").unwrap();
    remote.shutdown(Shutdown::Write).unwrap();
    assert_eq!(
        a.receive(&mut db, &store, &mut grants, &token, &manifest("engine"))
            .unwrap(),
        manifest_id(&manifest("engine"))
    );
    let done = db
        .write(|tx| {
            tx.query_row(
                "SELECT execution FROM executions WHERE digest IS NOT NULL",
                [],
                |r| r.get::<_, String>(0),
            )
        })
        .unwrap();
    assert_eq!(done, "a");
}

#[test]
fn expired_or_retired_transfer_fails() {
    let (_root, mut db, store, lease, id) = fixture();
    let mut grants = Grants::default();
    let (p, _) = Peer::fixture(Role::Worker);
    let a = Execution::bind(&mut db, operation(), &lease, "a", &p).unwrap();
    let token = grants.issue(a.read_scope(id), lease.expires).unwrap();
    let mut reader = a.read(&mut db, &store, &mut grants, &token, id).unwrap();
    reader.expires = clock().unwrap();
    assert!(reader.block(&mut db).is_err());
    let token = grants.issue(a.read_scope(id), lease.expires).unwrap();
    let mut reader = a.read(&mut db, &store, &mut grants, &token, id).unwrap();
    let token = grants.issue(a.write_scope(), lease.expires).unwrap();
    operation().cancel(&mut db, "cancel").unwrap();
    assert!(reader.block(&mut db).is_err());
    assert!(
        a.receive(&mut db, &store, &mut grants, &token, &manifest("engine"))
            .is_err()
    );
}

#[test]
fn substituted_context_cannot_publish() {
    let (dir, mut db, store, lease, _) = fixture();
    let mut grants = Grants::default();
    let (p, mut remote) = Peer::fixture(Role::Worker);
    let a = Execution::bind(&mut db, operation(), &lease, "a", &p).unwrap();
    let token = grants.issue(a.write_scope(), lease.expires).unwrap();
    remote.write_all(b"data").unwrap();
    remote.shutdown(Shutdown::Write).unwrap();
    let mut m: Value = serde_json::from_slice(&manifest("engine")).unwrap();
    m["key_context_digest"] = json!("0".repeat(64));
    let bad = serde_json::to_vec(&m).unwrap();
    assert!(
        a.receive(&mut db, &store, &mut grants, &token, &bad)
            .is_err()
    );
    assert!(!dir.path().join(manifest_id(&bad)).exists());
}

mod receipt;
