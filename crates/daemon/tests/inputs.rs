use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use kryvola_daemon::{
    db::Database,
    store::{
        Staged, Store,
        inputs::{Principal, initialize, reconcile},
    },
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::{fs::PermissionsExt, net::UnixStream},
};

const OWNER: Principal<'static> = Principal {
    tenant: "tenant-1",
    identity: "owner-1",
};
fn hash(domain: &[u8], bytes: &[u8]) -> String {
    blake3::Hasher::new()
        .update(domain)
        .update(bytes)
        .finalize()
        .to_hex()
        .to_string()
}
fn chunk() -> blake3::Hash {
    blake3::Hasher::new()
        .update(b"kryvola/chunk/v1\0")
        .update(&0u64.to_le_bytes())
        .update(&4u64.to_le_bytes())
        .update(b"data")
        .finalize()
}
fn stage(store: &Store) -> Staged<'_> {
    let (mut writer, reader) = UnixStream::pair().unwrap();
    writer.write_all(b"data").unwrap();
    drop(writer);
    store
        .reserve(4)
        .unwrap()
        .chunk(4, *chunk().as_bytes(), reader)
        .unwrap()
        .finish()
        .unwrap()
}
fn fixture() -> (tempfile::TempDir, Database, Store, Value, Value) {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let mut db = Database::open(dir.path()).unwrap();
    db.write(initialize).unwrap();
    let store = Store::open(dir.path(), 8).unwrap();
    let corpus: Value =
        serde_json::from_str(include_str!("../../../spec/fixtures/canonical/corpus.json")).unwrap();
    let context = &corpus["objects"][3];
    let value = &context["value"];
    let reference = json!({"schema_version":"1","tenant_scope":OWNER.tenant,"key_context_id":value["key_context_id"],"key_epoch":value["key_epoch"],"key_context_digest":context["digest"],"immutable_version":"v1"});
    let registration = json!({"schema_version":"1","key_context_ref":reference,"key_context_base64url":B64.encode(serde_json::to_vec(value).unwrap())});
    OWNER
        .register(&mut db, &serde_json::to_vec(&registration).unwrap())
        .unwrap();
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../spec/fixtures/canonical/modular-v2.json"
    ))
    .unwrap();
    let mut m = fixture["objects"][0]["value"].clone();
    m["tenant_scope"] = json!(OWNER.tenant);
    m["key_context_digest"] = context["digest"].clone();
    m["parameters"] = value["parameters"].clone();
    m["native_codec_version"] = value["native_codec_version"].clone();
    m["full_blob_digest"] = json!(hash(b"kryvola/blob/v1\0", b"data"));
    m["ordered_chunk_entries"][0]["chunk_digest"] = json!(chunk().to_hex().as_str());
    (dir, db, store, reference, m)
}

#[test]
fn rejects_cross_context_or_wrong_owner_before_link() {
    let (dir, mut db, store, reference, m) = fixture();
    let foreign = Principal {
        identity: "foreign",
        ..OWNER
    };
    for (actor, field, change) in [
        (&foreign, "/producer_identity", "foreign"),
        (&OWNER, "/native_codec_version", "wrong"),
        (&OWNER, "/parameters/message_modulus", "8"),
        (&OWNER, "/artifact_kind", "EVALUATION_KEY"),
        (&OWNER, "/tenant_scope", "foreign"),
        (
            &OWNER,
            "/key_context_digest",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
    ] {
        let mut bad = m.clone();
        *bad.pointer_mut(field).unwrap() = json!(change);
        let bytes = serde_json::to_vec(&bad).unwrap();
        assert!(
            actor
                .upload(&mut db, stage(&store), &reference, &bytes)
                .is_err(),
            "{field}"
        );
        assert!(
            !dir.path()
                .join(hash(b"kryvola/manifest/v2\0", &bytes))
                .exists()
        );
    }
}

#[test]
fn crash_after_link_reconciles_verified_bytes_only() {
    let (dir, mut db, store, reference, m) = fixture();
    let bytes = serde_json::to_vec(&m).unwrap();
    let id = hash(b"kryvola/manifest/v2\0", &bytes);
    db.write(|tx|tx.execute_batch("CREATE TEMP TRIGGER fail BEFORE UPDATE OF ready ON inputs BEGIN SELECT RAISE(ABORT,'interrupt'); END")).unwrap();
    assert!(
        OWNER
            .upload(&mut db, stage(&store), &reference, &bytes)
            .is_err()
    );
    assert!(dir.path().join(&id).exists());
    drop(db);
    drop(store);
    let mut db = Database::open(dir.path()).unwrap();
    let store = Store::open(dir.path(), 8).unwrap();
    let path = dir.path().join(&id);
    let hidden = dir.path().join("missing");
    fs::rename(&path, &hidden).unwrap();
    assert_eq!(reconcile(&mut db, &store, 0).unwrap().restored, 0);
    fs::rename(&hidden, &path).unwrap();
    assert_eq!(reconcile(&mut db, &store, 0).unwrap().restored, 1);
    for _ in 0..2 {
        assert_eq!(
            OWNER
                .upload(&mut db, stage(&store), &reference, &bytes)
                .unwrap(),
            id
        );
    }
    let counts=db.write(|tx|tx.query_row("SELECT (SELECT count(*) FROM inputs WHERE ready=1),(SELECT count(*) FROM operations),(SELECT count(*) FROM pending)",[],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?)))).unwrap();
    assert_eq!(counts, (1, 0, 0));
}

#[test]
fn bounded_restart_scan_advances_past_invalid_files() {
    let (dir, mut db, store, reference, mut manifest) = fixture();
    db.write(|tx|tx.execute_batch("CREATE TEMP TRIGGER fail BEFORE UPDATE OF ready ON inputs BEGIN SELECT RAISE(ABORT,'interrupt'); END")).unwrap();
    for i in 1..=9 {
        manifest["shape"] = json!([i.to_string()]);
        let bytes = serde_json::to_vec(&manifest).unwrap();
        assert!(
            OWNER
                .upload(&mut db, stage(&store), &reference, &bytes)
                .is_err()
        );
        if i == 1 {
            let file = dir.path().join(hash(b"kryvola/manifest/v2\0", &bytes));
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
            fs::write(&file, b"oops").unwrap();
            fs::set_permissions(file, fs::Permissions::from_mode(0o400)).unwrap();
        }
    }
    drop(db);
    let mut db = Database::open(dir.path()).unwrap();
    let first = reconcile(&mut db, &store, 0).unwrap();
    assert_eq!((first.restored, first.unresolved), (7, 1));
    let next = reconcile(&mut db, &store, first.last_sequence).unwrap();
    assert_eq!((next.restored, next.unresolved), (1, 0));
    let repeat = reconcile(&mut db, &store, 0).unwrap();
    assert_eq!((repeat.restored, repeat.unresolved), (0, 1));
}
