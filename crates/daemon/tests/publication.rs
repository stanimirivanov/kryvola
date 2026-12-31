use kryvola_daemon::store::{Staged, Store};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        net::UnixStream,
    },
};

fn root() -> tempfile::TempDir {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}
fn hash(domain: &[u8], bytes: &[u8]) -> String {
    let mut hash = blake3::Hasher::new();
    hash.update(domain)
        .update(bytes)
        .finalize()
        .to_hex()
        .to_string()
}
fn chunk(bytes: &[u8]) -> blake3::Hash {
    blake3::Hasher::new()
        .update(b"kryvola/chunk/v1\0")
        .update(&0u64.to_le_bytes())
        .update(&(bytes.len() as u64).to_le_bytes())
        .update(bytes)
        .finalize()
}
fn manifest() -> Value {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../spec/fixtures/canonical/modular-v2.json"
    ))
    .unwrap();
    let mut v = fixture["objects"][0]["value"].clone();
    v["ordered_chunk_entries"][0]["chunk_digest"] = json!(chunk(b"data").to_hex().as_str());
    v["full_blob_digest"] = json!(hash(b"kryvola/blob/v1\0", b"data"));
    v
}
fn stage<'a>(store: &'a Store, data: &[u8]) -> Staged<'a> {
    let (mut writer, reader) = UnixStream::pair().unwrap();
    writer.write_all(data).unwrap();
    drop(writer);
    store
        .reserve(data.len() as u64)
        .unwrap()
        .chunk(data.len() as u64, *chunk(data).as_bytes(), reader)
        .unwrap()
        .finish()
        .unwrap()
}
#[test]
fn concurrent_publishers_reuse_one_inode_and_restart_reverifies() {
    let root = root();
    let bytes = serde_json::to_vec(&manifest()).unwrap();
    let id = hash(b"kryvola/manifest/v2\0", &bytes);
    let path = root.path().join(&id);
    let store = Store::open(root.path(), 8).unwrap();
    assert!(store.recover(&id, &bytes).is_err());
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|s| {
        let run = || {
            let staged = stage(&store, b"data");
            barrier.wait();
            let verified = staged.publish(&id, &bytes).unwrap();
            assert_eq!(verified.digest(), id);
            fs::metadata(&path).unwrap().ino()
        };
        let other = s.spawn(run);
        assert_eq!(run(), other.join().unwrap());
    });
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o400);
    drop(store);
    let store = Store::open(root.path(), 8).unwrap();
    let mut verified = store.recover(&id, &bytes).unwrap();
    let mut data = Vec::new();
    verified.read_to_end(&mut data).unwrap();
    assert_eq!(data, b"data");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&path, b"evil").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(store.recover(&id, &bytes).is_err());
    assert!(stage(&store, b"data").publish(&id, &bytes).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"evil");
}

#[test]
fn no_link_before_manifest_and_blob_verification() {
    let dir = root();
    let store = Store::open(dir.path(), 8).unwrap();
    let bytes = serde_json::to_vec(&manifest()).unwrap();
    let id = hash(b"kryvola/manifest/v2\0", &bytes);
    assert!(stage(&store, b"data").publish("../other", &bytes).is_err());
    for data in [&b"dat"[..], b"bad!"] {
        assert!(stage(&store, data).publish(&id, &bytes).is_err());
    }
    for field in [
        "/ordered_chunk_entries/0/index",
        "/ordered_chunk_entries/0/byte_offset",
        "/parameters/message_modulus",
        "/max_expanded_bytes",
        "/shape/0",
        "/full_blob_digest",
        "/ordered_chunk_entries/0/chunk_digest",
        "/schema_version",
    ] {
        let mut value = manifest();
        *value.pointer_mut(field).unwrap() = match field {
            f if f.ends_with("digest") => json!("0".repeat(64)),
            f if f.ends_with("index") || f.ends_with("offset") => json!("1"),
            _ => json!("0"),
        };
        let bytes = serde_json::to_vec(&value).unwrap();
        assert!(
            stage(&store, b"data")
                .publish(&hash(b"kryvola/manifest/v2\0", &bytes), &bytes)
                .is_err(),
            "{field}"
        );
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}
