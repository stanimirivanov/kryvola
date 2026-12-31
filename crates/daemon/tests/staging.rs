use kryvola_daemon::store::Store;
use std::{
    fs,
    io::Write,
    os::unix::{
        fs::{PermissionsExt, symlink},
        net::UnixStream,
    },
};
fn root() -> tempfile::TempDir {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}
fn body(bytes: &[u8]) -> UnixStream {
    let (mut writer, reader) = UnixStream::pair().unwrap();
    writer.write_all(bytes).unwrap();
    reader
}
fn digest(index: u64, b: &[u8]) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(b"kryvola/chunk/v1\0")
        .update(&index.to_le_bytes())
        .update(&(b.len() as u64).to_le_bytes())
        .update(b);
    *hash.finalize().as_bytes()
}
#[test]
fn interrupted_bytes_are_never_visible_and_quota_is_exclusive() {
    let dir = root();
    let store = Store::open(dir.path(), 8).unwrap();
    assert!(Store::open(dir.path(), 8).is_err());
    for _ in 0..2 {
        let stage = store
            .reserve(8)
            .unwrap()
            .chunk(4, digest(0, b"data"), body(b"data"))
            .unwrap();
        assert!(store.reserve(1).is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        assert!(stage.finish().is_err());
    }
    let complete = store
        .reserve(8)
        .unwrap()
        .chunk(4, digest(0, b"data"), body(b"data"))
        .unwrap()
        .chunk(4, digest(1, b"more"), body(b"more"))
        .unwrap()
        .finish()
        .unwrap();
    assert!(store.reserve(1).is_err());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    drop(complete);
    assert!(store.reserve(8).is_ok());
}
#[test]
fn path_substitution_cannot_redirect_staging() {
    let parent = root();
    let dir = parent.path().join("store");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let store = Store::open(&dir, 8).unwrap();
    let other = root();
    fs::rename(&dir, parent.path().join("old")).unwrap();
    symlink(other.path(), &dir).unwrap();
    assert!(Store::open(&dir, 8).is_err());
    assert!(store.reserve(4).is_err());
    assert_eq!(fs::read_dir(other.path()).unwrap().count(), 0);
    fs::set_permissions(other.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Store::open(other.path(), 8).is_err());
}
#[test]
fn bad_lengths_or_digest_discard_the_reservation() {
    let dir = root();
    let store = Store::open(dir.path(), 1 << 31).unwrap();
    assert!(store.reserve(0).is_err());
    assert!(store.reserve((1 << 30) + 1).is_err());
    for (size, bytes) in [
        (0, &b""[..]),
        (4, b"abc"),
        (4, b"abcde"),
        (4, b"abcd"),
        (5, b"abcde"),
        (4194305, b""),
    ] {
        assert!(
            store
                .reserve(4)
                .unwrap()
                .chunk(size, digest(0, b"data"), body(bytes))
                .is_err()
        );
    }
    assert!(
        store
            .reserve(4194305)
            .unwrap()
            .chunk(4194305, [0; 32], body(b""))
            .is_err()
    );
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}
#[test]
fn maximum_chunk_is_streamed() {
    let dir = root();
    let store = Store::open(dir.path(), 1 << 22).unwrap();
    let (mut writer, reader) = UnixStream::pair().unwrap();
    let send = std::thread::spawn(move || {
        for _ in 0..64 {
            writer.write_all(&[7; 65536]).unwrap();
        }
    });
    let mut hash = blake3::Hasher::new();
    hash.update(b"kryvola/chunk/v1\0")
        .update(&0u64.to_le_bytes())
        .update(&4194304u64.to_le_bytes());
    for _ in 0..64 {
        hash.update(&[7; 65536]);
    }
    let _sealed = store
        .reserve(1 << 22)
        .unwrap()
        .chunk(1 << 22, *hash.finalize().as_bytes(), reader)
        .unwrap()
        .finish()
        .unwrap();
    send.join().unwrap();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn process_exit_discards_written_bytes() {
    const ROOT: &str = "KRYVOLA_TEST_STAGE_ROOT";
    if let Some(path) = std::env::var_os(ROOT) {
        let store = Store::open(std::path::Path::new(&path), 8).unwrap();
        let _stage = store
            .reserve(8)
            .unwrap()
            .chunk(4, digest(0, b"data"), body(b"data"))
            .unwrap();
        std::process::exit(19);
    }
    let dir = root();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "process_exit_discards_written_bytes"])
        .env(ROOT, dir.path())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(19));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    let store = Store::open(dir.path(), 8).unwrap();
    assert!(store.reserve(8).is_ok());
}
#[test]
fn chunk_count_is_bounded_even_for_single_bytes() {
    let dir = root();
    let store = Store::open(dir.path(), 1025).unwrap();
    let mut upload = store.reserve(1025).unwrap();
    for i in 0..1024 {
        upload = upload.chunk(1, digest(i, b"x"), body(b"x")).unwrap();
    }
    assert!(upload.chunk(1, digest(1024, b"x"), body(b"x")).is_err());
}
#[test]
#[ignore = "uses the full live 15 second socket deadline"]
fn stalled_writer_does_not_hold_quota() {
    let dir = root();
    let store = Store::open(dir.path(), 1).unwrap();
    let (_writer, reader) = UnixStream::pair().unwrap();
    let start = std::time::Instant::now();
    assert!(
        store
            .reserve(1)
            .unwrap()
            .chunk(1, digest(0, b"x"), reader)
            .is_err()
    );
    assert!((14..18).contains(&start.elapsed().as_secs()));
    assert!(store.reserve(1).is_ok());
}
