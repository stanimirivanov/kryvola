//! Exercise sealed backup interoperability with disposable owner-only fixtures.
use kryvola_owner_agent::{Action, Store, execute_with_codec};
use kryvola_owner_crypto::{OpenBinding, OwnerKey, blob_digest};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

fn native(op: &str, frame: &[&[u8]]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_kryvola-owner"))
        .args(["--codec", op])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    for part in frame {
        input.write_all(part).unwrap();
    }
    drop(input);
    let output = child.wait_with_output().unwrap();
    if !output.status.success() {
        assert!(output.stdout.is_empty());
        assert_eq!(output.stderr, b"OWNER_CODEC_FAILED\n");
        return Err("OWNER_CODEC");
    }
    Ok(Zeroizing::new(output.stdout))
}

fn round_trip(legacy_backup: bool, legacy_restore: bool) {
    kryvola_owner_agent::protect().unwrap();
    // Keep large sealed fixtures on the build volume, off quota-limited tmpfs.
    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let source = root.path().join("source");
    let destination = root.path().join("destination");
    for path in [&source, &destination] {
        fs::create_dir(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let slot = "fixture";
    let context = blake3::hash(b"kryvola/owner-custody/v1\0fixture");
    let original = OwnerKey::generate().unwrap();
    let pair = original.encrypt_pair([7, 42]).unwrap();
    let binding = OpenBinding {
        evaluation_key_digest: blob_digest(original.evaluation_key()),
        result_blob_digest: blob_digest(&pair),
    };
    let key = source.join("fixture.key");
    fs::write(&key, original.seal(&[1; 32], context.as_bytes()).unwrap()).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    drop(original);
    let call = |legacy, dir: &Path, action, local: &[u8; 32], recovery: &[u8; 32]| {
        let store = Store::open(dir).unwrap();
        if legacy {
            let python = std::env::var_os("KRYVOLA_OWNER_TEST_PYTHON").unwrap();
            kryvola_owner_agent::execute(
                &store,
                Path::new(&python),
                action,
                slot,
                local,
                Some(recovery),
            )
        } else {
            execute_with_codec(&store, action, slot, local, Some(recovery), native)
        }
    };
    call(legacy_backup, &source, Action::Backup, &[1; 32], &[2; 32]).unwrap();
    fs::copy(
        source.join("fixture.backup"),
        destination.join("fixture.backup"),
    )
    .unwrap();
    let restore =
        |key: &[u8; 32]| call(legacy_restore, &destination, Action::Restore, &[3; 32], key);
    assert!(restore(&[4; 32]).is_err());
    let path = destination.join("fixture.key");
    assert!(!path.exists());
    restore(&[2; 32]).unwrap();
    assert_eq!(restore(&[2; 32]), Err("OWNER_EXISTS"));
    let sealed = fs::read(path).unwrap();
    assert!(OwnerKey::restore(&[1; 32], context.as_bytes(), &sealed).is_err());
    let restored = OwnerKey::restore(&[3; 32], context.as_bytes(), &sealed).unwrap();
    assert_eq!(
        blob_digest(restored.evaluation_key()),
        binding.evaluation_key_digest
    );
    assert_eq!(restored.open_result(binding, &pair).unwrap(), [7, 42]);
}

#[test]
fn fresh_wrapping_key_preserves_identity_and_original_pair() {
    round_trip(false, false);
}

#[test]
#[ignore = "requires KRYVOLA_OWNER_TEST_PYTHON with the installed M1 owner wheel"]
fn bidirectional_m1_restore() {
    round_trip(true, false);
    round_trip(false, true);
}
