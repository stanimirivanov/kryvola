use std::{
    io::Write,
    process::{Command, Stdio},
};

fn owner() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kryvola-owner"));
    command.env_clear().env("PATH", "");
    command
}

#[test]
fn round_trip_without_python() {
    let output = owner().arg("self-test").output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"OWNER_CODEC_OK\n");
    assert!(output.stderr.is_empty());
}

#[test]
fn rejects_oversize_and_truncated_frames_without_diagnostics() {
    for size in [u64::MAX, 1] {
        let mut child = owner()
            .args(["--codec", "open-result"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut frame = vec![42; 128];
        frame.extend(size.to_le_bytes());
        child.stdin.take().unwrap().write_all(&frame).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert_eq!(output.stderr, b"OWNER_CODEC_FAILED\n");
    }
}

#[test]
fn opens_only_the_bound_pair() {
    use kryvola_owner_crypto::{OwnerKey, blob_digest};
    let key = OwnerKey::generate().unwrap();
    let sealed = key.seal(&[1; 32], &[2; 32]).unwrap();
    let pair = key.encrypt_pair([19, 42]).unwrap();
    for valid in [true, false] {
        let mut child = owner()
            .args(["--codec", "open-result"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut binding = blob_digest(&pair);
        if !valid {
            binding[0] ^= 1;
        }
        let mut input = child.stdin.take().unwrap();
        for part in [
            &[1; 32][..],
            &[2; 32],
            &blob_digest(key.evaluation_key()),
            &binding,
            &(sealed.len() as u64).to_le_bytes(),
            &sealed,
            &pair,
        ] {
            input.write_all(part).unwrap();
        }
        drop(input);
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.success(), valid);
        if valid {
            assert_eq!(output.stdout, [19, 42]);
            assert!(output.stderr.is_empty());
        } else {
            assert!(output.stdout.is_empty());
            assert_eq!(output.stderr, b"OWNER_CODEC_FAILED\n");
        }
    }
}

#[test]
fn encrypt_exports_only_the_bound_public_artifacts() {
    use kryvola_owner_crypto::{OpenBinding, OwnerKey, blob_digest};
    let key = OwnerKey::generate().unwrap();
    let sealed = key.seal(&[1; 32], &[2; 32]).unwrap();
    for context in [2, 3] {
        let mut child = owner()
            .args(["--codec", "encrypt"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        for part in [&[1; 32][..], &[context; 32], &[0; 64], &[19, 42], &sealed] {
            input.write_all(part).unwrap();
        }
        drop(input);
        let output = child.wait_with_output().unwrap();
        if context != 2 {
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
            assert_eq!(output.stderr, b"OWNER_CODEC_FAILED\n");
            continue;
        }
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let bytes = output.stdout;
        let size = |i| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap()) as usize;
        let (evaluation, pair) = bytes[8..].split_at(size(0));
        assert!(evaluation == key.evaluation_key());
        assert_eq!(pair.len(), size(4));
        let binding = OpenBinding {
            evaluation_key_digest: blob_digest(evaluation),
            result_blob_digest: blob_digest(pair),
        };
        assert_eq!(key.open_result(binding, pair).unwrap(), [19, 42]);
    }
}
