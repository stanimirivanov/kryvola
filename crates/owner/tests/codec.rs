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
