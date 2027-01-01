use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
};

fn run(action: &str, root: &Path, slot: &str, input: &[u8]) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_kryvola-owner"))
        .arg(action)
        .arg(root)
        .arg(slot)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(input);
    child.wait_with_output().unwrap()
}

#[test]
fn unavailable_session_and_invalid_slot_leave_no_files() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let invalid = run("init", dir.path(), "../bad", &[]);
    assert!(!invalid.status.success());
    assert_eq!(invalid.stderr, b"OWNER_SLOT\n");
    for action in ["init", "backup", "restore", "check", "encrypt"] {
        let result = run(action, dir.path(), "locked", &[1; 32]);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert_eq!(result.stderr, b"OWNER_KEYSTORE\n");
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn rejects_reused_recovery_and_existing_destination_before_codec() {
    use kryvola_owner_agent::{Action, Store, execute_with_codec};
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = Store::open(dir.path()).unwrap();
    let restore = |backup: &[u8; 32]| {
        execute_with_codec(
            &store,
            Action::Restore,
            "live",
            &[1; 32],
            Some(backup),
            |_, _| panic!("codec called"),
        )
    };
    assert_eq!(restore(&[1; 32]), Err("OWNER_RECOVERY"));
    assert_eq!(restore(&[0; 32]), Err("OWNER_RECOVERY"));
    fs::write(dir.path().join("live.key"), b"existing").unwrap();
    assert_eq!(restore(&[2; 32]), Err("OWNER_EXISTS"));
    assert_eq!(fs::read(dir.path().join("live.key")).unwrap(), b"existing");
}
