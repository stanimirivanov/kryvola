use std::{fs, path::Path, process::Command};

fn digest(root: &Path) -> Vec<u8> {
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["dev", "digest"])
        .current_dir(root)
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(output.stdout.len(), 65);
    output.stdout
}

#[test]
fn dirty_bytes_invalidate_reuse_and_cannot_enter_clean_packages() {
    let root = std::env::temp_dir().join(format!("dev-fixture-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let git = |args: &[&str]| {
        assert!(
            Command::new("git")
                .current_dir(&root)
                .args(args)
                .status()
                .unwrap()
                .success()
        )
    };
    git(&["init", "-q"]);
    fs::create_dir_all(root.join("crates/sdk/src")).unwrap();
    let input = root.join("crates/sdk/src/lib.rs");
    fs::write(&input, b"one").unwrap();
    fs::write(root.join(".gitignore"), "/target/\n").unwrap();
    git(&["add", "."]);
    git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.test",
        "commit",
        "-qm",
        "fixture",
    ]);
    let clean = digest(&root);
    fs::create_dir(root.join("target")).unwrap();
    fs::write(root.join("target/stale"), "stale").unwrap();
    assert_eq!(clean, digest(&root));
    fs::write(&input, b"two").unwrap();
    let dirty = digest(&root);
    assert_ne!(clean, dirty);
    assert!(
        !Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["package", "install", "1000"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    assert!(!root.join("install").exists());
    fs::write(input.with_file_name("new.rs"), b"new").unwrap();
    assert_ne!(dirty, digest(&root));
    fs::remove_dir_all(root).unwrap();
}
