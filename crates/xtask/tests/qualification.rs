use std::process::Command;

#[test]
fn incomplete_installation_never_creates_index() {
    let dir = std::env::temp_dir().join(format!("qualify-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["qualify"])
        .arg(&dir)
        .env("PROBE_ROOT", &dir)
        .env("PROBE_PIN", "0".repeat(64))
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(!dir.join("qualification.json").exists());
    assert!(!String::from_utf8_lossy(&result.stderr).contains("usage:"));
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn selection_is_read_only_and_uses_worker_metadata() {
    let workflow = include_str!("../../../.github/workflows/m1-release-dry-run.yml");
    assert!(workflow.contains("xtask dry-run"));
    assert!(workflow.contains("m15-qualification"));
    assert!(workflow.contains("uses: ./.github/workflows/check.yml"));
    for forbidden in [": write", "write-all", "candidate\n", "m1_release_dry_run"] {
        assert!(!workflow.contains(forbidden));
    }
}
