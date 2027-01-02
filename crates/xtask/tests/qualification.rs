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
