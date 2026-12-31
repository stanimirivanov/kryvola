use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn check(root: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("foundation")
        .env("PATH", "")
        .current_dir(root)
        .output()
        .unwrap()
}

fn source() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn historical_result_without_runtimes() {
    let result = check(&source());
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["spec_checks"]["run_id"], 40484284554u64);
    assert_eq!(
        report["spec_checks"]["source"],
        "1a5b57a590487ba116913050af8041f5e5f1fb52"
    );
    assert_eq!(report["production_ready"], false);
    assert_eq!(report["distribution"], "DENY");
    assert_eq!(report["authenticated"], false);
    for gate in report["spec_checks"]["jobs"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .chain([
            "ratification",
            "composition",
            "release",
            "state",
            "platform_inputs",
        ])
    {
        assert!(
            report["successors"][gate]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "{gate}"
        );
    }
}

#[test]
fn detached_records_cannot_change() {
    let root = std::env::temp_dir().join(format!("m0-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let files: serde_json::Value = serde_json::from_str(include_str!("../m0.json")).unwrap();
    for path in files.as_object().unwrap().keys() {
        let target = root.join(path);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::copy(source().join(path), target).unwrap();
    }
    let control = check(&root);
    assert!(control.status.success());
    for name in files.as_object().unwrap().keys() {
        let path = root.join(name);
        let original = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(!check(&root).status.success(), "missing {name}");
        let mut changed = original.clone();
        changed.push(b' ');
        fs::write(&path, changed).unwrap();
        assert!(!check(&root).status.success(), "modified {name}");
        fs::write(&path, original).unwrap();
    }
    let profile = root.join("spec/generated/fixtures/profiles/release.json");
    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(&profile).unwrap()).unwrap();
    value["profile_enabled"] = serde_json::json!(true);
    fs::write(&profile, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(!check(&root).status.success());
    fs::copy(
        source().join("spec/generated/fixtures/profiles/release.json"),
        profile,
    )
    .unwrap();
    assert_eq!(control.stdout, check(&root).stdout);
    fs::remove_dir_all(root).unwrap();
}
