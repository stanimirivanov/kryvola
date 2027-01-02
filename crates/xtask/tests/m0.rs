use std::process::Command;

#[test]
fn current_m0_checks_keep_historical_topology_separate() {
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("m0")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["gates"].as_object().unwrap().len(), 22);
    assert_eq!(report["roadmap"].as_object().unwrap().len(), 10);
    assert_eq!(report["history"]["spec_checks"]["run_id"], 40484284554u64);
    assert_eq!(
        report["gates"]["platform-cluster"]["scope"],
        "HISTORICAL_TOPOLOGY"
    );
    assert_eq!(report["production"], false);
    assert_eq!(report["distribution"], false);
    assert_eq!(report["installed"], serde_json::Value::Null);
}
