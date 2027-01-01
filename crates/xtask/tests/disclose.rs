use serde_json::{Value, json};
#[test]
fn rejects_duplicate_disclosure_disconnected_read_and_candidate_drift() {
    let mut row = json!({"case":"owner-reconnect","disclosures":1,"selected":"run-1",
        "original":"run-1","replayed":false,"fresh":true,"disconnected_read":false,"restarts":0});
    assert!(valid(&row));
    for (field, bad) in [
        ("disclosures", json!(2)),
        ("replayed", json!(true)),
        ("disconnected_read", json!(true)),
        ("selected", json!("run-2")),
    ] {
        let old = std::mem::replace(&mut row[field], bad);
        assert!(!valid(&row), "{field}");
        row[field] = old;
    }
}
fn valid(row: &Value) -> bool {
    let name = row["case"].as_str().unwrap_or("");
    row["original"] == "run-1"
        && row["selected"] == row["original"]
        && row["replayed"] == false
        && row["disconnected_read"] == false
        && row["fresh"] == (name == "owner-reconnect")
        && row["disclosures"] == u8::from(name != "revoke-before")
        && row["restarts"] == if name == "rollover-recovery" { 2 } else { 0 }
}
#[test]
#[ignore = "disposable registry campaign"]
fn disclosure() {
    let reference: Value =
        serde_json::from_str(include_str!("../../../tests/m15_cases.json")).unwrap();
    let output = std::process::Command::new(env!("CARGO"))
        .args([
            "test",
            "--locked",
            "-p",
            "kryvola-daemon",
            "--lib",
            "disclosure_cases::campaign",
            "--",
            "--ignored",
            "--nocapture",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut cases = std::collections::BTreeSet::from([
        "owner-reconnect",
        "revoke-before",
        "revoke-after",
        "release-before-cancel",
        "rollover-recovery",
    ]);
    for line in String::from_utf8(output.stdout).unwrap().lines() {
        let Some((_, raw)) = line.split_once("DISCLOSURE_CASE ") else {
            continue;
        };
        let row: Value = serde_json::from_str(raw).unwrap();
        assert!(valid(&row), "{row}");
        let name = row["case"].as_str().unwrap();
        assert!(cases.remove(name));
        let target = &reference["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == format!("disclosure/{name}"))
            .unwrap()["outcome"];
        assert_eq!(target["disclosures"], row["disclosures"]);
        assert_eq!(target["workflow_status"], row["terminal"]);
        println!("{row}");
    }
    assert!(cases.is_empty());
}
