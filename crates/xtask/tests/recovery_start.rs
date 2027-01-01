use serde_json::{Value, json};

#[test]
fn rejects_missing_barrier_extra_process_and_selected_restart() {
    let mut observation = json!({"case":"duplicate-before","barrier":"duplicate-before",
        "invocation":"a".repeat(32),"pid":42,"processes":[42],"starts_after_selection":0,
        "claims":1,"receipts":1,"selections":1,"disclosures":1,"state":"RELEASED"});
    assert!(valid(&observation));
    for (field, bad) in [
        ("barrier", Value::Null),
        ("processes", json!([42, 43])),
        ("processes", json!([41])),
        ("starts_after_selection", json!(1)),
    ] {
        let old = std::mem::replace(&mut observation[field], bad);
        assert!(!valid(&observation), "{field}");
        observation[field] = old;
    }
}

fn valid(row: &Value) -> bool {
    row["case"].is_string()
        && row["case"] == row["barrier"]
        && row["pid"].as_u64().is_some_and(|pid| pid > 1)
        && row["invocation"]
            .as_str()
            .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        && row["state"] == "RELEASED"
        && row["starts_after_selection"] == 0
        && row["processes"] == json!([row["pid"]])
        && ["claims", "receipts", "selections", "disclosures"]
            .iter()
            .all(|k| row[k] == 1)
}

#[test]
#[ignore = "live disposable user systemd manager"]
fn qualify_start() {
    let reference: Value =
        serde_json::from_str(include_str!("../../../tests/m15_cases.json")).unwrap();
    let result = std::process::Command::new(env!("CARGO"))
        .args([
            "test",
            "--locked",
            "-p",
            "kryvola-daemon",
            "--lib",
            "recovery_start::campaign",
            "--",
            "--ignored",
            "--nocapture",
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let mut cases = std::collections::BTreeSet::new();
    let mut identities = std::collections::BTreeSet::new();
    for line in String::from_utf8(result.stdout).unwrap().lines() {
        let Some((_, raw)) = line.split_once("RECOVERY_START ") else {
            continue;
        };
        let row: Value = serde_json::from_str(raw).unwrap();
        assert!(valid(&row), "{row}");
        let name = row["case"].as_str().unwrap();
        assert!(cases.insert(name.to_owned()));
        assert!(identities.insert(row["invocation"].to_string()));
        let target = reference["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == format!("recovery/{name}"))
            .unwrap();
        assert_eq!(target["outcome"]["outcome"], row["state"]);
        assert_eq!(target["outcome"]["disclosures"], row["disclosures"]);
        println!("{row}");
    }
    for kind in ["duplicate", "lost", "reordered", "bridge"] {
        for side in ["before", "after"] {
            assert!(cases.remove(&format!("{kind}-{side}")));
        }
    }
    assert!(cases.is_empty());
}
