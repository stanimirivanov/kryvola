mod support;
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
    let mut identities = std::collections::BTreeSet::new();
    support::qualify(
        "recovery_start::campaign",
        "RECOVERY_START ",
        "state",
        ["duplicate", "lost", "reordered", "bridge"],
        |row| {
            assert!(valid(row), "{row}");
            assert!(identities.insert(row["invocation"].to_string()));
        },
    );
}
