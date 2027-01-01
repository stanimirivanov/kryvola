use serde_json::{Value, json};
#[test]
fn rejects_early_ack_surviving_worker_and_lost_retry() {
    let mut row = json!({"case":"cancel-transaction","blocked":"UNAVAILABLE","before":0,"fence":2,
        "ack":"CANCELLED","selected":0,"disclosures":0,"attempts":2,"survived_first":true,
        "live":false,"lost_reply":true,"retry_fence":2,"stale_denied":true});
    assert!(valid(&row));
    for (field, bad) in [
        ("blocked", json!("CANCELLED")),
        ("before", json!(1)),
        ("live", json!(true)),
        ("retry_fence", Value::Null),
    ] {
        let old = std::mem::replace(&mut row[field], bad);
        assert!(!valid(&row), "{field}");
        row[field] = old;
    }
}

fn valid(row: &Value) -> bool {
    let admin = row["case"] == "admin-terminate";
    let selected = admin || row["case"] == "cancel-after";
    row["fence"] == 2
        && row["retry_fence"] == row["fence"]
        && row["lost_reply"] == true
        && row["before"] == 0
        && row["disclosures"] == 0
        && row["selected"] == u8::from(selected)
        && row["ack"]
            == if admin {
                "RECOVERY_FENCED"
            } else {
                "CANCELLED"
            }
        && row["survived_first"] == true
        && row["attempts"] == 2
        && row["live"] == false
        && row["stale_denied"] == true
        && match row["case"].as_str() {
            Some("registry-outage") => row["blocked"] == "OFFLINE",
            Some("cancel-transaction") => row["blocked"] == "UNAVAILABLE",
            Some("cancel-before") => row["blocked"] == "FORBIDDEN",
            Some("cancel-after" | "admin-terminate") => row["blocked"].is_null(),
            _ => false,
        }
}

#[test]
#[ignore = "live user systemd manager and registry clients"]
fn cancellations() {
    let result = std::process::Command::new(env!("CARGO"))
        .args([
            "test",
            "--locked",
            "-p",
            "kryvola-daemon",
            "--lib",
            "cancel_cases::campaign",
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
    let mut cases = std::collections::BTreeSet::from([
        "cancel-before",
        "cancel-after",
        "cancel-transaction",
        "registry-outage",
        "admin-terminate",
    ]);
    for line in String::from_utf8(result.stdout).unwrap().lines() {
        let Some((_, raw)) = line.split_once("CANCEL_CASE ") else {
            continue;
        };
        let row: Value = serde_json::from_str(raw).unwrap();
        assert!(valid(&row), "{row}");
        assert!(cases.remove(row["case"].as_str().unwrap()));
        println!("{row}");
    }
    assert!(cases.is_empty());
}
