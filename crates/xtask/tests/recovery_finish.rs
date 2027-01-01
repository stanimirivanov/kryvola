mod support;
use serde_json::{Value, json};

#[test]
fn rejects_lost_kill_unchanged_input_and_second_output() {
    let mut row = json!({"case":"worker-after","signal":9,"outputs":1,"receipts":1,
        "selections":1,"disclosures":1,"outcome":"RELEASED","executions":1});
    assert!(valid(&row));
    row["signal"] = Value::Null;
    assert!(!valid(&row));
    row["signal"] = json!(9);
    row["outputs"] = json!(2);
    assert!(!valid(&row));
    let mut input = json!({"case":"corrupt-before","bytes":[100,97,116,97],"outputs":0,"receipts":0,
        "selections":0,"disclosures":0,"outcome":"REJECTED","executions":0});
    assert!(!valid(&input));
    input["bytes"][0] = json!(101);
    assert!(valid(&input));
}

fn valid(row: &Value) -> bool {
    let Some((kind, side)) = row["case"].as_str().and_then(|s| s.split_once('-')) else {
        return false;
    };
    let killed = matches!(kind, "worker" | "completion");
    let started = killed || side == "after";
    let success = kind == "completion" || (kind == "worker" && side == "after");
    let evidence = if killed {
        row["signal"] == 9
    } else {
        let data = row["bytes"].as_array();
        data.is_some_and(|b| match kind {
            "oversized" => b.len() == 5,
            "corrupt" => b.len() == 4 && row["bytes"] != json!(b"data"),
            _ => false,
        })
    };
    evidence
        && row["outputs"] == u8::from(killed)
        && row["executions"] == u8::from(started)
        && ["receipts", "selections", "disclosures"]
            .iter()
            .all(|k| row[k] == u8::from(success))
        && row["outcome"]
            == if success {
                "RELEASED"
            } else if started {
                "FAILED"
            } else {
                "REJECTED"
            }
}

#[test]
#[ignore = "kills disposable producer and selector subprocesses"]
fn qualify_finish() {
    support::qualify(
        "recovery_finish::campaign",
        "RECOVERY_FINISH ",
        "outcome",
        ["worker", "completion", "corrupt", "oversized"],
        |row| assert!(valid(row), "{row}"),
    );
}
