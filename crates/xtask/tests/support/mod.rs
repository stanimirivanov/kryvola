use serde_json::Value;
pub fn qualify(
    test: &str,
    prefix: &str,
    state: &str,
    kinds: [&str; 4],
    mut validate: impl FnMut(&Value),
) {
    let reference: Value =
        serde_json::from_str(include_str!("../../../../tests/m15_cases.json")).unwrap();
    let result = std::process::Command::new(env!("CARGO"))
        .args([
            "test",
            "--locked",
            "-p",
            "kryvola-daemon",
            "--lib",
            test,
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
    for line in String::from_utf8(result.stdout).unwrap().lines() {
        let Some((_, raw)) = line.split_once(prefix) else {
            continue;
        };
        let row: Value = serde_json::from_str(raw).unwrap();
        validate(&row);
        let name = row["case"].as_str().unwrap();
        assert!(cases.insert(name.to_owned()));
        let target = reference["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == format!("recovery/{name}"))
            .unwrap();
        assert_eq!(target["outcome"]["outcome"], row[state]);
        assert_eq!(target["outcome"]["disclosures"], row["disclosures"]);
        println!("{row}");
    }
    for kind in kinds {
        for side in ["before", "after"] {
            assert!(cases.remove(&format!("{kind}-{side}")));
        }
    }
    assert!(cases.is_empty());
}
