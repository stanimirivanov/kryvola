use kryvola_oracle::{Error, Model};
use serde_json::{Value, json};

fn examples(model: Model) -> (Vec<Value>, Value) {
    let (observed, fixture) = match model {
        Model::Attempts => (
            include_str!("../../../spec/generated/state/v1/attempts.traces.json"),
            include_str!("../../../spec/fixtures/state/attempts.json"),
        ),
        Model::Release => (
            include_str!("../../../spec/generated/state/v1/release.traces.json"),
            include_str!("../../../spec/fixtures/state/release.json"),
        ),
    };
    (
        serde_json::from_str(observed).unwrap(),
        serde_json::from_str(fixture).unwrap(),
    )
}

fn actions(fixture: &Value) -> Vec<&str> {
    if let Some(list) = fixture["actions"].as_array() {
        list.iter().map(|a| a.as_str().unwrap()).collect()
    } else {
        fixture["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s[0].as_str().unwrap())
            .collect()
    }
}

#[test]
fn original_traces_and_mutations() {
    for model in [Model::Attempts, Model::Release] {
        let (samples, fixture) = examples(model);
        let plans = fixture["traces"].as_array().unwrap();
        assert_eq!(samples.len(), plans.len());
        for (sample, plan) in samples.iter().zip(plans) {
            let executed = actions(plan);
            assert_eq!(model.check(sample, &executed), Ok(()));
            assert_eq!(model.check(sample, &executed[1..]), Err(Error::Execution));
            for field in ["model", "oracle_sha256", "format"] {
                let mut bad = sample.clone();
                bad[field] = json!("changed");
                assert!(model.check(&bad, &executed).is_err());
            }
            let mut bad = sample.clone();
            bad["steps"][0]["state"]["extra"] = json!(true);
            assert_eq!(model.check(&bad, &executed), Err(Error::State));
            let mut bad = sample.clone();
            bad["steps"][0]["extra"] = json!(true);
            assert!(model.check(&bad, &executed).is_err());
            let mut bad = sample.clone();
            bad["steps"].as_array_mut().unwrap().reverse();
            assert!(model.check(&bad, &executed).is_err());
        }
    }
}

#[test]
fn reject_late_selection_and_second_disclosure() {
    for (model, index, action, before, after) in [
        (Model::Attempts, 1, "select:1-1", "REJECTED", "SELECTED"),
        (
            Model::Release,
            3,
            "release:1",
            "DISCLOSURE_CONFLICT",
            "GRANTED",
        ),
    ] {
        let (mut samples, fixture) = examples(model);
        let executed = actions(&fixture["traces"][index]);
        let sample = &mut samples[index];
        let event = sample["steps"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|e| e["action"] == action && e["outcome"] == before)
            .unwrap();
        event["outcome"] = json!(after);
        assert_eq!(model.check(sample, &executed), Err(Error::Outcome));
    }
}

#[test]
fn no_unexecuted_events_even_for_valid_prefixes() {
    let (samples, fixture) = examples(Model::Release);
    let mut executed = actions(&fixture["traces"][0]);
    let mut truncated = samples[0].clone();
    truncated["steps"].as_array_mut().unwrap().pop();
    assert_eq!(
        Model::Release.check(&truncated, &executed),
        Err(Error::Execution)
    );
    executed[0] = "never-executed";
    assert_eq!(
        Model::Release.check(&samples[0], &executed),
        Err(Error::Execution)
    );
    let mut invalid = samples[0].clone();
    invalid["steps"][0]["action"] = json!("never-executed");
    assert_eq!(
        Model::Release.check(&invalid, &executed),
        Err(Error::Transition)
    );
    invalid["steps"] = json!([]);
    assert_eq!(Model::Release.check(&invalid, &[]), Err(Error::Format));
}
