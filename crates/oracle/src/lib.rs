//! Test-only replay against the pinned M1 model tables. No production reducer.
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::Value;
use std::sync::LazyLock;

#[derive(Clone, Copy)]
pub enum Model {
    Attempts,
    Release,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Binding,
    Format,
    Execution,
    Transition,
    Outcome,
    State,
}

#[derive(Deserialize)]
struct Table {
    model: String,
    format: String,
    purpose: String,
    initial: usize,
    bounds: std::collections::BTreeMap<String, usize>,
    actions: Vec<String>,
    outcomes: Vec<String>,
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
struct Node {
    state: Value,
    edges: Vec<[usize; 3]>,
}

struct Oracle {
    sha: &'static str,
    table: Table,
}

impl Oracle {
    fn load(model: &str, bytes: &[u8], sha: &'static str) -> Result<Self, Error> {
        if bytes.len() > 16 * 1024 * 1024 || hex::encode(digest(&SHA256, bytes)) != sha {
            return Err(Error::Binding);
        }
        let table: Table = serde_json::from_slice(bytes).map_err(|_| Error::Format)?;
        if table.model != model
            || table.format != "kryvola-state-oracle-v1"
            || table.purpose != "BOUNDED_MODEL_TEST_ONLY"
            || table.initial != 0
            || table.nodes.is_empty()
            || table.nodes.len()
                > table
                    .bounds
                    .get("states")
                    .copied()
                    .unwrap_or(0)
                    .min(100_000)
        {
            return Err(Error::Format);
        }
        Ok(Self { table, sha })
    }
}

static ATTEMPTS: LazyLock<Result<Oracle, Error>> = LazyLock::new(|| {
    Oracle::load(
        "attempts",
        include_bytes!("../../../spec/generated/state/v1/attempts.oracle.json"),
        "10e8edebd861aa18a75e3ce80efb6af8c97b17aefea459cd9cf97807e3bde9ee",
    )
});
static RELEASE: LazyLock<Result<Oracle, Error>> = LazyLock::new(|| {
    Oracle::load(
        "release",
        include_bytes!("../../../spec/generated/state/v1/release.oracle.json"),
        "62ded11f0b68f6a6ba75a1d364a059132ac4ef50747ca44879f133844402ed8e",
    )
});

impl Model {
    /// Supply action names from the execution driver, independently of
    /// the submitted trace. A valid prefix does not prove a complete run.
    pub fn check(self, trace: &Value, executed: &[&str]) -> Result<(), Error> {
        let oracle = match self {
            Self::Attempts => &*ATTEMPTS,
            Self::Release => &*RELEASE,
        }
        .as_ref()
        .map_err(|_| Error::Binding)?;
        let t = &oracle.table;
        if trace["model"] != t.model
            || trace["format"] != "kryvola-state-trace-v1"
            || trace["oracle_sha256"] != oracle.sha
        {
            return Err(Error::Binding);
        }
        let steps = trace["steps"].as_array().ok_or(Error::Format)?;
        if trace.as_object().map(|m| m.len()) != Some(4) || !(1..=10000).contains(&steps.len()) {
            return Err(Error::Format);
        }
        if executed.len() != steps.len() {
            return Err(Error::Execution);
        }
        let mut at = t.initial;
        for (step, action) in steps.iter().zip(executed) {
            if step.as_object().map(|m| m.len()) != Some(3) || step.get("state").is_none() {
                return Err(Error::Format);
            }
            if step["action"] != *action {
                return Err(Error::Execution);
            }
            let mut matching = t.nodes[at]
                .edges
                .iter()
                .filter(|[a, _, _]| t.actions.get(*a).is_some_and(|s| s == action));
            let Some([_, outcome, next]) = matching.next() else {
                return Err(Error::Transition);
            };
            if matching.next().is_some() {
                return Err(Error::Transition);
            }
            if step["outcome"].as_str()
                != Some(t.outcomes.get(*outcome).ok_or(Error::Transition)?.as_str())
            {
                return Err(Error::Outcome);
            }
            if step["state"] != t.nodes.get(*next).ok_or(Error::Transition)?.state {
                return Err(Error::State);
            }
            at = *next;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeSet, path::Path};

    #[test]
    fn pinned_sources_and_complete_edges() {
        let spec = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec");
        let manifest: Value =
            serde_json::from_slice(&std::fs::read(spec.join("generated/manifest.json")).unwrap())
                .unwrap();
        for (oracle, count, edges) in [(&*ATTEMPTS, 2718, 47856), (&*RELEASE, 2432, 46208)] {
            let oracle = oracle.as_ref().unwrap();
            let t = &oracle.table;
            let file = format!("state/v1/{}.oracle.json", t.model);
            let bytes = std::fs::read(spec.join("generated").join(&file)).unwrap();
            assert_eq!(manifest["files"][&file], oracle.sha);
            assert_eq!(hex::encode(digest(&SHA256, &bytes)), oracle.sha);
            let raw: Value = serde_json::from_slice(&bytes).unwrap();
            for (path, expected) in raw["source_sha256"].as_object().unwrap() {
                assert_eq!(&manifest["sources"][path], expected);
                let source = std::fs::read(spec.join(path)).unwrap();
                assert_eq!(&hex::encode(digest(&SHA256, &source)), expected);
            }
            assert_eq!(t.nodes.len(), count);
            let mut total = 0;
            let mut reachable = BTreeSet::from([0]);
            for (index, node) in t.nodes.iter().enumerate() {
                assert!(reachable.contains(&index));
                let mut unique = BTreeSet::new();
                for [action, outcome, next] in &node.edges {
                    assert!(unique.insert(&t.actions[*action]));
                    assert!(*outcome < t.outcomes.len() && *next < count);
                    reachable.insert(*next);
                    total += 1;
                }
            }
            assert_eq!(total, edges);
        }
    }
}
