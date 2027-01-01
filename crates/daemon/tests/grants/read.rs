use super::*;
use crate::{
    admission::Principal,
    attempt::release::read::{Consumer, Fetch},
};
use std::os::unix::fs::PermissionsExt;

struct Reader {
    case: Case,
    peer: Peer,
    grants: Grants,
    request: Value,
    principal: &'static str,
    epoch: &'static str,
}

impl Reader {
    fn new() -> Self {
        let mut case = Case::new();
        let decision = case.commit().unwrap();
        Self::from_decision(case, &decision)
    }
    fn from_decision(case: Case, decision: &Decision) -> Self {
        let request = json!({"schema_version":"1","tenant_scope":"tenant-1","recipient":"owner-1",
            "disclosure_id":decision.id,"output_manifest_digest":case.target.digest});
        Self {
            case,
            peer: Peer::fixture(Role::Owner).0,
            grants: Grants::default(),
            request,
            principal: "owner-1",
            epoch: "2",
        }
    }
    fn issue(&mut self) -> [u8; 32] {
        let raw = |key: &str| {
            *blake3::Hash::from_hex(self.request[key].as_str().unwrap())
                .unwrap()
                .as_bytes()
        };
        self.grants
            .issue(
                Scope {
                    tenant: "tenant-1".into(),
                    operation: "operation-1".into(),
                    workflow: 0,
                    action: Action::ReadResult {
                        recipient: self.request["recipient"].as_str().unwrap().into(),
                        disclosure: raw("disclosure_id"),
                        manifest: raw("output_manifest_digest"),
                    },
                },
                clock().unwrap() + 30000,
            )
            .unwrap()
    }
    fn fetch(&mut self, token: &[u8; 32]) -> Result<Fetch<'_>> {
        let case = &mut self.case;
        let consumer = Consumer {
            op: operation(),
            principal: Principal {
                tenant: "tenant-1",
                identity: self.principal,
            },
            peer: &self.peer,
            policy: ReleasePolicy {
                release: trust(&case.signer, "release-1"),
                engine: trust(&case.engine, "engine-1"),
                capability: "abababababababababababababababababababababababababababababababab",
                compute: ComputePolicy {
                    trust: trust(&case.owner, "owner-1"),
                    policy_digest: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                    policy_epoch: self.epoch,
                    session_epoch: "0",
                    engine_digest: "3333333333333333333333333333333333333333333333333333333333333333",
                },
            },
        };
        consumer.fetch(
            &mut case.race.db,
            &case.race.store,
            &mut self.grants,
            token,
            &bytes(&self.request),
        )
    }
    fn fresh(&mut self) -> Result<Fetch<'_>> {
        let token = self.issue();
        self.fetch(&token)
    }
}

#[test]
fn every_fetch_checks_the_original_decision() {
    for cancel in [false, true] {
        let mut reader = Reader::new();
        let saved = reader.case.commit().unwrap();
        let token = reader.issue();
        let mut fetch = reader.fetch(&token).unwrap();
        assert_eq!(
            manifest_id(fetch.manifest().unwrap()),
            reader_digest(&saved)
        );
        assert_eq!(fetch.chunk().unwrap().unwrap(), b"data");
        assert!(fetch.chunk().unwrap().is_none());
        drop(fetch);
        assert!(reader.fetch(&token).is_err());
        let prior = reader.issue();
        reader.case.race.db = Database::open(reader.case.race.root.path()).unwrap();
        assert_eq!(reader.fresh().unwrap().chunk().unwrap().unwrap(), b"data");
        if cancel {
            operation()
                .cancel(&mut reader.case.race.db, "stop")
                .unwrap();
        } else {
            reader.case.revoke();
        }
        assert!(reader.fetch(&prior).is_err());
        assert!(reader.fresh().is_err());
        let original: Decision = reader
            .case
            .race
            .db
            .write(|tx| {
                tx.query_row("SELECT id,payload,signature FROM disclosures", [], |r| {
                    Ok(Decision {
                        id: r.get(0)?,
                        payload: r.get(1)?,
                        signature: r.get(2)?,
                    })
                })
            })
            .unwrap();
        assert_eq!(original, saved);
    }
}
fn reader_digest(saved: &Decision) -> String {
    let value: Value = serde_json::from_slice(&saved.payload).unwrap();
    value["output_manifest_digest"].as_str().unwrap().into()
}

#[test]
fn matching_grant_alone_cannot_disclose() {
    let mut reader = Reader::new();
    reader.peer = Peer::fixture(Role::Worker).0;
    assert!(reader.fresh().is_err());
    reader.peer = Peer::fixture(Role::Owner).0;
    reader.principal = "other";
    assert!(reader.fresh().is_err());
    reader.request["recipient"] = json!("other");
    assert!(reader.fresh().is_err());
    reader.request["recipient"] = json!("owner-1");
    reader.principal = "owner-1";
    reader.epoch = "9";
    assert!(reader.fresh().is_err());
    reader.epoch = "2";
    for k in ["disclosure_id", "output_manifest_digest"] {
        let original = reader.request[k].clone();
        reader.request[k] = json!("0".repeat(64));
        assert!(reader.fresh().is_err());
        reader.request[k] = original;
    }
    reader.fresh().unwrap();
    reader
        .case
        .race
        .db
        .write(|tx| tx.execute("UPDATE disclosures SET signature=X'00'", []))
        .unwrap();
    assert!(reader.fresh().is_err());
    reader
        .case
        .race
        .db
        .write(|tx| tx.execute("DELETE FROM disclosures", []))
        .unwrap();
    assert!(reader.fresh().is_err());
}

#[test]
fn changed_bytes_never_reach_the_consumer() {
    let mut reader = Reader::new();
    let path = reader
        .case
        .race
        .root
        .path()
        .join(&reader.case.target.digest);
    let change = |data: &[u8]| {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&path, data).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
    };
    let mut open = reader.fresh().unwrap();
    change(b"fake");
    assert!(open.chunk().is_err());
    assert!(open.chunk().is_err());
    drop(open);
    assert!(reader.fresh().is_err());
    change(b"dat");
    assert!(reader.fresh().is_err());
    change(b"data");
    assert_eq!(reader.fresh().unwrap().chunk().unwrap().unwrap(), b"data");
}

#[test]
fn revocation_between_manifest_and_body_stops_stream() {
    let mut reader = Reader::new();
    let mut second = Database::open(reader.case.race.root.path()).unwrap();
    let id = signed(&reader.case.owner, &reader.case.approval).0;
    let mut fetch = reader.fresh().unwrap();
    ReleasePolicy::revoke(&mut second, &id).unwrap();
    assert!(fetch.chunk().is_err());
    assert!(fetch.chunk().is_err());
}

#[test]
fn revoked_before_manifest_prevents_first_response() {
    let mut reader = Reader::new();
    let mut second = Database::open(reader.case.race.root.path()).unwrap();
    let id = signed(&reader.case.owner, &reader.case.approval).0;
    let mut fetch = reader.fresh().unwrap();
    ReleasePolicy::revoke(&mut second, &id).unwrap();
    assert!(fetch.manifest().is_err());
}

#[path = "disclosure_cases.rs"]
mod disclosure_cases;
