use kryvola_protocol::runtime::{
    ARTIFACT_BYTES, CHUNK_BYTES, CONTROL_BYTES, Envelope as E, Purpose as P, RuntimeCode as Code,
};
use serde_json::{Value, json};

fn bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}
fn attempt() -> Value {
    json!({"schema_version":"1","tenant_scope":"tenant-1","operation_id":"operation-1","workflow_epoch":"3","attempt_epoch":"4","fence":"5"})
}

#[test]
fn byte_limits_precede_parsing() {
    let limits: Value =
        serde_json::from_str(include_str!("../../../spec/generated/limits.json")).unwrap();
    assert_eq!(CONTROL_BYTES.to_string(), limits["control_bytes"]);
    assert_eq!(ARTIFACT_BYTES.to_string(), limits["artifact_max_bytes"]);
    assert_eq!(CHUNK_BYTES.to_string(), limits["chunk_max_bytes"]);
    let mut request =
        json!({"schema_version":"1","tenant_scope":"tenant-1","byte_length":1073741824});
    let mut exact = bytes(&request);
    exact.resize(65536, b' ');
    assert_eq!(E::CreateUploadRequest.decode(&exact), Ok(request.clone()));
    exact.push(255);
    assert_eq!(
        E::CreateUploadRequest.decode(&exact),
        Err(Code::PayloadTooLarge)
    );
    for n in [0, 1073741825] {
        request["byte_length"] = json!(n);
        assert_eq!(
            E::CreateUploadRequest.decode(&bytes(&request)),
            Err(Code::InvalidRequest)
        );
    }
    request["byte_length"] = json!(1);
    request["credentials"] = json!("private");
    assert_eq!(
        E::CreateUploadRequest.decode(&bytes(&request)),
        Err(Code::InvalidRequest)
    );
}

#[test]
fn artifact_limits_apply_even_to_decimal_strings() {
    let mut v = json!({"opaque_artifact_id":"artifact-fixture-1","tenant_scope":"tenant-fixture","immutable_version":"version-1","manifest_digest":"a".repeat(64),"byte_length":"1073741824","media_type":"application/vnd.kryvola.tfhe-ciphertext","schema_version":"1"});
    assert_eq!(E::ArtifactRef.decode(&bytes(&v)), Ok(v.clone()));
    for n in ["1073741825", "0001", "18446744073709551616"] {
        v["byte_length"] = json!(n);
        assert_eq!(E::ArtifactRef.decode(&bytes(&v)), Err(Code::InvalidRequest));
    }
}

#[test]
fn artifact_purpose_is_independently_selected() {
    let mut v = json!({"schema_version":"1","attempt":attempt(),"manifest_digest":"a".repeat(64),"purpose":"COMPUTE_READ"});
    for (name, p) in [
        ("COMPUTE_READ", P::ComputeRead),
        ("COMPUTE_WRITE", P::ComputeWrite),
        ("EVIDENCE_READ", P::EvidenceRead),
    ] {
        v["purpose"] = json!(name);
        for expected in [P::ComputeRead, P::ComputeWrite, P::EvidenceRead] {
            let result = E::AuthorizeArtifact(expected).decode(&bytes(&v));
            assert_eq!(
                result,
                if p == expected {
                    Ok(v.clone())
                } else {
                    Err(Code::Forbidden)
                }
            );
        }
    }
    let raw = String::from_utf8(bytes(&v)).unwrap().replacen(
        r#""fence":"5""#,
        r#""fence":"6","\u0066ence":"5""#,
        1,
    );
    assert_eq!(
        E::AuthorizeArtifact(P::EvidenceRead).decode(raw.as_bytes()),
        Err(Code::InvalidRequest)
    );
}

#[test]
fn grant_target_bounds() {
    let mut request = json!({"schema_version":"1","attempt":attempt(),"execution_id":"execution-1","manifest_digest":"a".repeat(64),"target":{"action":"PUT_PART","upload_id":"upload-1","part_index":1023}});
    assert_eq!(
        E::IssueOutputGrantRequest.decode(&bytes(&request)),
        Ok(request.clone())
    );
    for target in [
        json!({"action":"PUT_PART","upload_id":"upload-1","part_index":1024}),
        json!({"action":"RESERVE","upload_id":"upload-1"}),
        json!({"action":"COMPUTE_READ"}),
    ] {
        request["target"] = target;
        assert_eq!(
            E::IssueOutputGrantRequest.decode(&bytes(&request)),
            Err(Code::InvalidRequest)
        );
    }
}

#[test]
fn errors_and_statuses_stay_distinct() {
    let schema: Value = serde_json::from_str(include_str!(
        "../../../spec/generated/runtime/RuntimeError.schema.json"
    ))
    .unwrap();
    for code in schema["properties"]["code"]["enum"].as_array().unwrap() {
        let body = json!({"schema_version":"1","code":code});
        assert_eq!(Code::decode(&bytes(&body)).unwrap().body(), body);
    }
    let pending = json!({"schema_version":"1","outcome":"CANCELLATION_PENDING"});
    assert_eq!(
        E::CancelOperationResponse.decode(&bytes(&pending)),
        Ok(pending)
    );
    assert!(
        E::CancelOperationResponse
            .decode(br#"{"schema_version":"1","outcome":"CANCELLATION_PENDING","fence":"2"}"#)
            .is_err()
    );
    assert!(E::PublicResultStatus.decode(br#""RELEASED""#).is_ok());
    assert!(E::PublicResultStatus.decode(br#""SUCCEEDED""#).is_err());
    assert!(Code::decode(br#"{"schema_version":"1","code":"INTERNAL"}"#).is_err());
}

#[test]
fn public_status_keeps_the_operation_scope() {
    let digest = "a".repeat(64);
    let mut response = json!({
      "schema_version":"1","public_status":null,
      "operation":{
        "schema_version":"1","tenant_scope":"t","logical_job_id":"j","operation_id":"op",
        "workflow_epoch":"1","stage_id":"stage","idempotency_key":"i","policy_digest":digest,
        "deadline_unix_ms":"1",
        "plan_ref":{"schema_version":"1","tenant_scope":"t","plan_id":"p","immutable_version":"1","plan_digest":digest},
        "key_context_ref":{"schema_version":"1","tenant_scope":"t","key_context_id":"k","immutable_version":"1","key_context_digest":digest,"key_epoch":"1"},
        "disclosure_identity":{"schema_version":"1","tenant_scope":"t","logical_job_id":"j","output_stage":"out","recipient":"owner","disclosure_index":"0"}
      }
    });
    let decode = |r: &Value| E::OperationResponse.decode(&bytes(r));
    assert_eq!(decode(&response), Ok(response.clone()));
    for status in [
        "COMPUTE_SELECTED",
        "EVIDENCE_PENDING",
        "EVIDENCE_VERIFIED",
        "RELEASED",
        "EVIDENCE_FAILED",
        "CANCELLED",
        "EXPIRED",
    ] {
        response["public_status"] = json!(status);
        assert_eq!(decode(&response), Ok(response.clone()));
    }
    for field in ["plan_ref", "key_context_ref", "disclosure_identity"] {
        let mut bad = response.clone();
        bad["operation"][field]["tenant_scope"] = json!("foreign");
        assert_eq!(decode(&bad), Err(Code::Forbidden));
    }
    response["operation"]["disclosure_identity"]["logical_job_id"] = json!("other");
    assert_eq!(decode(&response), Err(Code::Forbidden));
}

#[test]
fn accept_integral_json_lengths_like_the_reference() {
    let body = br#"{"schema_version":"1","tenant_scope":"tenant-1","byte_length":1.0}"#;
    assert_eq!(
        E::CreateUploadRequest.decode(body).unwrap()["byte_length"],
        1
    );
    let fraction = br#"{"schema_version":"1","tenant_scope":"tenant-1","byte_length":1.1}"#;
    assert_eq!(
        E::CreateUploadRequest.decode(fraction),
        Err(Code::InvalidRequest)
    );
}

#[test]
fn response_and_read_contracts_are_closed() {
    let digest = "a".repeat(64);
    for (kind, mut body) in [
        (E::CreateUploadResponse, json!({"upload_id":"u"})),
        (
            E::CreateInputUploadRequest,
            json!({
                "key_context_ref":{"schema_version":"1","tenant_scope":"t","key_context_id":"k","immutable_version":"1","key_context_digest":digest,"key_epoch":"1"},
                "idempotency_key":"i","manifest_digest":digest,"artifact_kind":"CIPHERTEXT","byte_length":1
            }),
        ),
        (
            E::FinalizeUploadRequest,
            json!({"tenant_scope":"t","manifest_digest":digest}),
        ),
        (E::FinalizeUploadResponse, json!({"manifest_digest":digest})),
        (E::AbortUploadRequest, json!({"attempt":attempt()})),
        (E::AuthorizeArtifactResponse, json!({"expires_unix_ms":"1"})),
        (E::IssueOutputGrantResponse, json!({"expires_unix_ms":"1"})),
        (
            E::ReadComputeInputRequest,
            json!({"attempt":attempt(),"manifest_digest":digest}),
        ),
        (
            E::ReadReleasedOutputRequest,
            json!({"tenant_scope":"t","disclosure_id":digest,"recipient":"owner","output_manifest_digest":digest}),
        ),
        (
            E::RecoveryFenceResponse,
            json!({"outcome":"RECOVERY_FENCED","fence":"2","successor_epoch":"3"}),
        ),
        (E::RuntimeForbiddenError, json!({"code":"FORBIDDEN"})),
        (E::RuntimeNotFoundError, json!({"code":"NOT_FOUND"})),
        (E::RuntimeConflictError, json!({"code":"STALE_FENCE"})),
        (E::RuntimeUnavailableError, json!({"code":"UNAVAILABLE"})),
    ] {
        body["schema_version"] = json!("1");
        assert_eq!(kind.decode(&bytes(&body)), Ok(body.clone()));
        body["extra"] = json!("x");
        assert_eq!(kind.decode(&bytes(&body)), Err(Code::InvalidRequest));
    }
}
