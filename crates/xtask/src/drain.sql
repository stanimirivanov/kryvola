-- Read-only, single-snapshot inventory of the one-request disposable legacy fixture.
WITH retained AS (
    SELECT 'key' AS kind, to_jsonb(k)::text AS record FROM fabric_key_contexts k
    UNION ALL SELECT 'pin', to_jsonb(p)::text FROM fabric_artifact_pins p
    UNION ALL SELECT 'decision', to_jsonb(d)::text FROM fabric_disclosure_decisions d
    UNION ALL SELECT 'tombstone', to_jsonb(t)::text FROM fabric_reclaim_tombstones t
    UNION ALL SELECT 'artifact', to_jsonb(a)::text FROM fabric_finalized_artifacts a
    UNION ALL SELECT 'operation', to_jsonb(o)::text FROM fabric_operations o
    UNION ALL SELECT 'receipt', to_jsonb(r)::text FROM fabric_execution_receipts r
)
SELECT json_build_object(
    'operation', (SELECT operation_id FROM fabric_operations),
    'operations', (SELECT count(*) FROM fabric_operations),
    'admissions', (SELECT count(*) FROM fabric_approved_admissions WHERE cardinality(upload_ids)=2),
    'decisions', (SELECT count(*) FROM fabric_disclosure_decisions),
    'keys', (SELECT count(*) FROM fabric_key_contexts),
    'pins', (SELECT count(*) FROM fabric_artifact_pins),
    'matched_pins', (SELECT count(DISTINCT p.upload_id) FROM fabric_artifact_pins p
        JOIN fabric_approved_admissions a ON p.upload_id=ANY(a.upload_ids)
        JOIN fabric_finalized_artifacts f USING(upload_id)
        WHERE p.kind='workflow' AND p.holder=a.operation_id),
    'artifacts', (SELECT count(*) FROM fabric_finalized_artifacts),
    'matched_results', (SELECT count(*) FROM fabric_selected_results s
        JOIN fabric_execution_receipts r USING(tenant_scope,operation_id,execution_id)
        JOIN fabric_disclosure_decisions d ON d.output_upload_id=r.output_upload_id
        JOIN fabric_finalized_artifacts f ON f.upload_id=s.upload_id
        WHERE r.output_upload_id=s.upload_id AND d.output_manifest_digest=f.manifest_digest),
    'unpublished', (SELECT count(*) FROM fabric_outbox WHERE NOT published),
    'unfinished', (SELECT count(*) FROM fabric_uploads u LEFT JOIN fabric_finalized_artifacts f
        ON u.id=f.upload_id WHERE u.reclaiming OR f.upload_id IS NULL),
    'tombstones', (SELECT count(*) FROM fabric_reclaim_tombstones),
    'snapshot', (SELECT encode(sha256(convert_to(jsonb_agg(jsonb_build_array(kind, record)
        ORDER BY kind, record)::text, 'UTF8')), 'hex') FROM retained)
);
