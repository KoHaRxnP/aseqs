use serde_json::Value;

const SCHEMAS: &[(&str, &str)] = &[
    (
        "evidence-record",
        include_str!("../docs/schemas/evidence-record.schema.json"),
    ),
    (
        "assessment",
        include_str!("../docs/schemas/assessment.schema.json"),
    ),
    ("policy", include_str!("../docs/schemas/policy.schema.json")),
];

#[test]
fn all_published_schemas_are_valid_draft_2020_12_documents() {
    for (name, source) in SCHEMAS {
        let schema: Value = serde_json::from_str(source)
            .unwrap_or_else(|error| panic!("{name} schema is not valid JSON: {error}"));
        assert!(
            jsonschema::draft202012::meta::is_valid(&schema),
            "{name} schema does not validate against the Draft 2020-12 meta-schema"
        );
        jsonschema::draft202012::options()
            .offline()
            .should_validate_formats(true)
            .build(&schema)
            .unwrap_or_else(|error| panic!("{name} schema cannot be compiled: {error}"));
    }
}

#[test]
fn policy_schema_rejects_empty_gates_and_unknown_fields() {
    let (_, source) = SCHEMAS.iter().find(|(name, _)| *name == "policy").unwrap();
    let schema: Value = serde_json::from_str(source).unwrap();
    let validator = jsonschema::draft202012::options()
        .offline()
        .should_validate_formats(true)
        .build(&schema)
        .unwrap();

    let invalid_empty_gates = serde_json::json!({
        "schema_id": "https://aseqs.dev/schemas/policy.schema.json",
        "schema_version": "1.0.0",
        "policy_id": "pol_018f1f2a-7b3c-7abc-8def-0123456789ab",
        "version": "1.0.0",
        "name": "Empty policy",
        "gates": []
    });
    assert!(!validator.is_valid(&invalid_empty_gates));

    let invalid_unknown_field = serde_json::json!({
        "schema_id": "https://aseqs.dev/schemas/policy.schema.json",
        "schema_version": "1.0.0",
        "policy_id": "pol_018f1f2a-7b3c-7abc-8def-0123456789ab",
        "version": "1.0.0",
        "name": "Unexpected property",
        "gates": [{
            "gate_id": "gat_018f1f2a-7b3c-7abc-8def-0123456789ab",
            "name": "Tests",
            "enabled": true,
            "required_obligations": ["req_018f1f2a-7b3c-7abc-8def-0123456789ab"],
            "evidence_rules": {
                "require_exact_revision": true,
                "allow_unknown_revision": false,
                "allow_not_applicable": false,
                "disallow_implementation_agent_authorship": true
            },
            "surprise": true
        }]
    });
    assert!(!validator.is_valid(&invalid_unknown_field));
}

#[test]
fn evidence_schema_requires_reason_when_superseding() {
    let (_, source) = SCHEMAS
        .iter()
        .find(|(name, _)| *name == "evidence-record")
        .unwrap();
    let schema: Value = serde_json::from_str(source).unwrap();
    let validator = jsonschema::draft202012::options()
        .offline()
        .should_validate_formats(true)
        .build(&schema)
        .unwrap();

    let mut record = serde_json::json!({
        "schema_id": "https://aseqs.dev/schemas/evidence-record.schema.json",
        "schema_version": "1.0.0",
        "document_id": "evd_018f1f2a-7b3c-7abc-8def-0123456789ac",
        "created_at": "2026-12-17T00:00:00Z",
        "producer": {"kind": "external_tool", "id": "test-runner", "version": "1.0.0"},
        "payload": {
            "project_id": "prj_018f1f2a-7b3c-7abc-8def-0123456789ab",
            "revision": {"kind": "vcs_commit", "value": "0123456789012345678901234567890123456789"},
            "activity_id": "act_018f1f2a-7b3c-7abc-8def-0123456789ab",
            "outcome": "pass",
            "executed_at": "2026-12-17T00:00:00Z",
            "scope": {"description": "Unit tests", "limitations": []},
            "independence": {
                "check_authorship": "external_tool",
                "oracle_origin": "requirement_derived",
                "execution_separation": "separate_process",
                "evaluator_kind": "deterministic_machine",
                "producer_can_change_policy": false
            },
            "execution": {
                "invocation_id": "run-1",
                "started_at": "2026-12-17T00:00:00Z",
                "finished_at": "2026-12-17T00:00:01Z",
                "adapter_protocol_version": "1.0",
                "exit_status": 0,
                "granted_capabilities": []
            },
            "supersedes": "evd_018f1f2a-7b3c-7abc-8def-0123456789ab"
        }
    });

    assert!(!validator.is_valid(&record));
    record["payload"]["supersession_reason"] =\n        Value::String("Corrected malformed prior output".into());
    assert!(validator.is_valid(&record));
    record["payload"]\n        .as_object_mut()\n        .unwrap()\n        .remove("supersedes");
    assert!(!validator.is_valid(&record));
}
