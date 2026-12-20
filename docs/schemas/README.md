# Interchange Schemas

This directory contains versioned machine-readable contracts used at ASEQS trust boundaries.

## Contract rules

1. Every document identifies its schema and semantic version.
2. Schema validation checks document shape; domain constructors enforce cross-field and lifecycle invariants.
3. Unknown major versions are rejected.
4. Security-sensitive documents reject unknown fields unless an explicit extension point is defined.
5. Example fixtures must include valid and invalid cases.
6. Breaking semantic changes require a new major schema version.
7. Schema changes require compatibility tests and a migration note.

## Identifier format

Domain identifiers use a type prefix and a UUIDv7 value, for example `prj_019b2a4e-7c00-7000-8000-000000000001`. UUIDv7 provides sortable creation-oriented identifiers while keeping identity independent of display names. The system must not rely on the timestamp portion for authorization or evidence freshness.

Prefixes are:
- `prj_`: project
- `req_`: requirement
- `cst_`: constraint
- `asm_`: assumption
- `dec_`: decision
- `act_`: verification activity
- `evd_`: evidence
- `fnd_`: finding
- `ast_`: assessment
- `gat_`: gate
- `pol_`: policy

## Time and digest conventions

- Timestamps use RFC 3339 with an explicit UTC offset; producers should emit UTC.
- Digests use lowercase hexadecimal SHA-256 prefixed with `sha256:`.
- Digest inputs are canonicalized with RFC 8785 JSON Canonicalization Scheme where the payload is JSON.
- A digest must document exactly which fields are included and excluded.

## Current schemas

- `evidence-record.schema.json`: candidate evidence document.
- `assessment.schema.json`: deterministic assessment result.
- `policy.schema.json`: declarative gate and evidence policy.

The adapter protocol schema is added alongside the adapter host implementation, before protocol ingestion is enabled.


## Notification delivery adapter

The JSONL adapter contract is documented in
docs/architecture/notification-delivery-adapter-v1.md. Its Rust request and
response types are validated by the notification_adapter module. Credential
values are runtime-only request data and must never be stored in schemas,
outbox records, evidence, or durable delivery history.
