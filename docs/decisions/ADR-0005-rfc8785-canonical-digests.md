# ADR-0005: RFC 8785 Canonical JSON and SHA-256 Digests

**Status:** Accepted

## Context

Cryptographic digests must not depend on incidental JSON formatting, object member order, or serializer implementation details. Hand-written canonicalization would create a high-risk interoperability surface, especially around UTF-16 key ordering, Unicode handling, and ECMAScript number serialization.

## Decision

- Use RFC 8785 JSON Canonicalization Scheme for canonical JSON bytes.
- Pin `serde_json_canonicalizer` 0.3.2 as the initial Rust implementation.
- Use `sha2` 0.10 for SHA-256.
- Represent digests as `sha256:<64 lowercase hexadecimal characters>` through the validated `ContentDigest` type.
- Provide generic `canonical_json` and `canonical_digest` helpers.
- Define `assessment_digest` as a digest of the serialized assessment output only.
- Define `assessment_input_digest` under the versioned `aseqs-assessment-input/v1` contract, covering project/revision IDs, the full normalized policy, and evidence records sorted by ID.
- Sort evidence by ID before evaluation so evidence arrival order cannot affect accepted-evidence ordering, reason ordering, or the assessment digest.

## Assessment digest boundary

The assessment digest covers the assessment representation: project and revision identifiers, policy identifier, gate decisions, obligation results, reason codes, and accepted evidence identifiers.

The normalized-input digest covers the complete normalized policy and evidence records plus project/revision identity. It does not yet include external artifact bytes or the evaluator binary, so it must not be described as a complete execution-environment digest.

## Consequences

- Equivalent serializable values produce the same canonical bytes when their JSON semantics are equivalent.
- Arrays retain their order; callers must normalize semantically unordered collections before hashing.
- Canonicalization errors are surfaced and never fall back to ordinary JSON serialization.
- High-precision integers that exceed the interoperable JSON number model must be represented as strings.
- A future change to canonicalization algorithm or digest scope requires a versioned migration and conformance vectors.
- Evidence input order is normalized by sorting on evidence ID before hashing and evaluation.

## Validation

- Struct field order does not change canonical bytes.
- Property names are sorted according to UTF-16 code units.
- A known canonical JSON byte sequence produces a fixed SHA-256 digest.
- Invalid digest encodings are rejected during parsing and deserialization.
