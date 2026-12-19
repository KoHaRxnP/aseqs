# Canonical JSON and Digest Contracts

## Purpose

ASEQS uses canonical JSON bytes as a stable input to content digests. Pretty-printed JSON, serializer field order, and incidental whitespace must not affect a digest.

## Canonicalization

The implementation uses the serde_json_canonicalizer crate version 0.3.2 to implement RFC 8785 (JSON Canonicalization Scheme).

- Object properties are sorted according to RFC 8785, including UTF-16 code-unit ordering.
- Array order is preserved.
- String data is preserved; ASEQS does not apply Unicode normalization.
- Numeric values must remain within the interoperable I-JSON / IEEE-754 model. Values requiring greater integer precision should be represented as strings.
- Canonicalization failures are errors. ASEQS must not silently fall back to ordinary JSON serialization.

The generic API is:

- canonical_json(value) — canonical UTF-8 JSON bytes.
- canonical_digest(value) — SHA-256 over those bytes.
- ContentDigest — validated sha256:<64 lowercase hexadecimal characters> representation.

## Assessment digest scope

assessment_digest(assessment) hashes the serialized Assessment value using RFC 8785 and SHA-256.

This digest identifies the assessment output representation: project ID, revision ID, policy ID, gate decisions, obligation results, reason codes, and accepted evidence IDs.

It is not the digest of the complete assessment input set. In particular, it does not by itself commit to the full policy document, complete evidence payloads, adapter artifacts, or evaluator binary. Neither input contract includes external artifact bytes or the evaluator binary. The v2 source digest commits to the captured Git/worktree record, but does not prove that the capture included every build input or that the build environment is reproducible.

The normalized input digest uses explicit contract identifiers:

- `aseqs-assessment-input/v1` commits to project ID, revision ID, the full normalized policy, and evidence records sorted by evidence ID. It is retained for legacy library-level assessments that predate source binding.
- `aseqs-assessment-input/v2` commits to the same fields plus the captured revision source payload digest. The CLI uses v2 exclusively and refuses to assess a revision without a verified source identity.
- `aseqs-assessment-input/v3` commits to the same fields plus both the captured revision source payload digest and the immutable source materialization manifest digest. The CLI uses v3 exclusively and refuses to assess a revision without a verified source identity and verified materialization.

The source payload digest is computed over the canonical serialized SourceSnapshot, including its Git root locator, HEAD commit, dirty flag, entry count, and workspace digest. The workspace digest itself excludes the absolute root path, but the full source payload digest deliberately identifies the exact capture record used by the assessment. The source digest is also recorded in an append-only assessment-to-source relation and revalidated when loading a report.

Both output and input digests are computed externally and are not embedded into the values they hash, avoiding self-referential digests. The input digest contract version must change when the normalized input representation or its inclusion rules change.

## Stability rules

1. The digest algorithm and canonicalization scheme are explicit and versioned.
2. Semantic array order must be normalized by the caller when order is not meaningful; JCS deliberately preserves array order.
3. Fields must not be silently omitted from a digest scope.
4. A change to digest scope requires a versioned contract and new test vectors.
5. Known-answer tests must verify canonical bytes and SHA-256 output independently.
6. Evidence records are sorted by canonical evidence ID before input hashing and before evaluation, so evidence arrival order cannot change the assessment.


For v3, the materialization digest identifies the canonical source manifest whose referenced content-addressed objects are verified before assessment. The assessment stores an append-only relation to that exact digest; report loading verifies the relation against the revision's immutable materialization binding and recomputes v3. A v3 digest therefore cannot be substituted with a different manifest while retaining the same assessment input digest.
