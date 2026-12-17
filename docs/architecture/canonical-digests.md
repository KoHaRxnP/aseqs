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

It is not the digest of the complete assessment input set. In particular, it does not by itself commit to the full policy document, complete evidence payloads, adapter artifacts, or evaluator binary. A future input_digest contract must define and include those inputs explicitly before ASEQS claims full input reproducibility.

The assessment digest is computed externally from the assessment value and is not embedded into that same value, avoiding a self-referential digest.

## Stability rules

1. The digest algorithm and canonicalization scheme are explicit and versioned.
2. Semantic array order must be normalized by the caller when order is not meaningful; JCS deliberately preserves array order.
3. Fields must not be silently omitted from a digest scope.
4. A change to digest scope requires a versioned contract and new test vectors.
5. Known-answer tests must verify canonical bytes and SHA-256 output independently.
