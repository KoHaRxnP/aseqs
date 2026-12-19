# ADR-0015: Git LFS Pointer Source Identity

- **Status:** Accepted
- **Date:** 2026-12-19

## Context

Source capture currently hashes every included regular file as its filesystem bytes. For a Git LFS-managed path, those bytes are normally a small pointer document, while the referenced LFS object may contain the actual build input. Hashing pointer bytes is deterministic and local, but it does not prove that the referenced object is present, that its bytes match the declared object ID and size, or that the build used those bytes.

Silently fetching LFS objects during capture would make source identity network-dependent, mutate the local repository cache, and introduce credentials and remote availability into a core identity operation. Treating a pointer as ordinary source content also makes the limitation too easy to miss.

## Decision

Keep source capture local and non-mutating. Do not fetch, smudge, hydrate, or otherwise resolve LFS objects during capture.

Recognize canonical Git LFS pointer documents in included regular files and represent them as a distinct manifest record kind. The record must include the normalized path and the exact pointer bytes (or an equivalent canonical representation that preserves all pointer extensions). The workspace digest therefore continues to identify the actual bytes present in the worktree, while explicitly distinguishing a pointer from an ordinary source file.

Recognition must be conservative and fail-safe:
- Require the canonical LFS pointer version declaration.
- Require exactly one oid sha256 field with a 64-character lowercase hexadecimal digest and exactly one valid non-negative decimal size field.
- Permit canonical extension keys of the form `ext-<single-digit-priority>-<name>` with a `sha256:<64 lowercase hex>` value. Extension records must be unique and remain in canonical key order.
- If a file resembles but does not satisfy the pointer grammar, capture it as an ordinary file; never infer an LFS object from a filename, .gitattributes alone, or a partial match.
- Preserve the exact pointer bytes in the manifest identity so extension changes and line-ending changes remain observable.

The source snapshot contract must expose that pointer records are unresolved. A pointer record is not evidence that the referenced LFS object exists or that the build consumed the corresponding object. The declared OID and size are claims in the pointer document, not independently verified facts.

An explicit future hydration/verification workflow may verify an object already available locally against the pointer's OID and size and attach the verified object as separate provenance evidence. Such a workflow must be opt-in, bounded, auditable, and separate from revision capture. It must not silently change the meaning of the existing workspace digest.

## Consequences

- Captures remain offline and do not mutate Git LFS caches.
- A source digest identifies the pointer document present in the worktree, not the referenced LFS payload.
- Consumers can distinguish unresolved LFS pointers from ordinary file contents.
- Builds that require hydrated LFS content need a separate, explicit input-provenance step before ASEQS can claim those payload bytes were covered.
- The manifest record-kind change uses `ASEQS-WORKSPACE-SNAPSHOT-v3`; historical v1/v2 digests remain immutable and must never be reinterpreted. Historical v1/v2 digests remain immutable and must never be reinterpreted.
- Tests must cover canonical pointers, extension fields, malformed pointer-like files, exact-byte sensitivity, and the absence of network or cache mutation during capture.
