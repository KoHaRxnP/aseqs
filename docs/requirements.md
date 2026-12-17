# Product Requirements

This document defines the initial product requirements. IDs are stable references for implementation, tests, and design decisions. Requirements may evolve through reviewed changes; edits must preserve traceability.

## 1. Requirement conventions

Each requirement has an identifier, priority, statement, and acceptance notes.

- **MUST**: required for the first useful release.
- **SHOULD**: important, but may follow the initial vertical slice.
- **MAY**: optional or exploratory.

## 2. Functional requirements

### Project identity and revisions

- **FR-001 (MUST):** The system MUST represent a project with a stable identifier and repository or workspace identity.
- **FR-002 (MUST):** An assessment MUST identify the exact source revision or explicitly state that the workspace is uncommitted.
- **FR-003 (MUST):** An assessment MUST record the versions of the policy and relevant ASEQS components used to evaluate it.
- **FR-004 (SHOULD):** The system SHOULD support multiple named environments without conflating their evidence.

### Requirements and traceability

- **FR-010 (MUST):** The system MUST represent requirements with stable IDs, descriptions, status, priority, and provenance.
- **FR-011 (MUST):** The system MUST represent constraints and assumptions separately from desired behaviors.
- **FR-012 (MUST):** Requirements MUST support links to design decisions, implementation changes, verification activities, findings, and other requirements.
- **FR-013 (SHOULD):** The system SHOULD detect dangling references and obligations with no planned verification.
- **FR-014 (SHOULD):** The system SHOULD preserve requirement history rather than silently overwriting material changes.

### Verification and evidence

- **FR-020 (MUST):** The system MUST represent verification activities independently from their results.
- **FR-021 (MUST):** Evidence MUST record activity identity, subject revision, execution time, result, provenance, and relevant environment/tool metadata.
- **FR-022 (MUST):** Evidence MUST support scope and limitations so that a result is not interpreted more broadly than justified.
- **FR-023 (MUST):** Evidence MUST be linkable to one or more requirements, constraints, or risks.
- **FR-024 (MUST):** The system MUST distinguish pass, fail, inconclusive, not-run, not-applicable, and error outcomes.
- **FR-025 (MUST):** The system MUST distinguish evidence producer identity and verification independence characteristics.
- **FR-026 (SHOULD):** The system SHOULD support evidence expiry or staleness policies.
- **FR-027 (SHOULD):** The system SHOULD support raw artifact references and content digests without requiring all artifacts to be stored in the core database.

### Policy and gates

- **FR-030 (MUST):** Quality gates MUST be evaluated by deterministic policy code over recorded facts and evidence.
- **FR-031 (MUST):** A gate MUST expose its decision, policy version, inputs, rationale, and blocking findings.
- **FR-032 (MUST):** Missing or invalid evidence MUST NOT be treated as passing evidence.
- **FR-033 (MUST):** Gate outcomes MUST include pass, fail, blocked, and inconclusive states.
- **FR-034 (MUST):** Policies MUST be configurable by project and gate without changing core evaluation code.
- **FR-035 (SHOULD):** Policies SHOULD support severity thresholds, freshness requirements, and independence requirements.

### Reporting and interfaces

- **FR-040 (MUST):** The system MUST produce a machine-readable assessment result.
- **FR-041 (MUST):** The system MUST provide a human-readable explanation of gate decisions and evidence.
- **FR-042 (SHOULD):** The system SHOULD expose a stable CLI for initialization, ingestion, evaluation, and reporting.
- **FR-043 (SHOULD):** The system SHOULD provide versioned schemas for imported and exported data.

### Integrations and automation

- **FR-050 (MUST):** External tools MUST integrate through explicit adapter contracts.
- **FR-051 (MUST):** Adapter failures MUST be represented as errors or missing evidence, never silently ignored.
- **FR-052 (SHOULD):** The system SHOULD integrate with common test, lint, type-check, security, and CI systems without depending on one vendor.
- **FR-053 (SHOULD):** Agent integrations SHOULD be able to submit proposed changes and evidence without receiving unrestricted authority over policy evaluation.

## 3. Quality requirements

- **NFR-001 (MUST):** Core policy evaluation MUST be deterministic for identical normalized inputs and policy versions.
- **NFR-002 (MUST):** Core domain logic MUST be testable without network access or external services.
- **NFR-003 (MUST):** Persisted records MUST have explicit schema versions and validated transitions.
- **NFR-004 (MUST):** Errors MUST be actionable and preserve diagnostic context without leaking secrets.
- **NFR-005 (MUST):** The system MUST avoid treating model-generated confidence or self-reported completion as verification evidence.
- **NFR-006 (SHOULD):** The local-first core SHOULD work on supported major desktop operating systems.
- **NFR-007 (SHOULD):** The system SHOULD support reproducible exports suitable for CI artifacts and audit.
- **NFR-008 (MUST):** Security-sensitive capabilities MUST follow least privilege and explicit authorization.

## 4. Initial acceptance scenarios

1. Given a project with a requirement and no linked evidence, when its required gate is evaluated, then the result is blocked or inconclusive—not pass.
2. Given passing evidence for a different source revision, when the current revision is evaluated, then the evidence is rejected or marked stale according to policy.
3. Given a failed required verification activity, when the gate is evaluated, then the gate fails and identifies the evidence.
4. Given identical normalized inputs and policy version, repeated evaluations produce identical decisions and stable explanation data.
5. Given an adapter execution error, the assessment records the error and does not infer success.
6. Given evidence produced by the implementation agent, the assessment preserves its producer and independence classification.

## 5. Open requirements questions

These questions are intentionally unresolved and must be answered with evidence or explicit trade-offs before the relevant implementation is locked:

- Which implementation language and runtime best balance portability, reliable schemas, plugin isolation, and developer ergonomics?
- Should the initial persistence layer be SQLite, append-only files, or a dual representation?
- What is the smallest useful CLI/API surface for the first vertical slice?
- Which provenance fields are mandatory across all evidence types?
- How should evidence independence be modeled without pretending independence is binary?
- What trust boundary is required for third-party adapters?
