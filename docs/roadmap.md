# Roadmap

This roadmap is outcome-driven. Phases may overlap, but a later capability must not be represented as complete until its acceptance criteria are demonstrated.

## Phase 0 — Foundation (current)

- [x] Establish mission, scope, and non-goals.
- [x] Define initial product requirements and acceptance scenarios.
- [x] Define logical architecture and trust boundaries.
- [x] Define core domain concepts and gate semantics.
- [ ] Decide implementation language/runtime and persistence strategy.
- [ ] Define versioned interchange schemas.

**Exit:** foundational decisions are explicit, reviewed against requirements, and sufficient to implement a minimal vertical slice.

## Phase 1 — Deterministic assurance core

- Project and revision model.
- Requirement, constraint, and traceability model.
- Verification activity and evidence model.
- Versioned policy representation.
- Pure deterministic gate evaluator.
- Explainable assessment output.
- Unit and property tests for invariants and policy semantics.

**Exit:** acceptance scenarios FR-001 through FR-041 can be demonstrated without external services.

## Phase 2 — Local persistence and CLI

- Local database or append-only store, selected by ADR.
- Schema migrations and validation.
- CLI initialization, import, evaluate, and report commands.
- Reproducible export and stable exit codes.

**Exit:** a developer can assess a local project end-to-end.

## Phase 3 — Verification adapters

- Test runner and build adapters.
- Static analysis and type-check adapters.
- Dependency and security evidence adapters.
- Adapter contract test suite.
- Timeout, cancellation, and failure semantics.

**Exit:** adapters produce validated evidence and cannot bypass policy evaluation.

## Phase 4 — Specification and architecture intelligence

- Requirement ambiguity and contradiction analysis.
- Acceptance-criteria quality checks.
- Requirement-to-verification gap analysis.
- Architecture boundary and dependency conformance.
- Advisory findings separated from deterministic facts.

**Exit:** analysis is evaluated for precision, recall, false-positive cost, and usefulness; model outputs remain proposals until validated.

## Phase 5 — Independent verification

- Test adequacy analysis.
- Mutation testing integration.
- Property-based and contract testing integrations.
- Differential and metamorphic checks where appropriate.
- Independent review protocol and conflict-of-interest metadata.

**Exit:** the system can characterize the strength and limitations of verification evidence rather than simply count checks.

## Phase 6 — Agent and CI integrations

- Agent-neutral submission protocol.
- CI provider integrations.
- Permission and approval policies.
- Controlled merge/release action adapters.

**Exit:** an agent can complete a bounded engineering workflow while quality evaluation and authority remain separately enforced.

## Phase 7 — Operational maturity

- Multi-project support.
- Evidence retention and export policies.
- Performance and scale improvements based on measured needs.
- Security review, threat model, and hardening.
- Compatibility and upgrade guarantees.

**Exit:** a documented, tested release suitable for adoption by external projects.

## Continuous validation

ASEQS must use itself in CI as soon as the core exists. This is not proof of universal quality, but it provides a real dogfooding loop. Every roadmap phase must include tests, documentation, and a review of whether the system is solving an actual engineering problem rather than accumulating abstractions.
