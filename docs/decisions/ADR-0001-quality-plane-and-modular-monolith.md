# ADR-0001: Quality Plane and Modular Monolith

- **Status:** Accepted
- **Date:** 2026-12-17
- **Decision owners:** ASEQS maintainers

## Context

ASEQS must work with existing coding agents and engineering tools. Building a new general-purpose coding agent would duplicate a crowded ecosystem and distract from the core assurance problem. Starting with distributed services would add operational complexity before domain boundaries and workload are understood.

## Decision

1. ASEQS is primarily a quality and governance plane alongside an execution plane supplied by agents and tools.
2. The initial implementation is a local-first modular monolith with explicit domain, application, policy, adapter, storage, and reporting boundaries.
3. Deterministic policy evaluation is isolated from model inference, network access, and adapter execution.
4. Evidence provenance and scope are first-class domain concepts.
5. Quality decisions and action authorization are separate.

## Consequences

### Positive

- Integrates with multiple agents rather than competing with them.
- Keeps core decisions reproducible and testable.
- Supports incremental local adoption.
- Allows module extraction later if evidence justifies it.

### Negative and risks

- The system must define stable adapter and evidence contracts.
- A modular monolith requires discipline to preserve dependency boundaries.
- Local-first operation constrains early collaboration and centralized governance features.

## Rejected alternatives

- **Build a standalone coding agent:** rejected because it duplicates execution capabilities and weakens product focus.
- **Microservices from day one:** rejected because there is no demonstrated scale or deployment need.
- **LLM-only quality scoring:** rejected because it is not reproducible and cannot independently substantiate its claims.
