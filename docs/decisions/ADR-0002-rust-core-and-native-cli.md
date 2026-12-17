# ADR-0002: Rust Core and Native CLI

- **Status:** Accepted
- **Date:** 2026-12-17
- **Decision owners:** ASEQS maintainers

## Context

ASEQS needs a dependable local-first core with explicit domain invariants, deterministic policy evaluation, portable distribution, and adapters that can be implemented in different languages. The first release should avoid requiring a managed runtime or a long-running service.

## Decision

1. Implement the initial core and CLI in stable Rust.
2. Ship the first user-facing runtime as a native command-line application.
3. Keep domain, application, policy, adapter, storage, and reporting boundaries as internal modules in one package initially.
4. Permit adapters to use any language through a versioned external protocol.
5. Defer workspace/package splitting until independent release or dependency boundaries are demonstrated.

## Alternatives considered

### Python

Strong ecosystem for analysis and rapid prototyping, but a runtime-managed distribution and weaker compile-time enforcement of domain state transitions are less attractive for the trusted core. Python remains suitable for adapters and analysis integrations.

### TypeScript/Node.js

Strong developer tooling and broad plugin ecosystem, but introduces a managed runtime dependency and does not offer the same static guarantees for core invariants. It remains suitable for adapters and integrations.

### Go

Good native CLI and deployment characteristics. Rust is preferred for its expressive type system for modeling invalid states and its established ecosystem for systems-level boundaries.

### Multi-language core

Rejected for the initial release because it adds protocol and operational complexity before stable domain contracts exist.

## Consequences

- The core can be distributed as a native executable.
- Domain invariants can be encoded in types and constructors.
- Contributors need a supported Rust toolchain.
- The project must manage compile-time and dependency complexity.
- Language neutrality is preserved at the adapter boundary, not inside the trusted core.
