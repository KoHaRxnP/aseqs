# ADR-0004: Versioned JSON Contracts and Subprocess Adapters

- **Status:** Accepted
- **Date:** 2026-12-17
- **Decision owners:** ASEQS maintainers

## Context

ASEQS must integrate with diverse coding agents and engineering tools without trusting their internal implementation or requiring a shared runtime. Integration contracts must be inspectable, versionable, and testable.

## Decision

1. Use versioned JSON documents for external interchange.
2. Publish JSON Schema Draft 2020-12 schemas and representative valid/invalid fixtures.
3. Use JSON Lines over stdin/stdout for the first adapter protocol.
4. Include protocol version and correlation ID in each request and response.
5. Treat adapter output as untrusted until validated by the host.
6. Keep policy evaluation out of adapters; adapters produce observations, not gate decisions.
7. Defer in-process dynamic loading and WASI component plugins until a concrete need and security model justify them.

## Consequences

- Adapters can be authored in multiple languages.
- Process startup and serialization add overhead, acceptable for the initial verification workflow.
- Protocol evolution and compatibility testing become explicit responsibilities.
- The host must enforce timeouts, output limits, capability restrictions, and safe process configuration.
- Subprocess isolation alone is not a complete sandbox; deployment-level restrictions remain necessary.
