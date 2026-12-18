# ASEQS

**Autonomous Software Engineering Quality System**

ASEQS is a quality and governance foundation for autonomous software engineering. It works alongside coding agents rather than replacing them. Its purpose is to make engineering outcomes independently assessable through explicit requirements, traceable decisions, reproducible verification, and evidence-backed quality gates.

> An agent's claim that work is correct is not evidence that the work is correct.

## Project status

ASEQS is under active development. The deterministic assurance core, append-only SQLite persistence, and immutable content-addressed artifact storage are implemented. The current executable is still a bootstrap entry point: end-user project initialization, evidence import, assessment, reporting, and adapter workflows are not yet available as complete CLI commands.

Implemented capabilities include:

- Validated project, revision, requirement, constraint, assumption, policy, and evidence domain types.
- Deterministic evidence eligibility and quality-gate evaluation, including explicit handling of missing, failed, inconclusive, blocked, and not-run evidence.
- Evidence supersession with scope validation and append-only history.
- RFC 8785 canonical JSON and SHA-256 input/output digests.
- SQLite persistence with checksummed migrations, append-only records, integrity validation, and assessment snapshots.
- Immutable SHA-256 content-addressed artifact storage.
- Read-only SQLite/CAS integrity audits and deterministic dry-run garbage-collection plans.
- Append-only artifact-retirement and GC approval/revocation ledgers.
- Durable deletion authorization committed before filesystem unlink, plus recovery for interrupted retirement.
- CI checks for formatting, Clippy, and tests.

These capabilities are library-level foundations, not yet a complete operator-facing product. Adapter execution, project/revision capture, import/export, user-facing CLI orchestration, authenticated approval authority, and automatic maintenance scheduling remain future work.

## Design principles

1. **Evidence over assertion** — gate outcomes cite inspectable evidence.
2. **Independent verification** — verification must not merely repeat the implementation agent's reasoning.
3. **Explicit uncertainty** — unknown, unverified, and not-applicable are distinct from pass.
4. **Traceability** — requirements, decisions, changes, tests, findings, and releases are linked.
5. **Deterministic core** — policy evaluation is reproducible and isolated from network/model inference.
6. **Agent and tool neutrality** — integrations support multiple agents, languages, build systems, and providers.
7. **Human-governable autonomy** — authority, approval, and risk limits are explicit policy.
8. **Incremental adoption** — useful verification does not require adopting every methodology or subsystem.
9. **No ceremonial engineering** — architecture and process exist to improve outcomes, not to generate documents for their own sake.

## Documentation

- [Vision and scope](docs/vision.md)
- [Requirements](docs/requirements.md)
- [Architecture overview](docs/architecture/overview.md)
- [Technology stack](docs/architecture/technology-stack.md)
- [Core domain model](docs/architecture/domain-model.md)
- [Deterministic policy evaluation](docs/architecture/policy-evaluation.md)
- [Canonical digest contract](docs/architecture/canonical-digests.md)
- [SQLite storage contract](docs/architecture/sqlite-storage.md)
- [Artifact store](docs/architecture/artifact-store.md)
- [Adapter protocol v1](docs/architecture/adapter-protocol-v1.md)
- [Quality model and gates](docs/quality/quality-model.md)
- [Interchange schemas](docs/schemas/)
- [Roadmap](docs/roadmap.md)
- [Architecture decision records](docs/decisions/)

## Initial technical baseline

- Rust stable, native CLI, modular monolith.
- SQLite via rusqlite (bundled) for structured metadata, checksummed migrations, and append-only records.
- SHA-256 content-addressed storage for large artifacts.
- Versioned JSON documents and JSON Schema Draft 2020-12.
- RFC 8785 canonical JSON for deterministic input digests.
- JSON Lines over subprocess stdio for adapter protocol v1.

See the ADRs for rationale, constraints, and trade-offs.

## Non-goals

- Replacing coding agents or IDEs.
- Claiming that a single score represents software quality.
- Treating generated tests, self-reviews, or model confidence as independent proof.
- Requiring one development methodology, programming language, or architecture style.
- Automatically merging or releasing changes without an explicitly configured authority policy.

## Development

Build with `cargo build`, run checks with `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features`. See [CONTRIBUTING.md](CONTRIBUTING.md) for engineering expectations and [the roadmap](docs/roadmap.md) for the next implementation milestone.

## License

ASEQS is licensed under the MIT License. See [LICENSE](LICENSE).
