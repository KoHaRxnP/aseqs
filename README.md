# ASEQS

**Autonomous Software Engineering Quality System**

ASEQS is a quality and governance foundation for autonomous software engineering. It works alongside coding agents rather than replacing them. Its purpose is to make engineering outcomes independently assessable through explicit requirements, traceable decisions, reproducible verification, and evidence-backed quality gates.

> An agent's claim that work is correct is not evidence that the work is correct.

## Project status

The foundational product and technical contracts are established. The selected baseline is a Rust native CLI, SQLite metadata store, content-addressed artifact storage, versioned JSON contracts, and subprocess-based adapters.

This repository does not claim that autonomous software quality has been solved. Assessments must expose their scope, evidence, limitations, and uncertainty. The executable Rust core now contains validated domain identifiers, policy validation, deterministic evidence eligibility and gate aggregation, RFC 8785 canonical JSON, versioned input/output digests, and a SQLite persistence slice. SQLite currently persists project/revision identities, immutable policy versions, append-only evidence, assessment snapshots, and evidence links with checksummed migrations and integrity verification. The CLI remains a bootstrap entry point; project discovery, artifact storage, evidence import/export, and user-facing assess/report commands are still pending.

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
- [Adapter protocol v1](docs/architecture/adapter-protocol-v1.md)
- [Quality model and gates](docs/quality/quality-model.md)
- [Interchange schemas](docs/schemas/)
- [Roadmap](docs/roadmap.md)
- [Architecture decision records](docs/decisions/)

## Initial technical baseline

- Rust stable, native CLI, modular monolith.
- SQLite via rusqlite 0.32.1 (bundled) for structured metadata, checksummed migrations, and append-only evidence/assessment records.
- SHA-256 content-addressed storage for large artifacts.
- Versioned JSON documents and JSON Schema Draft 2020-12.
- RFC 8785 canonical JSON for deterministic input digests.
- JSON Lines over subprocess stdio for adapter protocol v1.

See the ADRs for rationale and trade-offs. The initial implementation pins the canonicalization and SQLite crates; the dependency lockfile and supported target matrix remain follow-up work.

## Non-goals

- Replacing coding agents or IDEs.
- Claiming that a single score represents software quality.
- Treating generated tests, self-reviews, or model confidence as independent proof.
- Requiring one development methodology, programming language, or architecture style.
- Automatically merging or releasing changes without an explicitly configured authority policy.

## Development

Build with `cargo build`, run checks with `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features`. See [CONTRIBUTING.md](CONTRIBUTING.md) for engineering expectations and [the roadmap](docs/roadmap.md) for the next implementation milestone.

## License

No license has been selected yet. Until a license is added, all rights are reserved by default; do not assume the code is available for reuse or redistribution.
