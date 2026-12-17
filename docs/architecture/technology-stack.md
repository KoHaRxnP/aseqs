# Technology Stack and Runtime Boundaries

**Status:** Proposed baseline, subject to the ADRs in this directory.

This document turns the logical architecture into an implementable baseline. It deliberately selects a small number of technologies and keeps replaceable concerns behind interfaces.

## 1. Baseline decisions

| Concern | Initial choice | Boundary |
| --- | --- | --- |
| Core language | Rust stable | Domain and policy logic remain provider-independent. |
| Runtime | Native local process | No always-on daemon is required for the first release. |
| CLI | `clap` | CLI is an adapter to application use cases, not the domain API. |
| Serialization | Serde + JSON | Versioned external envelopes; strict validation at ingestion. |
| Schema contract | JSON Schema Draft 2020-12 | Schemas are versioned and published with examples. |
| Canonical digest input | RFC 8785 JSON Canonicalization Scheme | Hash semantic payloads, not incidental serializer output. |
| Hash | SHA-256 | Used for input digests and content-addressed artifacts. |
| Metadata persistence | SQLite via rusqlite 0.32.1 (bundled) | Local transactional source of truth; foreign keys, WAL, FULL synchronous durability, and checksummed migrations. |
| Large artifacts | Content-addressed filesystem store | Database stores digest, media type, size, and relative object key. |
| Adapter v1 | Subprocess + JSON Lines over stdio | Explicit capabilities, timeouts, and normalized outputs. |
| Tests | Rust unit/integration tests; property testing where useful | Core policy tests do not require network access. |

The initial canonicalization implementation pins `serde_json_canonicalizer` 0.3.2 for RFC 8785 output and uses `sha2` 0.10 for SHA-256. SQLite persistence pins `rusqlite` 0.32.1 with its bundled SQLite library. JSON Schema validation is a development dependency because it is currently used by integration tests only. These choices must be reviewed for maintenance, license, security, and MSRV implications when the dependency lockfile is introduced.

## 2. Why Rust

Rust is selected for the initial core because ASEQS needs:
- strong representation of domain invariants and state transitions;
- predictable native deployment as a CLI;
- memory and thread safety without a garbage-collected runtime;
- mature serialization, CLI, hashing, and SQLite ecosystem support;
- straightforward integration with external tools through process and file boundaries.

Rust is not a requirement for adapters. An adapter may be implemented in any language as long as it conforms to the versioned protocol.

The initial project should be a single Cargo package with internal modules. Workspace splitting is deferred until there is a demonstrated independent release, dependency, or compilation boundary. Do not create one crate per conceptual module pre-emptively.

## 3. Runtime model

The initial application is an invoked process:
- `aseqs init` initializes project metadata and local storage.
- `aseqs evidence import` validates and records externally produced evidence.
- `aseqs assess` builds an assessment from a selected revision, obligations, evidence, and policy.
- `aseqs report` renders an existing assessment.

Commands call application use cases. They must not contain policy semantics or write database records directly.

A background service, remote control plane, and distributed execution are out of initial scope.

## 4. Persistence model

SQLite stores normalized project metadata, requirements, constraints, links, verification activities, evidence metadata, findings, policies, assessments, gate decisions, and migration state.

Large raw logs, test reports, and other artifacts are stored separately by SHA-256 digest. The database records:
- digest;
- byte length;
- media type;
- storage key;
- creation time;
- optional source URI;
- retention classification.

Artifact writes use a safe sequence: write to a temporary file, flush and close, verify digest, then atomically move into the content-addressed location. A database reference is committed only after the object is durable. Orphaned objects can be garbage-collected only after a conservative reachability scan.

SQLite is local storage, not a multi-host shared database. Network filesystems and concurrent multi-process writers are not supported in the first release. The current storage module enables foreign keys, WAL, FULL synchronous durability, and a five-second busy timeout. It uses checksummed transactional migrations and append-only triggers; see `sqlite-storage.md` for the implemented boundary and limitations.

## 5. Serialization and schema evolution

External documents use an envelope with:
- `schema_id`;
- `schema_version`;
- `document_id`;
- `created_at`;
- `producer`;
- `payload`.

Unknown major schema versions are rejected. Unknown fields are rejected for security-sensitive command and policy inputs unless a schema explicitly allows extensions. Forward-compatible extension points must be namespaced and documented.

JSON Schema validates external shape. Domain constructors validate semantic invariants that JSON Schema cannot express.

Canonical digests are computed over the defined canonical payload representation, excluding transport-only fields where the schema specifies that exclusion. The exact digest scope must be versioned and documented; never hash arbitrary pretty-printed JSON.

## 6. Adapter execution and plugin safety

Version 1 adapters are separate subprocesses communicating over stdin/stdout using JSON Lines:
- one request per line;
- one response per line;
- protocol version and correlation ID on every message;
- structured diagnostics on stderr;
- no protocol data mixed with logs;
- explicit capability declaration;
- configured working directory and environment;
- timeout and cancellation;
- bounded input and output sizes.

The host treats adapter output as untrusted. It validates schemas, correlation IDs, declared capabilities, and evidence provenance before accepting results.

The initial adapter host does not promise a perfect sandbox. OS-level isolation, resource quotas, network restrictions, and filesystem confinement must be applied by the host environment where available. Do not execute third-party adapters with ambient credentials or unrestricted access by default.

In-process dynamic library loading is not the initial plugin mechanism because it expands the trusted computing base and couples plugins to ABI and runtime details.

## 7. Determinism

Policy evaluation must be a pure function over normalized, versioned inputs. It must not:
- read the clock;
- access the network;
- invoke an adapter;
- read mutable global configuration;
- depend on hash-map iteration order;
- call an LLM.

Time-sensitive validity is evaluated using an explicit assessment timestamp supplied as an input. The evaluator returns stable machine-readable reason codes and structured references. Human-readable prose is rendered separately.

## 8. Portability and compatibility

The initial target is a native CLI on Windows, macOS, and Linux. Platform-specific process and filesystem behavior belongs behind infrastructure interfaces and must have contract tests.

The project should document its supported Rust toolchain and target matrix when the first build is committed. Do not promise support for a platform until CI verifies it.
