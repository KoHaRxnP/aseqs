# ADR-0019: Process-Isolated Credential Backend Execution

- Status: Proposed
- Date: 2026-12-22

## Context

The current `NotificationCredentialBackend::resolve` trait is synchronous and
returns an unbounded `BTreeMap<String, String>` before the host validates its
size. A backend can block a notification worker indefinitely or allocate an
arbitrarily large response before ASEQS can reject it. Adding a timeout
parameter to this trait would not make arbitrary synchronous Rust code
cancellable.

Credential lookup is an infrastructure boundary and may involve operating
system credential stores, workload identity, or external secret managers.
Its execution must not be allowed to stall the worker pool indefinitely, and
its response must be bounded while it is being received.

## Decision

The production credential-backend execution boundary will be a supervised
subprocess using a versioned JSON Lines protocol.

The host will:

1. Authorize the exact configured tuple
   (`endpoint_ref`, `channel`, `destination_id`, `adapter_id`) before
   starting a backend process.
2. Resolve the opaque `backend_ref` only from trusted runtime configuration.
3. Send one bounded request on the backend process's private stdin.
4. Clear inherited environment variables and apply only explicitly configured
   non-secret environment values.
5. Drain stdout and stderr concurrently while retaining no more than the
   configured output limit.
6. Enforce a wall-clock timeout and terminate the backend process tree on
   timeout or host-side failure.
7. Accept exactly one bounded JSONL response, reject unknown fields and
   malformed framing, and validate credential field count, key syntax, value
   sizes, and aggregate size before passing credentials to the adapter host.
8. Map backend failures to fixed ASEQS error variants; provider diagnostics
   are never persisted or returned to callers.

The backend request contains the complete authorization context and opaque
backend reference. The backend remains responsible for authenticating the
ASEQS workload and independently authorizing the request. The host-side
configuration binding is an additional least-privilege guard, not a substitute
for backend authorization.

The process protocol is an execution and resource-control boundary, not a
security sandbox. A backend process runs with the host process's OS identity
and permissions unless deployment-level isolation is configured. Deployments
must use trusted backend executables and apply OS-level restrictions where
needed.

## Timeout and cancellation semantics

The timeout begins immediately before process creation and covers process
startup, request delivery, backend execution, and response production. The
host must terminate the process tree when the deadline expires. A synchronous
in-process trait implementation cannot provide this guarantee and will remain
a test seam only; it is not an acceptable production backend execution path.

The timeout does not imply that an external secret-manager operation was
rolled back. Backends must use read-only lookup semantics and tolerate client
disconnection. They must not perform unrelated mutations as part of credential
resolution.

## Response bounds

The host enforces the byte limit during stream capture, not after deserializing
an arbitrary response. It must continue draining or terminate the process
without retaining excess bytes. The JSON response is then parsed from the
bounded buffer. Credential count, key length, per-value size, and aggregate
credential bytes are validated before adapter request serialization. The
serialized adapter request has its own independent size limit.

## Secret handling

Credentials are returned only through the backend process's private stdout
protocol response and remain transient in host memory before being sent to
the adapter through its private stdin request. They must not appear in argv,
environment variables, stderr, logs, traces, SQLite, CAS, or durable delivery
history.

This design does not guarantee memory zeroization. Rust strings, JSON
serialization, pipe buffers, and allocator behavior may create copies. A
future secret-buffer abstraction may reduce copies, but must not be described
as secure erasure without platform-specific evidence.

## Failure classification

- Missing or unauthorized binding: permanent configuration/authorization
  failure; do not start the backend.
- Backend reports denied, not found, or invalid request: permanent failure.
- Backend process unavailable or exits unexpectedly: retryable only under
  explicit host policy.
- Backend timeout: retryable with bounded retry policy.
- Invalid framing, malformed JSON, oversized output, invalid credential
  fields, or protocol mismatch: permanent backend protocol/configuration
  failure. Never include backend-provided text in the durable error.
- Host process I/O failure: classified separately from backend-declared
  failures and handled conservatively.

## Migration

The existing in-process trait remains available temporarily for unit tests and
controlled embedding scenarios. It is deprecated for production worker
execution. A production worker runtime must require a supervised process
backend or another execution mechanism with equivalent enforceable timeout,
cancellation, and streaming response bounds.

## Consequences

- A stuck backend cannot permanently occupy a worker when process supervision
  is functioning.
- Response memory use is bounded before JSON parsing.
- Backend integrations become language-neutral and can be written in Rust,
  Python, Go, or other languages.
- Process startup adds latency and operational configuration.
- The subprocess is not sandboxed; trusted executable selection and deployment
  isolation remain mandatory.
- External secret retrieval may still have succeeded even if the local process
  is terminated before returning its response; because lookup is read-only,
  this creates no delivery side effect.
