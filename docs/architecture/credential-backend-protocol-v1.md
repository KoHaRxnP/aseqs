# Credential Backend Process Protocol v1

**Status:** Implemented host protocol contract; concrete production backends are not implemented.

## 1. Purpose and trust boundary

This protocol lets ASEQS execute credential providers with enforceable
process-level timeout and response-size limits. It is a subprocess
interoperability boundary, not a sandbox. The backend runs with the operating
system identity and permissions of the ASEQS host unless deployment-level
isolation is configured.

The backend must authenticate the ASEQS workload and independently authorize
every request. The host's exact-scope runtime binding is an additional
least-privilege check, not proof of backend authority.

## 2. Transport

- One backend process per credential lookup.
- UTF-8 JSON Lines over stdin and stdout.
- Exactly one request line and one response line.
- stdout contains protocol data only.
- stderr is diagnostic-only; ASEQS drains and discards it.
- The host clears inherited environment variables and applies only explicit,
  non-secret configuration. On Windows, it additionally preserves the
  OS-provided `SystemRoot` variable because child runtime and system-library
  resolution may require it; no other inherited variables are retained.
- Credentials must never be supplied through argv or environment variables.
- The host enforces timeout and bounded stdout/stderr retention and terminates
  the backend process tree on timeout or host-side failure.

## 3. Request

The request is a strict object with these fields:

- `protocol`: `aseqs.credential-backend`
- `protocol_version`: integer `1`
- `message_type`: `resolve`
- `correlation_id`: host-generated opaque identifier
- `backend_ref`: opaque lookup key from trusted runtime configuration
- `endpoint_ref`: opaque notification endpoint reference
- `channel`: notification channel
- `destination_id`: destination identifier
- `adapter_id`: configured notification adapter identity

The request contains no notification payload and no credential material.
The backend must not interpret `backend_ref` or `endpoint_ref` as arbitrary
filesystem paths, executable names, or unrestricted URLs.

## 4. Response

A strict response echoes `protocol`, `protocol_version`,
`message_type=result`, and `correlation_id`, and contains exactly one of:

- `status=success` with a `credentials` object mapping bounded field names
  to string values.
- `status=failure` with a fixed `error_code`.

The v1 error codes are:

- `access_denied`
- `not_found`
- `temporarily_unavailable`
- `invalid_request`

Free-form error messages and provider diagnostics are forbidden. Unknown
fields, unknown error codes, duplicate top-level fields, duplicate credential
map keys, unexpected status fields, or mismatched correlation metadata cause
rejection.

The host maps `access_denied`, `not_found`, and `invalid_request` to
permanent credential errors. `temporarily_unavailable` is retryable. Process
timeout is separately classified as backend timeout. Unexpected process exit,
malformed protocol, and output overflow are not silently converted into
success.

## 5. Resource limits

The host applies configured limits before parsing:

- request bytes: bounded by the protocol implementation;
- stdout bytes: at most 128 KiB, bounded while draining the pipe, before JSON deserialization;
- stderr bytes: drained with bounded retention and discarded;
- process runtime: bounded from immediately before spawn through response
  production;
- credential count: at most 32;
- credential key length: at most 256 bytes;
- credential value length: at most 16 KiB;
- aggregate credential key/value bytes: at most 16 KiB.

The response JSON limit is fixed at 128 KiB, larger than the 16 KiB aggregate
credential limit to accommodate JSON escaping and object overhead. Anything
larger is rejected before deserialization.

## 6. Secret lifecycle

Credentials travel from backend stdout to transient host memory and then to
the notification adapter over its private stdin request. They must not enter
argv, environment variables, stderr, logs, traces, SQLite, CAS, or durable
delivery history.

The protocol does not guarantee memory zeroization. Serialization, pipe
buffers, strings, and allocator behavior may create copies. The host must
avoid unnecessary clones and must not claim secure erasure.

A backend performs read-only lookup. A timeout or process termination does
not imply rollback of an external operation; therefore credential resolution
must not send notifications, mutate provider state, or perform unrelated
side effects.

## 7. Process lifecycle

The host starts the backend in a dedicated process group on Unix and under a
Windows Job Object where supported. It drains both output streams concurrently,
writes the request, waits until process exit or deadline, then validates exit
status and framing. Timeout and host I/O failure trigger process-tree
termination and pipe cleanup. The implemented maximum timeout is 30 seconds.
`ProcessNotificationCredentialBackend` resolves `backend_ref` only through a
preconfigured map of process specifications; the reference is never treated
as a path or command.

The Windows Job Object assignment race documented for the adapter host also
applies here: assignment occurs immediately after process creation, not before
the child can execute. This mechanism improves lifecycle cleanup but is not a
race-free sandbox.

## 8. Compatibility

Protocol version 1 is strict. Unknown fields are rejected. Any incompatible
change requires a new protocol version or a separately negotiated extension.
The backend executable identity and version are selected by trusted runtime
configuration, not by request-controlled values.
