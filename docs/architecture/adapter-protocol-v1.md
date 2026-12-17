# Adapter Protocol v1 — Design Contract

**Status:** Design baseline. Implementation is not yet available.

## 1. Purpose

The adapter protocol allows ASEQS to request bounded work from external verification tools and normalize their observations into candidate evidence. It does not delegate policy evaluation or authority decisions.

## 2. Transport

- Transport: subprocess stdin/stdout.
- Encoding: UTF-8.
- Framing: one JSON object per line (JSON Lines).
- stdout: protocol messages only.
- stderr: human-readable diagnostics; never parsed as protocol data.
- Each process handles one invocation in v1. A future persistent session requires a new protocol capability/version.

## 3. Request envelope

Conceptual request:

```json
{
  "protocol": "aseqs.adapter",
  "protocol_version": "1",
  "message_type": "execute",
  "correlation_id": "01JEXAMPLE00000000000000000",
  "requested_capabilities": ["workspace.read", "process.execute"],
  "invocation": {
    "activity_id": "act_example",
    "project_id": "prj_example",
    "revision": {
      "kind": "vcs_commit",
      "value": "0123456789abcdef0123456789abcdef01234567"
    },
    "parameters": {}
  }
}
```

This is illustrative. Stable identifier format and timestamp representation are finalized in the schema package before implementation.

## 4. Response envelope

Conceptual response:

```json
{
  "protocol": "aseqs.adapter",
  "protocol_version": "1",
  "message_type": "result",
  "correlation_id": "01JEXAMPLE00000000000000000",
  "adapter": {
    "id": "example.test-runner",
    "version": "0.1.0"
  },
  "outcome": "pass",
  "scope": {
    "description": "The selected unit test suite completed.",
    "limitations": ["Does not establish integration behavior."]
  },
  "observations": [],
  "artifacts": [],
  "diagnostics": []
}
```

The adapter response is a claim from the adapter, not yet trusted ASEQS evidence. The host attaches execution provenance and validates the response before creating evidence records.

## 5. Required host validation

The host must validate:
- protocol and schema version;
- message type and correlation ID;
- adapter identity against the configured adapter manifest;
- output size and JSON depth limits;
- allowed outcome vocabulary;
- artifact paths and size limits;
- requested versus granted capabilities;
- process exit status and timeout state;
- subject revision consistency;
- required scope and limitation fields.

A non-zero exit status, malformed output, timeout, or missing response is an adapter error. It must not be normalized to pass.

## 6. Capability model

Capabilities are explicit and deny-by-default. Initial capability names may include:
- `workspace.read`
- `workspace.write`
- `process.execute`
- `network.access`
- `artifact.write`

The host grants only the capabilities configured for the adapter and invocation. A request cannot grant itself additional permissions.

## 7. Protocol evolution

- Unknown major versions are rejected.
- Additive minor changes require compatibility tests and schema updates.
- Breaking field or semantic changes require a new major version.
- Adapters declare supported protocol versions.
- The host records the exact adapter and protocol versions in provenance.

## 8. Security limitation

The protocol is an interoperability boundary, not a sandbox. A child process may inherit OS permissions unless the host actively restricts them. The implementation must avoid ambient secrets, use a controlled environment, constrain working directories, and document platform-specific isolation limits.
