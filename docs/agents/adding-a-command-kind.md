# Adding a command kind

A new signed command kind touches every tier. Two parity tests catch a missed
list: `server/tests/test_command_kind_parity.py` and
`agent/internal/verify/verify_kinds_test.go`. The rest of these steps are
judgement calls that no test enumerates. Work through all of them. The done
criterion is that every applicable line below has an edit or a stated reason it
doesn't apply.

## Contract and envelope (parity-tested)

- `server/app/models/models.py`: the `CommandKind` enum value.
- `server/alembic/versions/`: a migration with
  `ALTER TYPE commandkind ADD VALUE IF NOT EXISTS '<kind>'` (PostgreSQL only).
  Bump the head in `server/tests/test_migrations.py`.
- `server/app/core/command_envelope.py`: `SUPPORTED_COMMAND_KINDS`.
- `contracts/command-v2.schema.json` and `command-v3.schema.json`: the `kind` enum.
- `agent/internal/verify/verify.go`: the `canonicalCommandBytes` switch.

## Agent

- `agent/internal/executor/executor.go`: a `Kind…` constant.
- `agent/internal/service/runner.go`: a `case` in the command switch. An
  unmatched kind falls through to the script executor, which refuses it as
  `unsupported command kind`. The command verifies, then fails on the endpoint.
- `agent/internal/protocol/command.go`: the capability constant, advertised in
  `SupportedCapabilitiesWith`, with a test in `command_test.go`.
- The handler package: strict payload decoding (`DisallowUnknownFields`, no
  trailing values) and an injectable seam for anything that touches the OS.

## Server policy

- `server/app/api/management.py` `_COMMAND_CAPABILITIES`: the capability that
  gates dispatch.
- `server/app/core/script_authorization.py`: the role tier (typed operation
  for operators, or admin-only). Update the matrix in
  `server/tests/test_script_authorization_matrix.py`.
- `server/app/schemas/schemas.py` `CommandCreate.typed_operation_payload`:
  payload validation. Without it, the generic dispatcher accepts any payload.
- `dispatch_command`: refuse the kind there if only a dedicated endpoint may
  issue it, as with `agent_self_update` and `wake_on_lan`.
- Scheduling: `server/app/schemas/scheduled_tasks.py` and the refusal set in
  `server/app/core/scheduler.py`, when the kind needs live confirmation.
- Audit: each new `audit.record` action needs a schema in
  `server/app/core/redaction.py` `AUDIT_DETAIL_SCHEMAS`, a sample in
  `server/tests/test_redaction.py` `PRODUCER_DETAILS`, and a row in
  `docs/AUDIT-EVENTS.md`. The tests fail on any one missing.

## Public API and dashboard

- A new public route goes in `server/app/core/public_api.py` (mutating routes
  need an idempotency mechanism), with `API_REVISION` bumped. Regenerate with
  `server/.venv/Scripts/python.exe scripts/export_public_contracts.py` and add
  the row to `docs/PUBLIC-API.md`.
- `dashboard/src/lib/command-console-core.ts`, when operators can dispatch the
  kind from the command console.

## Docs

Per `docs/CONTRIBUTING.md`, "Security-sensitive changes":

- `docs/ARCHITECTURE.md`: the command-kind list.
- `docs/threat-model.md`: the new boundary and its residual risks.
- `docs/DEPLOYMENT-READINESS.md`: the rollout order for the migration revision.
- `agent/README.md`.
- A feature doc that uses the Implemented now / Planned / Not implemented
  wording.
