# NodeLink RMM — Agent

A single-binary endpoint agent written in Go with **no external dependencies**
(standard library only). It enrolls once, then checks in on a fixed cadence:
reporting telemetry, picking up commands, verifying each command's Ed25519
signature before running it, and reporting results.

Windows is the primary supported endpoint platform. Linux and macOS builds are
development artifacts for portability testing, not a supported cross-platform
RMM product. The supported Windows versions, editions, and architectures are
defined in [`docs/WINDOWS-SUPPORT-MATRIX.md`](../docs/WINDOWS-SUPPORT-MATRIX.md)
(machine-readable list: [`supported-targets.txt`](supported-targets.txt),
CI-enforced). The agent is not ready for production or regulated endpoints; see
[`docs/DEPLOYMENT-READINESS.md`](../docs/DEPLOYMENT-READINESS.md).

## Why Go / stdlib-only

- One static binary per platform, no runtime to install — drop it on a machine
  and run it.
- No third-party modules means a minimal supply-chain surface, which matters on
  endpoints in regulated environments.
- Cross-compiles to Windows, Linux, and macOS from one machine.

The one dependency is `golang.org/x/sys` — a deliberate exception to the
stdlib-only rule. It is maintained by the Go team and is the standard, correct
way to write a Windows service; it is only compiled into the Windows build
(behind build tags), so the Linux/macOS binaries remain pure stdlib.

## Build

```bash
cd agent
./build.sh 0.1.0          # produces bin/rmm-agent-{windows-amd64.exe,linux-amd64,darwin-arm64}
# or a single target:
GOOS=windows GOARCH=amd64 go build -ldflags "-X main.version=0.1.0" -o rmm-agent.exe ./cmd/agent
```

The version is compiled in with `-ldflags "-X main.version=..."`; a plain
`go build` leaves the `0.1.0-dev` fallback, which every endpoint would then
report as its running version. `build.sh` verifies its own stamp, and the
release workflow and the Windows installer refuse an unstamped binary outright
(issue #179). Check any binary with:

```bash
./rmm-agent version                 # prints the compiled-in version
./rmm-agent version -expect 0.1.4   # exits non-zero unless it matches exactly
```

## Configure & run

Preferred enrollment keeps the temporary token out of arguments and static
configuration:

```bash
# Populate AGENT_ENROLLMENT_TOKEN through a secret manager.
./rmm-agent enroll \
  --server "https://rmm.nodelink.example" \
  --token-env "AGENT_ENROLLMENT_TOKEN" \
  --non-interactive
./rmm-agent run -config config.json
```

`--token-file` requires mode `0600` on non-Windows platforms, `--token-stdin`
reads one line, and omitting those options opens a hidden interactive prompt.
The CLI never accepts a plaintext token argument. See
[`docs/agent-enrollment/agent-installation.md`](../docs/agent-enrollment/agent-installation.md).

The legacy configuration path remains supported:

```bash
cp config.example.json config.json
# set server_url and paste a one-time enrollment_token from the server
./rmm-agent -config config.json
```

- On first run the agent enrolls, receives its identity + the server's command
  **public key**, and writes `identity.json` next to the config — a versioned
  envelope whose payload is DPAPI-encrypted on Windows (mode 0600 plaintext
  with a declared `none` scheme elsewhere).
- On later runs it loads `identity.json` and skips enrollment; a pre-envelope
  plaintext identity is migrated in place on first load. The
  `enrollment_token` in a legacy config is used once and atomically removed
  after successful enrollment.
- `-once` runs a single check-in and exits (useful for testing / cron-style use).
- `run` is the default subcommand, so `./rmm-agent -config config.json` and
  `./rmm-agent run -config config.json` are equivalent.
- The running version is reported on every heartbeat, so an in-place upgrade
  refreshes what the dashboard shows on the next successful check-in — no
  re-enrollment and no inventory change needed.

### Optional TLS SPKI pinning

High-assurance deployments may add multiple `tls_spki_pins` to `config.json`:

```json
"tls_spki_pins": [
  "sha256/<base64 SHA-256 of current leaf SPKI>",
  "sha256/<base64 SHA-256 of next leaf SPKI>"
]
```

Pinning is off when the field is absent or empty. When enabled, `server_url`
must use HTTPS; the agent still requires the normal OS trust chain, certificate
validity, and hostname match, then additionally requires one SPKI pin. Pins
stay in `config.json`, so an existing agent picks up an overlap/recovery set on
restart without re-enrollment. Use current+next overlap and rehearse the
out-of-band stale-pin path in [`CERTIFICATE-PINNING.md`](../docs/CERTIFICATE-PINNING.md).

### Self-update channel

Signed, staged self-update is server-driven and always signed; `config.json`
only decides which published channel this endpoint will accept a release from:

```json
"update": { "channel": "stable" }
```

`stable` (the default when absent), `beta`, or `canary`. Anything else refuses to
start rather than being treated as "no channel" or a wildcard. The agent reports
the channel on enrollment and every heartbeat, and refuses a signed release for
any other channel locally — so moving a machine onto an early channel is a
deliberate endpoint-side decision the server cannot make for it. Self-update is
advertised only by Windows builds, because committing an update needs the managed
service restart. See [`AGENT-SELF-UPDATE.md`](../docs/AGENT-SELF-UPDATE.md).

On Windows the persisted identity is DPAPI-encrypted in user scope under the
account that enrolled (LocalSystem for the installed service) and its DACL is
restricted to SYSTEM and Administrators. Enrolling interactively as one user
and then running the service as another yields a clear unprotect error — the
recovery is to delete `identity.json` and re-enroll; there is no plaintext
fallback. The server can quarantine this agent (it keeps beating but executes
nothing) or revoke it (its token stops authenticating; the agent logs the
rejection and retries at capped backoff, keeping the identity on disk for
investigation). The local
`heartbeat_seconds` config field is also not currently applied after enrollment;
the saved server-provided interval is used.

If the server is unreachable, the agent does **not** crash or spin: the check-in
loop retries with exponential backoff + jitter (capped), so a down server just
means "keep trying quietly" until it comes back.

Agents advertising `power-operations-v1` accept only the signed typed
`reboot`, `shutdown`, and `cancel_power_action` contracts. Restart/shutdown
repeat maintenance-window and user-session checks immediately before invoking
Windows with a 30–3,600 second delay; cancellation uses the Windows abort path.
The command journal is persisted before the OS action and the bounded result is
retained across the disconnect/reboot. Non-Windows builds report unsupported.
See [`docs/POWER-OPERATIONS.md`](../docs/POWER-OPERATIONS.md).

Agents advertising `wake-on-lan-v1` can act as a **wake proxy**: the signed
`wake_on_lan` command carries only a bounded list of the target's MACs, and the
agent broadcasts one 102-byte magic packet per MAC to `255.255.255.255` and to
each up IPv4 interface's directed broadcast, on UDP ports 9 and 7. Its result
counts packets per interface and means "sent", never "woke". See
[`docs/WAKE-ON-LAN.md`](../docs/WAKE-ON-LAN.md).

## Running as a Windows service

### GUI install (recommended for endpoints)

For hands-on installs by non-technical users there is a graphical installer
(`NodeLinkAgentSetup-<version>.exe`, published with each release) that wraps
this binary: it prompts only for an enrollment token, writes `config.json` with
the production server URL, and registers + starts the service by calling the
CLI verbs below under the hood. See
[`installer/README.md`](../installer/README.md). The CLI path that follows
remains fully supported for self-hosted or custom-server deployments.

### CLI install

On Windows the same binary can install itself as an auto-starting service so it
survives reboots and crashes with nobody logged in. The service subcommands are
Windows-only (on Linux/macOS, run the agent in the foreground under
systemd/launchd instead).

```powershell
# From an elevated (Administrator) prompt, next to the binary:
rmm-agent.exe install -config config.json   # register + auto-start at boot, copy config beside the binary
rmm-agent.exe start                          # start it now
rmm-agent.exe stop                           # stop it
rmm-agent.exe uninstall                      # remove it (safe to run even if not installed)
```

- **install** registers the service `NodeLinkAgent` to start automatically at
  boot, copies the given config to `config.json` **next to the binary** (where
  the service reads it from), and configures Windows SCM auto-recovery to restart
  the service on crash with an escalating backoff (5s, 15s, then 60s; the failure
  counter resets after a day of stable running).
- **uninstall** stops (if running) and removes the service. It is idempotent —
  running it when the service isn't installed succeeds quietly.
- When running as a service there is no console, so the agent logs to a
  size-rotated file at `%ProgramData%\NodeLink\logs\rmm-agent.log`
  (10 MB per file, 5 rotations kept). In the foreground it still logs to stdout.
- On service stop the agent stops accepting new commands, lets an in-flight
  command finish (up to a grace period) or force-cancels it, persists the
  bounded outcome, and exits. Windows commands are created suspended inside a
  kill-on-close Job Object, so the direct process and every descendant are
  terminated on timeout, cancellation, agent exit, or normal parent exit.

## What it collects

Each heartbeat reports CPU %, memory %, disk % (system drive), uptime, and the
logged-in user. On Windows these come from CIM/WMI queries via PowerShell; on
Linux from `/proc` and `statfs`.

The heartbeat response can also carry revision-pinned monitoring checks. The
agent evaluates due CPU, memory, disk, Windows-service, and pending-reboot
checks and persists hysteresis/cadence state plus unsent results in
`monitoring_state.json`. Uploads use durable result IDs, so a lost response is
retried idempotently after restart. The server evaluates offline checks because
an unreachable endpoint cannot report its own state. See
[`docs/MONITORING.md`](../docs/MONITORING.md).

Complete hardware/software inventory and Windows security-state inventory are
not implemented. Although the API accepts an optional inventory object, this
agent currently sends `nil`; `collect_inventory` only executes the supplied
script.

## Command safety

Every command the agent receives carries an Ed25519 signature from the server.
The agent recomputes the canonical command bytes and verifies the signature
against the public key it got at enrollment. **A command that fails verification
is refused and never executed** — the agent reports a failure result instead.
The `command-v3` signature covers `envelope_version`, `schema_version`,
`command_id`, `agent_id`, `kind`, `payload`, canonical UTC `issued_at` and
`expires_at`, and a unique nonce. Canonical JSON is UTF-8 with sorted keys, no
whitespace, no HTML escaping, signed 64-bit integers, no floating point, a
16-level nesting limit, and a 64 KiB envelope limit. Both runtimes consume
`contracts/command-v3.schema.json`; v2 remains a compatibility format without
key IDs.

The agent advertises `command-v3` and v2 during enrollment and every heartbeat. It
rejects a server that selects another version and refuses commands with a
missing, unknown, malformed, expired, future-dated, or legacy version before
execution. This is a fail-closed rollout boundary; it does not silently fall
back to the old format.

Checks run after signature verification in the order signature → time window →
command-ID replay → nonce replay → execute. `seen_commands.json` is now a
protected command journal and result outbox, saved atomically beside
`identity.json` (DPAPI plus a SYSTEM+Administrators DACL on Windows; protection
`none` plus mode 0600 on development platforms). It records each transition
before its side effect: `reserved` before process start, `executing` before the
point of no safe retry, `result_pending` before upload, and `acknowledged` only
after the server accepts the result. A crash in `reserved` may be safely
re-delivered; a crash in `executing` produces an explicit unknown-outcome
failure without rerunning the command. Pending results survive outages and
restarts, and a replayed acknowledged command causes the exact retained result
to be re-reported idempotently without execution. Acknowledged entries are
pruned after signed expiry; pending results are never pruned before delivery.
For v3 the agent replaces its trusted public-key bundle on every
heartbeat, accepts only active/overlap key IDs supplied by the server, and
refuses unknown or retired keys. Operators rotate the server-side registry with
`scripts/rotate_command_key.py` (staged activation/overlap/retire, compromise,
and rollback — see `docs/KEY-ROTATION.md`); they must preserve the registry and audit records
when retiring or rolling back a key.

Supported command kinds include `powershell` (Windows / `pwsh` on Unix),
`shell` (`cmd.exe` / `/bin/sh`), `collect_inventory`, Windows Update scan and
install, and the Windows-only controlled remediation kinds `file_upload`,
`file_download`, `registry_read`, `registry_write`, `registry_delete`, and
`remediation_rollback`. The latter advertise `file-transfer-v1` and
`registry-operations-v1`, enforce fixed path/hive policies again at the
endpoint, and never fall back to a shell. See
[`docs/CONTROLLED-REMEDIATION.md`](../docs/CONTROLLED-REMEDIATION.md).

### Typed script parameters (dormant)

`executor.RenderParameterizedScript` and `executor.RedactParameterSecrets`
implement the endpoint half of the server's typed parameter contract (issue
\#48). **Nothing calls them with real values yet, and that is deliberate.** The
signed `command-v3` envelope has no parameter field, so wiring them in today
would mean putting plaintext secrets into `commands.payload` — which the server
never does. Issue \#49 must negotiate a parameter-aware dispatch schema first;
until then `RunContext` passes `nil` and behavior is byte-for-byte unchanged.

When a negotiated schema does supply values, the helpers guarantee:

- **Binding, not interpolation.** Values become generated variables prepended to
  the script — `$NL_PARAM_Key = '…'` for PowerShell, `NL_PARAM_Key='…'` plus
  `export` for shell. Caller-supplied source is never scanned or rewritten, so
  there is no placeholder-injection surface.
- **Native quoting.** Strings/choices/secrets become single-quoted literals with
  `'` → `''` (PowerShell) and `'` → `'"'"'` (shell). Booleans render as
  `$true`/`$false` on PowerShell; numbers render unquoted and finite-checked.
- **Fail-closed typing.** Keys must match `^[A-Za-z][A-Za-z0-9_]{0,63}$` and be
  unique ignoring case, at most 32 per command, with the JSON type matching the
  declared kind. Any violation returns an error and the command does not run.
- **Secret redaction.** Exact declared secret values are removed longest-first
  from both captured streams before the result is protected in the outbox, so a
  secret echoed by a script does not reach the durable result or the server.
  Redaction is exact-substring only: it cannot catch a secret the script
  transforms, encodes, or splits across the 256 KiB stream cap.

Cross-platform quoting, contract rejection, and redaction ordering are covered
by `internal/executor/parameters_test.go`, which runs on Linux and Windows. The
server-side counterpart is documented in
[`docs/SCRIPT-LIBRARY.md`](../docs/SCRIPT-LIBRARY.md).

Commands from one heartbeat are executed sequentially and stdout/stderr are
captured in memory up to 256 KiB per stream (384 KiB combined), then protected
in the durable outbox before upload. Every heartbeat advertises result-pending
command IDs without copying output into telemetry, and delivery is retried
until the server acknowledges the exact result. Bytes past a cap are counted
but never buffered; when the
combined cap binds, stderr is kept whole and stdout trimmed. Truncation is
UTF-8-safe and reported to the server as structured metadata alongside the
original byte totals. Output streaming, queue/admission limits, and a
policy-configured concurrency contract are not implemented.

## Layout

```
agent/
├── cmd/agent/main.go            # entry point: subcommand dispatch + foreground run
└── internal/
    ├── config/                  # config + persisted identity
    ├── client/                  # HTTP client for the server API
    ├── telemetry/               # metrics (per-OS build tags)
    ├── executor/                # command execution (per-OS build tags)
    ├── selfupdate/              # Signed staged self-update: artifact verification,
    │                            #   journal, atomic replace, health check, rollback
    ├── verify/                  # Ed25519 command signature verification
    └── service/                 # OS-independent runtime + Windows service (SCM,
                                 #   install/uninstall/start/stop, auto-recovery,
                                 #   file logging, backoff)
```

## Roadmap

- Per-agent concurrency limits, typed endpoint operations, and signed releases.
- Complete Windows inventory and the remaining typed endpoint operations.
- An interactive transport for lower-latency/streaming workflows while keeping
  heartbeat polling as a resilient fallback.
- Technician-to-end-user chat: a message-only chat window the agent surfaces on
  the endpoint so the machine's user can talk to the technician, carried over
  the interactive transport with endpoint-side accept/close and audited
  sessions — deliberately no command execution or remote control on that
  channel.
