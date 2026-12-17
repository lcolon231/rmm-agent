# NodeLink RMM — Threat Model & Security Design

This document describes the trust boundaries, the mechanisms protecting each, and
the known gaps to close before production use. It is deliberately honest about
what the Phase 1 scaffold does and does not yet do.

## Assets

1. **Endpoint control.** The ability to run commands on client machines is the
   crown jewel. An attacker who can dispatch commands owns every endpoint.
2. **Audit integrity.** For customers in regulated environments, the record of
   *what was done, when, by whom* must be trustworthy. A tamperable log is worse
   than no log because it invites false confidence.
3. **Telemetry / inventory.** Lower sensitivity, but leaks host and network
   detail useful to an attacker.

## Trust boundaries

```
   Operator ──(1)── Server ──(2)── Network ──(3)── Agent ──(4)── Endpoint OS
```

### (1) Operator → Server

**Status: IMPLEMENTED.** The management API is gated behind operator
authentication and role-based authorization:

- **AuthN.** `POST /auth/login` verifies an email + bcrypt-hashed password and
  returns a signed JWT. `get_current_operator` validates that token on every
  management request. Missing/invalid tokens return 401.
- **AuthZ.** Three roles (`readonly` < `operator` < `admin`). The management
  router requires `readonly` at minimum (nothing is anonymous); mutating routes
  require `operator`; operator management requires `admin`. Insufficient role
  returns 403. Arbitrary PowerShell/shell execution is additionally
  default-deny, including for admins, and requires an explicit global, site, or
  agent scope matching the target. Typed inventory is authorized separately.
- **Tenant isolation (issue #66).** On top of the global role, every operator is
  scoped to the clients they hold an `OperatorClientMembership` for; a *platform
  admin* is the only principal that crosses the tenant boundary. The boundary is
  default-deny and centralized in `app/core/tenant_scope.py`: tenant-scoped reads
  AND in a membership filter, and by-id detail/mutation/dispatch handlers assert
  visibility. A resource in another tenant (or a nonexistent one) returns **404**,
  never 403 — a foreign tenant cannot be used as an existence oracle. A cross-
  tenant command-dispatch attempt is additionally recorded as
  `tenant.access_denied`. Membership grant/revoke and the platform-admin flag are
  platform-admin-only, audited, and bump `token_generation`.
- **By-id enforcement point (issue #327, In progress).** By-id handlers are
  moving onto one request-scoped dependency, `app/api/tenant_access.py`, which
  loads the resource, applies the `tenant_scope` gate, and writes audit events
  with the resolved client as `organization_id` -- so a handler cannot forget
  the gate or the tenant attribution. A dangling parent (e.g. an agent whose
  site is gone) is a 404 for every principal, platform admin included. A
  route-table test fails CI when a route with a tenant-owned id in its path
  bypasses the dependency; routes not yet migrated sit on its reviewed
  allowlist, so the residual risk is confined to that list.
- **Public API tokens (issue #72).** An `nlk_` API token is an unattended
  bearer credential, so it can only ever narrow its owner. It is confined to one
  client, even for a platform-admin owner. Its global and client roles are
  capped at the token's ceilings. Step-up and MFA gates always refuse it. It is
  accepted only on the public routes in `app/core/public_api.py`; any other
  route returns an opaque 401. It is stored as SHA-256 and shown once. Minting
  requires a step-up-fresh interactive session, and a token cannot list,
  mint, or revoke tokens, so a leak cannot entrench itself. Expiry is mandatory
  (at most 90 days). Revoke, owner disable, and any `token_generation` bump end
  it on the next request. Per-token request budgets bound abuse
  (process-local). Every audit event produced through a token names it in the
  hashed `actor`. Alert email and webhook delivery history and retry are now
  tenant-scoped through the alert's agent; before this they were readable and
  retryable across tenants.
- **Accountability.** The acting operator's email is recorded as the `actor` on
  each `command.dispatched` audit event. Allowed and denied authorization
  decisions are also audited before signing/queueing without payload values.
- **Bulk evidence export (issue #79).** `GET /api/v1/evidence/bundles/export` requires
  global readonly access plus visibility of exactly one tenant. Foreign and
  missing tenants are the same 404. The response is bounded, content-addressed,
  and `no-store`; every download is audited. The server verifies the selected
  audit prefix, applicable anchor, and publication receipts before release.
  Other-tenant event metadata is excluded; only opaque `(seq, event_id,
  event_hash)` values from the global prefix cross the boundary so a tenant can
  reproduce the shared Merkle root. Command payloads and stdout/stderr are
  withheld because they can contain credentials or endpoint-user data.
- **Signed evidence packaging (issue #80).** The tagged PDF summarizes only the
  sanitized logical bundle. The deterministic ZIP uses fixed safe paths and
  stored entries with strict count/size bounds, and an evidence-domain Ed25519
  signature binds every member digest. Verification rejects traversal,
  symlinks, compression bombs, duplicate/unexpected paths, signature or receipt
  tamper, and a public key that differs from the separately trusted deployment
  key. A public key inside its own archive is never accepted as a trust anchor.
- **Immutable evidence retention and legal hold (issue #81).** An attacker who
  owns the NodeLink host or database could delete or substitute retained
  evidence, or edit the ledger to claim retention has elapsed. On the `s3`
  backend the bucket's Object Lock is the control that resists this: COMPLIANCE
  retention and legal hold are enforced by storage, every operation names the
  recorded object version, and a lock that was not applied is refused at store
  time. If the ledger says retention elapsed but storage disagrees, storage
  wins and the record is flagged `lock_drift`. The `filesystem` backend only
  *detects* tamper or absence; it resists deletion only on a WORM mount. Holds
  are authoritative in the database and fail safe: an outage can delay the
  storage hold but never loses the hold, and a release during an outage leaves
  the storage hold on. Hold and disposal reasons enter the audit chain only as
  digests. Storage credentials never leave the AWS client. Residual risk: a
  GOVERNANCE-mode bucket can be bypassed by a principal with
  `s3:BypassGovernanceRetention`, and replica loss is not detected by NodeLink.
- **Tenant-specific retention (issue #88).** Shortening retention destroys
  data, so the threat is a compromised or careless tenant administrator, or a
  cross-tenant caller, erasing history. The mitigations:
  - A change needs global `admin`, `client_admin` on that tenant, and a fresh
    step-up.
  - Another tenant's policy answers 404.
  - No override can go below a platform floor, and a floor that is raised later
    still wins at enforcement.
  - Audit events, anchors, and receipts are not configurable and are never
    pruned.
  - A tenant-wide legal hold suspends every purge for the tenant.
  - Live work is never selected: running commands, open or acknowledged alerts,
    and in-flight deliveries.
  - Every purge appends deletion proof: counts and a digest of the sorted
    affected keys, with no content.
  - A failed purge rolls back only that tenant and is audited.

  Residual risk:
  - A platform operator who controls the environment can lower floors or
    delete rows directly.
  - Deleted rows are recoverable only from backups.
  - Command rows deleted after the 30-day floor no longer show in server-side
    replay review. Agents refuse replays on their own nonce and expiry checks.
- **Bootstrap.** The first admin is created out-of-band via
  `scripts/create_admin.py` (the create-operator endpoint is admin-only, so it
  can't mint the first admin itself).
- **Lockout recovery.** There is deliberately no self-service password reset:
  no mail sender is trusted, and no reset-token flow exists to aim at an
  administrator's inbox. A forgotten password is repaired out-of-band by
  `scripts/reset_password.py`, which requires database access — the same trust
  level that mints the first admin, and one that already implies full control,
  so the script grants no authority an attacker would not already hold. It is
  not a quiet path: the reset bumps the token generation, closes every live
  session, refuses break-glass identities so their unusable password hash stays
  unusable, and is audited as `operator.password_reset`. Clearing a lost second
  factor is opt-in (`--clear-mfa`) because it demotes the account to
  password-only; that is the same residual authority as the admin MFA reset
  above, reached without a signed-in administrator.

Login hardening: unknown-email and wrong-password both return an identical 401,
and a dummy hash verification runs on unknown emails to avoid a timing
side-channel that would reveal which accounts exist.

Two hardening layers on top of that:

- **Token revocation.** JWTs are stateless, so individual tokens cannot be
  recalled — instead each operator row carries a `token_generation` counter,
  every JWT records the generation it was minted under, and validation rejects
  any mismatch. `POST /auth/revoke-tokens` (self) or
  `POST /auth/operators/{id}/revoke-tokens` (admin) bumps the counter,
  instantly invalidating all outstanding tokens for that operator. Both are
  audited (`operator.tokens_revoked`).
- **Login rate-limiting.** Failed logins are counted per (client IP, email) in
  a sliding window; once it fills, `/auth/login` answers 429 with Retry-After,
  even for the correct password. A successful login clears the pair's counter.
  Keying on the pair slows online brute force without letting an attacker lock
  a victim out from a different address. The counters are in-process — behind
  multiple workers the effective limit multiplies by the worker count; move
  them to a shared store before scaling out.

**Second-factor boundary (issue #67).** A password is no longer sufficient to
obtain a session for an operator who holds a registered authenticator. The
control that matters here is *phishing resistance*, and it rests on two values
the caller cannot forge: the browser-bound `origin` in `clientDataJSON`, checked
against an exact-match allow-list, and the authenticator-bound RP-ID hash,
checked against the scope recorded when the challenge was minted. An operator
lured to a look-alike domain cannot produce a signature this server accepts,
however willing they are.

- **The half-authenticated state is inert.** A correct password yields a token
  typed `mfa_pending`, accepted only by the MFA completion endpoints. Every
  other operator route resolves identity through `get_current_operator`, which
  refuses that type — one choke point rather than a per-route opt-in.
- **Replay is refused by the database, not the cryptography.** A signed
  assertion stays valid forever, so challenges are single-use rows bound to one
  operator and one purpose (registration / authentication / step-up), claimed by
  a conditional UPDATE and committed even when verification then fails. Purpose
  binding stops a registration challenge from completing a login, which would
  otherwise let the weakest ceremony set the bar for all three.
- **Session strength is a signed claim.** Tokens carry `amr` and a step-up
  timestamp decided by the server from a verified ceremony, so a client cannot
  assert a stronger authentication state than it reached. Changing another
  operator's role or status, revoking their sessions, resetting their MFA,
  granting or revoking tenant membership, toggling platform-admin, and
  reconfiguring the caller's own factors all require a recent WebAuthn
  assertion — the operations by which a stolen session would entrench itself.
- **Recovery is bounded on purpose.** Recovery codes are bcrypt-hashed,
  single-use, invalidated as a batch on regeneration, and never written to the
  audit chain in any form. A recovery session can enrol a replacement
  authenticator but can never satisfy step-up, so stolen printed codes do not
  confer the ability to lock the real owner out.
- **Failures are one message.** Unknown credential, bad signature, wrong origin,
  spent challenge, and regressed counter are indistinguishable to the caller;
  the coded reason goes only to the audit chain.
- **Residual risk.** Attestation is *not* verified — registration requests
  `attestation: "none"` — so authenticator make, model, and certification are
  unestablished and no hardware-provenance claim rests on this. The
  second-factor rate limiter is process-local, with the same multi-worker caveat
  as login. An administrator remains able to reset another operator's MFA to
  password-only; that path is admin-only, step-up gated, reason-bearing, and
  audited, but it is the intended residual authority. See [`MFA.md`](MFA.md).

**Dashboard telemetry read boundary.** The browser never receives the operator
bearer token; server-side dashboard code forwards it from an HTTP-only,
same-site cookie only after revalidating the operator. Endpoint inventory and
detail routes require at least the `readonly` role, and successful detail reads
are audited as `endpoint_detail.viewed`. The endpoint ID is an opaque lookup key,
not an authorization boundary: current roles are deployment-global and do not
provide tenant-scoped isolation. A readonly operator can therefore see host
identity, operational telemetry, and the latest logged-in username across the
deployment. The detail response excludes agent credentials, token hashes, and
raw inventory. History queries are constrained to 168 hours and 500 samples to
reduce accidental or abusive bulk extraction and resource use. Missing metrics
remain explicit so an absent value cannot be misread as a healthy zero.

**Alert mutation boundary.** Readonly operators may inspect alerts and their
scrubbed lifecycle history but cannot mutate them. Acknowledge, assign, comment,
and manual-resolve routes require `operator` or `admin`; the dashboard's server
handlers additionally reject cross-origin POSTs and never expose the operator
bearer token to client JavaScript. Every mutation locks the alert row, checks an
expected version, and deduplicates a bounded request ID before changing state.
Technician comments are limited to 2,000 characters and credential-shaped text
is scrubbed before append-only operational storage. The audit chain receives
only a digest and byte count for comments and assignee email, preventing
operator prose or addresses from entering tamper-evident audit detail.

**Script-library custody boundary.** Reusable source is sensitive endpoint-
control material even before execution. Readonly operators may inspect it,
operators may append drafts, and only admins may issue one final review or
terminal deprecation. Content is immutable and SHA-256-bound, mutations use
same-origin dashboard handlers, and source/free-form reasons never enter audit
detail or operational logs. Library roles do not grant the separate
default-deny execution scope. Remaining risks are privileged database-owner
tampering before external audit anchoring and a malicious approved script;
review is accountable evidence, not sandboxing or semantic safety analysis.
A scheduled task that cites a library version must carry that version's exact
bytes when it is created and whenever its payload changes, and the change is
audited as payload digests only (issue #383). Not yet closed (issue #382):
schedules stored before that check, and re-checking runnability when a
schedule fires and when a command is delivered.
See [`SCRIPT-LIBRARY.md`](SCRIPT-LIBRARY.md).

**Scheduled-task authorization (#384).** Threat: a schedule outlives the grant
that justified it, or is created or edited by someone without one, and keeps
running signed commands attributed to its creator. Controls: create and any
payload edit run the same role + explicit script-scope decision as an
interactive dispatch against the acting operator (refusals are 403 and
`command.authorization_denied`); every fire re-reads the creator and
re-evaluates their current role and scope per agent, refusing a missing or
disabled creator, and records `scheduled_task.authorization_refused` with no
payload. Residual risk: fire time does not re-check the creator's client
membership, and a schedule edited by a scoped operator still runs attributed
to its creator.

**Community package trust boundary (#74).** Third-party publishers are a new
principal: they hold Ed25519 signing keys an admin registered for one namespace.
Threats and controls: a *tampered package* fails the content digest or
signature check (refusal audited with digests only); a *forged or
cross-namespace signature* fails because a manifest may claim only the
namespace that owns its key, and key fingerprints are globally unique; a
*compromised key or publisher* is revoked, which blocks every version it signed
at the next dispatch or scheduled run, not just at install; *capability
escalation* in an update requires explicit moderator acknowledgement and exact
installer acceptance; *dependency/name confusion* is prevented by mandatory
`publisher/name` identity and by refusing any install that would shadow an
existing local library name; *moderator self-approval* is refused (the
submitter can never moderate). Runs citing community provenance must carry the
exact signed bytes and match the declared interpreter and platform. Residual
risks: a malicious publisher whose package is approved by a careless moderator
(capabilities are declarations, not a sandbox), two colluding admins, and
database-owner tampering before audit anchoring. See
[`COMMUNITY-PACKAGES.md`](COMMUNITY-PACKAGES.md).

### (2) Server ↔ Network (transport)

Agents connect **outbound only**. There is no inbound agent port to open at a
client site: the agent dials the server, never the reverse. The client accepts
both HTTP and HTTPS URLs today, so TLS is a deployment requirement rather than
an application-enforced invariant.

**Before production:** terminate TLS at the server (or a reverse proxy) with a
valid certificate — the supported pattern (Caddy in front of uvicorn bound to
localhost) is documented in `docs/DEPLOYMENT-TLS.md` with `deploy/Caddyfile`.
For high-assurance clients, optional `tls_spki_pins` adds leaf-SPKI SHA-256
matching after normal chain/hostname/time validation. Multiple pins provide
current+next overlap; mismatch fails closed. Stale/expired recovery requires a
valid certificate using a pinned key or out-of-band config change, never a TLS
verification bypass (`docs/CERTIFICATE-PINNING.md`).

### (3) Network → Agent (command authenticity)

This is the mechanism that lets the audit log mean something. Every command is
signed by the server's **Ed25519 private key**. The agent receives the matching
public key at enrollment and verifies the signature over a canonical encoding of
`{command_id, agent_id, kind, payload}` before executing anything. A command
that fails verification is refused and never run.

Consequences:

- A man-in-the-middle who breaks TLS still cannot forge a command without the
  signing key.
- A compromised *transport* cannot inject endpoint commands.
- The signature binds the command to a specific `agent_id`, so a valid command
  for one endpoint cannot be replayed against another.

**Replay within the same agent — now mitigated.** A captured, still-valid
command could in principle be re-presented to the same agent. The agent now
defends against this on two fronts:

- **Signed time window.** `command-v3` binds canonical `issued_at` and
  `expires_at` into the signature. The agent rejects malformed, expired,
  overlong, or implausibly future-dated windows.
- **Replay journal and result outbox.** The agent atomically persists command
  IDs, signed nonces, lifecycle state, and bounded pending results in
  `seen_commands.json`. Windows protects the file with DPAPI and a restricted
  DACL; other platforms use mode 0600. `reserved` is recorded before process
  start and may be safely released after a crash; `executing` is never replayed
  and recovers as an explicit unknown outcome; results are persisted before
  upload and retained until an idempotent server acknowledgement. A duplicate
  command ID re-reports the exact retained result without execution, while a
  duplicate nonce is reported as a refusal.

Refusal order in the agent is signature → time window → command-ID replay →
nonce replay → execute.

**Version downgrade — mitigated.** The signed `command-v3` bytes include
`envelope_version`. Agents advertise versions during enrollment and heartbeat;
the server withholds dispatch until `command-v3` is reported. Missing, unknown,
and legacy versions fail closed before signature verification. Python and Go
consume the same positive and negative vectors. Existing queued commands are
expired during migration because their legacy signatures do not cover the v2
contract.

**Key lifecycle.** Command-v3 binds a signing-key ID and the agent only trusts
the active/overlap public-key bundle delivered by the server. Rotation is an
operator-run workflow (`scripts/rotate_command_key.py`, `docs/KEY-ROTATION.md`):
a new key is staged as `overlap` so the fleet learns its public key before it
signs, promoted to `active` while the outgoing key steps down to `overlap` so
its in-flight commands still verify, and `retired` only once nothing it signed
is still in flight. Compromise skips the waits (generate + activate + retire
immediately, deliberately refusing the compromised key's in-flight commands),
and rollback re-activates the previous key while it remains `overlap`. Every
mutation is written atomically and appended to a rotation journal, and the full
lifecycle is rehearsed in tests.

### (4) Agent → Endpoint OS

The agent runs commands with the privileges of its own process. It can now be
installed as a Windows service (Gate 2), which by default runs as `LocalSystem` —
high privilege — so anyone who can dispatch a verified command has effective
admin on the endpoint, which is why boundary (1) matters so much. Running under a
least-privilege service account is still future work.

The server reduces this exposure by separating typed operations from arbitrary
scripts. Roles alone cannot dispatch `powershell` or `shell`; an admin must
grant the operator one matching global, site, or agent scope with a reason. The
typed operations `collect_inventory` and `scan_updates` (issue #51) are
read-only, bounded, and need only the operator role — `scan_updates` runs a
Windows Update *scan*, never an installation, and its normalized result is
bounded and carries no secrets. An agent that does not recognize a command kind
rejects it at signature/kind validation, so introducing a new typed operation is
fail-closed for a mixed-version fleet.
Scope changes and every allowed/denied authorization decision are audited, and
denial occurs before command construction, signing, or queueing. This is not a
replacement for approval workflows, expiring grants, or a least-privilege agent
service identity.

Issue #59 adds a narrower privileged-remediation boundary. File and registry
operations require `admin` (not merely the typed-operation operator role), an
active trusted agent, and advertised `file-transfer-v1` or
`registry-operations-v1` capability. The server validates fixed managed roots,
hives, views, types, byte bounds, digests, and explicit deletion before signing;
the agent repeats those checks and additionally rejects reparse points and
device/UNC/alternate-stream paths. Mutations capture endpoint-local rollback
state, and file replacement is atomic. Paths and file/registry contents are
excluded from permanent audit detail. Residual risks remain: LocalSystem can
still alter the allowed resources, downloaded content and authorized command
detail are sensitive, local rollback journals can be destroyed by an endpoint
administrator, and policy checks cannot make a vendor payload trustworthy.
Package provenance/signature policy, two-person approval, least-privilege
service identity, and remote immutable rollback custody remain future work.

Issue #60 adds a distinct disruptive power boundary. Restart, shutdown, and
cancellation require `admin` plus `power-operations-v1`; restart/shutdown also
require a current matching maintenance window, mandatory reason, bounded delay,
and explicit signed user-session policy. The endpoint rechecks no-user-session
claims and window end before invoking Windows, and a minimum delay permits
durable result storage before disconnect. Cancellation is maintenance-window
exempt because it removes disruption and is idempotent when nothing is pending.
Residual risks remain: a compromised administrator can attest false consent,
an already-compromised endpoint can falsify local user state/results, and
Windows may power off before result upload (the local outbox recovers after
boot). Two-person approval and independent endpoint-user confirmation remain
future defenses. See [`POWER-OPERATIONS.md`](POWER-OPERATIONS.md).

Issue #369 lets an operator wake an offline endpoint. A wake proxy is another
online, `active` endpoint in the same site, advertising `wake-on-lan-v1`, and
it broadcasts Wake-on-LAN magic packets on its own LAN. The boundary is kept
narrow:

- The `wake_on_lan` command is an ordinary signed envelope with expiry and
  nonce. Its strict payload is a list of 1-16 six-octet MACs, and unknown
  fields are refused. The agent builds only the fixed 102-byte magic packet
  and sends it to the limited broadcast and each interface's directed
  broadcast, on UDP ports 9 and 7. A signed command therefore cannot turn the
  proxy into a general packet sender.
- The generic dispatcher refuses the kind. Only the wake endpoint issues it,
  with MACs taken from the target's own inventory. Proxies come from the
  target's site, so they come from the same client.
- Proxy results mean "sent". Only the target's own accepted heartbeat marks a
  wake `succeeded`.

Residual risks:

- An operator can power on any endpoint they could already manage. That
  includes a quarantined one, which by design still receives no commands.
- Directed broadcasts can reach other hosts on the proxy's subnet. Those hosts
  receive only a magic packet for MACs from the target's inventory.
- A compromised proxy can lie about what it sent, but it never learns more
  than the target's MACs.

Tenants that need dual control can put `wake_on_lan` behind an approval
policy. See [`WAKE-ON-LAN.md`](WAKE-ON-LAN.md).

Issue #65 adds a justified emergency override to the two-person approval
boundary (issue #64). It deliberately re-admits a single-person decision, so
the trust change is stated plainly: a tenant or platform administrator whose
account is compromised, and who holds a second factor the attacker also
controls, can run one governed command on an opted-in policy without a second
approver. The defenses are visibility and bounds rather than a second opinion:
per-policy opt-in (default off), the activator must already be authorized for
the command, step-up, a payload-bound single-use record that expires within an
hour, immediate email to the alert recipients with the outcome recorded, and a
mandatory review by someone else. Residual risks: an attacker who also controls
the alert mailbox delays discovery; an administrator can lie in the
justification. Neither is hidden -- both leave a reviewable row and an audit
trail. See [`EMERGENCY-OVERRIDES.md`](EMERGENCY-OVERRIDES.md).

Issue #58 adds a bounded event log read boundary. `query_event_log` requires
`admin` plus `event-log-query-v1` and is restricted to a fixed channel allowlist
with a standard tier and an elevated tier (`Security`, Defender) that a query
must explicitly acknowledge and which is separately audited. Every query records
its minimum-necessary scope (channel, tier, time window, event cap, filter
presence) without event contents. The dominant risk is PHI exposure through
event message bodies; v1 mitigates this structurally by returning metadata only
— the agent parses the `<System>` element and never the rendered message,
`<EventData>`, or `<UserData>` — because regex redaction of unpredictable free
text is not a defensible PHI control. Residual risks: structured metadata
(account names, file paths) can be indirectly identifying, and a compromised
endpoint can falsify results. Message-body retrieval is deferred behind opt-in
attestation, short retention, and legal/BAA review. See
[`EVENT-LOG-ACCESS.md`](EVENT-LOG-ACCESS.md).

Issue #57 adds a Windows service and process management boundary. `list_services`
and `list_processes` are operator-level, read-only discovery operations; `control_service`
and `terminate_process` require `admin` plus `service-process-v1`. Service control
and process termination require explicit UI confirmation and a 10–512 printable-byte
reason. Both server and agent enforce identical protected target denylists (agent's
own service/process, security stack, critical Windows OS services/processes, PIDs 0 and 4).
`terminate_process` additionally supports optional expected image name validation to prevent
accidental termination if a PID was recycled. Operational reasons are stored only as SHA-256
digests in audit events. See [`SERVICE-PROCESS-MANAGEMENT.md`](SERVICE-PROCESS-MANAGEMENT.md).

Issue #52 adds a patch approval boundary in front of `install_updates`. A scoped,
versioned policy (most-specific wins) approves, denies, or defers updates by
classification, severity, or KB; the server evaluates the selection against the
endpoint's scanned inventory before signing, narrowing `install_all` to the
approved subset and refusing an explicit denied/deferred selection. The default
action is deny (fail closed), and an optional maintenance-window requirement
prevents out-of-window patching. The gate is server-side and opt-in, so it does
not weaken any existing trust boundary; residual risks are that policies act on
self-reported scan inventory (a compromised endpoint could misreport what is
missing) and that a stale scan can misgate a selection — operators re-scan before
installing, and every decision is audited via `patch_install.gated`. See
[`PATCH-APPROVAL.md`](PATCH-APPROVAL.md).

Issue #53 adds a post-install reboot boundary. A reboot is only injected as
signed evidence when the approval gate allows the install and the agent
advertises `patch-reboot-v1`; the default policy is `never`, and consent wins —
even a `forced` reboot defers while a signed-in user is present unless the policy
explicitly clears `requires_no_user`. The reboot reuses the power-operation
mechanism, so it inherits the signed-window binding and the durable
result-before-restart guarantee (a reboot mid-install is reported as an unknown
outcome, never re-run). Scheduled installs are gated identically, closing the
prior gap where the scheduler dispatched commands without the approval/window
gate. Residual risk: reboot consent relies on the endpoint's self-reported
user-session evidence, the same trust assumption as power operations.

Issue #231 makes the `reboot_pending` check report which Windows reboot-required
registry source is set rather than whether any is, which widens what one check
tells the server about an endpoint. The boundary it defends is the
`PendingFileRenameOperations` value: it lists file paths that routinely contain
user names (`C:\Users\<name>\...`) and installer temp paths that disclose
internal software, and `CheckResult.detail` is the alert payload operators and
integrations read and is meant to stay safe to forward to alert email and
third-party webhooks. The paths are therefore never collected: the agent counts
the entries on the endpoint and reports only `pending_file_rename_count`, and no
probe code path returns a path. `redaction.py` is deliberately not the control
here — it is pattern-based and could not reliably strip a user name from an
arbitrary path, so routing paths through it would be a false guarantee rather
than a fix. The count is best-effort and reports unknown rather than zero when
the value cannot be read, so an absent count is never mistaken for "no renames
queued". Residual risk: the categorical cause is derived from the endpoint's
self-reported registry state, the same trust assumption as every other agent
sample; it is triage information and gates no authorization or dispatch
decision.

Issue #55 adds a package-management boundary. Discovery (`scan_packages`) is
read-only and operator-level; install/upgrade (`install_packages`) is
administrator-only and installs an explicit, bounded set of package ids — never a
script. Winget is the default and needs no configuration. Chocolatey introduces a
third-party-source trust boundary and is contained two ways: it is opt-in per
endpoint (the agent advertises `chocolatey-provider-v1` only when the operator
enabled it, so the server fails closed for every other endpoint), and a
Chocolatey install must carry signed `source`, `source_digest`, and `signer`
evidence that the server records (`package_install.gated`, storing only counts
and the source digest) and the agent re-validates at the endpoint, optionally
against a config source allowlist. Both kinds require `package-management-v1`, so
a mixed-version fleet fails closed. Residual risks: the provider CLIs
(`winget.exe`/`choco.exe`) and their configured sources are trusted to resolve
and verify package contents — NodeLink does not itself hash-verify the installed
bytes — and a compromised endpoint can misreport discovery results, the same
self-report assumption as inventory. See [`PACKAGE-MANAGEMENT.md`](PACKAGE-MANAGEMENT.md).

Issue #56 adds a software-deployment boundary. `deploy_software` downloads an
MSI/EXE from an operator-supplied HTTPS source and runs it — arbitrary vendor
code on the endpoint, so it is administrator-only and capability-gated
(`software-deployment-v1`). Unlike the package providers, integrity here does not
rely on a third-party CLI: the source URL must be HTTPS, the downloader refuses a
redirect that leaves HTTPS, and a **mandatory SHA-256** of the exact bytes is
verified after download — a mismatch fails closed before the installer runs. An
optional pinned Authenticode `signer_thumbprint` adds signer verification. The
download is bounded (≤1 GiB temp file, always removed) so a hostile source cannot
exhaust disk, and the run is bounded by a signed timeout. Arguments are printable
argv tokens passed without a shell, so there is no quoting/injection surface.
Audit stores only the artifact digest, the source `url_sha256` (never the URL
prose), and the dispatch bounds. Residual risks: the operator is trusted to
supply a correct digest for the intended artifact (a wrong-but-consistent
digest/URL pair deploys whatever the operator pointed at), an EXE installer's own
behavior and any network it performs are outside NodeLink's control, and a
compromised endpoint can misreport the result. Reboot reuses the #53 mechanism
and its self-reported user-session assumption. See
[`SOFTWARE-DEPLOYMENT.md`](SOFTWARE-DEPLOYMENT.md).

Issue #63 adds the agent self-update boundary, which is the broadest one in the
product: it replaces the code that enforces every other boundary. Two signatures
guard it. The instruction and all release metadata — version, channel, platform,
artifact URL, artifact digest and size, and the anti-rollback floor — ride the
ordinary Ed25519-signed `command-v3` envelope, so the agent verifies them under a
pinned key ID before the feature is entered; there is no weaker update-specific
path. Publication additionally produces an immutable signed manifest under a
domain-separated context (`nodelink-agent-update-manifest:v1:`), which prevents a
manifest signature from ever being replayed as a command signature or the
reverse, and gives an auditor a durable record to re-verify. Artifact integrity
is a **mandatory** SHA-256 plus an exact byte count, with an optional pinned
Authenticode signer layered on top, never instead. Anti-rollback is enforced
independently at both ends with parsers that must agree: an equal target is a
no-op, an older target or one below the release's floor is refused, so a replayed
or withdrawn build cannot be reintroduced through the update path. The only way
back to an older build is the explicit rollback command, which restores a binary
the endpoint itself retained and digested and refuses a backup whose digest no
longer matches — never a downloaded downgrade. `agent_self_update` is refused on
the generic dispatch endpoint so every update is attributable to a published
release and countable by that release's canary halt rule. Availability is
protected by the endpoint journal: the record is written before every action it
authorizes, so an interrupted download, a crash between staging and the swap, a
failed restart, or a build that never becomes healthy all resolve to the new
build or the retained previous build, never to no agent. Residual risks: the
operator is trusted to publish a digest for the artifact they intended (a
consistent wrong digest/URL pair ships whatever they pointed at); a compromised
endpoint can misreport its outcome, so the canary halt sees what endpoints
report, not ground truth; the health check proves a working check-in, not
functional correctness of the new build; an endpoint too broken to check in
cannot be reached by self-update at all and needs the installer path; and the
signing key is a single point of compromise shared with command signing —
compromise means fleet-wide code execution, which is why key custody and rotation
([`KEY-ROTATION.md`](KEY-ROTATION.md)) are load-bearing here. See
[`AGENT-SELF-UPDATE.md`](AGENT-SELF-UPDATE.md).

Typed script parameters reduce injection and disclosure risk but do not make an
approved script intrinsically safe. Definitions are immutable with the reviewed
source. Values are validated without coercion, then the whole resolved document
is AES-256-GCM encrypted with version/set IDs as authenticated context; the
idempotency fingerprint is keyed so low-entropy secrets cannot be tested from a
plain database digest. Secret defaults are forbidden, browser/audit responses
contain key names only, and missing keys/configuration fail closed. Shell values
are bound to generated variables with interpreter-specific literal quoting,
never substituted into source. Exact secret values are redacted from future
captured output, but scripts can transform/encode a secret, so operators must
still treat execution output as sensitive. Parameter-aware dispatch remains
inactive until #49 defines a negotiated transport that avoids plaintext secret
storage in `commands.payload`.

Each Windows command is created suspended, assigned to its own kill-on-close
Job Object, then resumed. Timeout, SCM stop, agent termination, and ordinary
shell exit kill the entire descendant tree, preventing a script from escaping
limits by starting deferred background work. The bounded result is durably
recorded before network reporting; server conflict checks prevent a retry from
rewriting the original outcome.

- Agent identity is a long-lived bearer token issued at enrollment. The server
  stores only its SHA-256 hash. On the endpoint the token lives in
  `identity.json` inside a versioned envelope: DPAPI-encrypted (user scope,
  under the enrolling account — LocalSystem for the installed service) with a
  protected SYSTEM+Administrators-only DACL on Windows; protection `none` with
  mode 0600 elsewhere. Legacy plaintext files are migrated atomically on first
  load, and protection failures refuse to run rather than fall back to
  plaintext. Server-side, operators can quarantine (reversible, operator role)
  or revoke (terminal, admin role) an agent; revoked tokens fail
  authentication with the same response as unknown tokens.
- Enrollment tokens are one-time (configurable `max_uses`), can expire, and can
  be revoked. They are shown in plaintext only once, at creation.

### (5) Operator → Agent (interactive shell, issue #61)

The interactive shell (`docs/SHELL-SESSIONS.md`) introduces a new live
operator→agent channel and therefore a new trust boundary. Because a shell is at
least as powerful as arbitrary script execution, it inherits boundary (4)'s
concern: anyone who can open one has effective admin on the endpoint. The
fail-closed controls apply in this order at open time: the operator
must hold role ≥ `operator` **and** the explicit arbitrary-script scope; the agent
must be `trust_state == active`; the agent must advertise the `shell-session-v2`
capability (an agent that does not is refused as unsupported, not silently
degraded); and at most one live session is admitted per agent. Every refusal is
audited (`shell_session.denied`) before the response, so denials are as
accountable as grants.

The session is bounded by design: a server-authoritative idle deadline and
absolute lifetime cap (a stalled agent or operator cannot hold the channel open),
and a per-session output-byte cap enforced fail-closed. Streamed input and output
are classified sensitive exactly like command output — they are never written to
an audit detail, a log line, or an error message; only lifecycle metadata is
recorded. The transport is capability-negotiated and additive, so a mixed-version
fleet stays safe: older agents simply never offer the v2 capability and the
feature remains unavailable for them. The relay enforces exact sequences,
idempotent identical retries, acknowledgement bounds, frame/window/output caps,
and owner-bound access. An active session fails closed if volatile relay state is
lost during server restart.

### (6) Operator → MeshCentral remote desktop (issue #62)

MeshCentral is an **external, separate trust boundary** with its own agent,
permissions, updates, sessions, and logs (`docs/MESHCENTRAL-INTEGRATION.md`).
NodeLink does not proxy the desktop stream and does not extend its command
signature or audit chain over MeshCentral's in-session activity. NodeLink's
boundary is only the **launch**: it identity-maps an agent to a MeshCentral node,
authorizes the launch (operator role **and** explicit arbitrary-script scope,
same bar as the interactive shell; admin is not a bypass), and audits the
decision (`meshcentral.launch_*`, `meshcentral.session_*`). Because MeshCentral
runs a separate agent NodeLink does not control, availability is not gated on a
NodeLink-agent capability but on three server-side facts, all fail-closed: the
provider is `enabled`, a non-stale `active` identity mapping exists, and
authorization holds. The provider is disabled by default; a disabled provider,
an unauthorized operator, an untrusted agent, a missing/stale/conflicting
mapping, and an unavailable MeshCentral all refuse (a launch never silently
degrades). Mitigations that limit blast radius: the minted access is
single-device, desktop-scoped, and TTL-bounded (`MESHCENTRAL_LOGIN_TTL_SECONDS`);
the login URL is returned once and never persisted, never logged, and never
entered into the audit chain; and the MeshCentral admin credential is
environment-only. NodeLink cannot force-terminate a live MeshCentral session, so
`close` is a NodeLink-side record plus a best-effort revoke — MeshCentral's own
session limits and logs remain authoritative. Residual risk: any account with
this launch authorization can obtain interactive desktop control of a mapped
endpoint, and MeshCentral's own compromise or misconfiguration is outside
NodeLink's audit guarantees.

### (7) Regional relay → Server, and relay → Agent (issue #87)

A relay is a regional HTTPS ingress that forwards agent requests. It is
authenticated but **not trusted for content** (`docs/RELAYS.md`). Threats and
mitigations:

- **Forged or replayed forwards.** Every forward is signed by a registered
  relay Ed25519 key over method, path, body hash, timestamp, queued-at, and
  nonce. Unknown, retired, revoked, and expired keys, a bad signature, clock
  skew, a request held past `RELAY_MAX_FORWARD_AGE_SECONDS`, an oversize body,
  and a reused (relay, nonce) are refused before any handler runs. The replay
  receipt is committed first and is unique in the database, so concurrent
  replays accept exactly once.
- **Relay rewriting agent trust.** A relay terminates TLS and could alter
  heartbeat responses. Command keys and routes therefore travel only in a
  routing manifest signed by every keyring key and verified by the agent
  against keys it already trusts (agent-bound, expiring, rollback-protected).
  Unsigned key bundles on relayed beats are ignored, and chat-launch URLs on
  relayed beats are dropped. Commands stay end-to-end signed.
- **Residency bypass.** A strict tenant's traffic through another region's
  relay is refused (`relay_region_mismatch`). A relay-capable agent going
  direct is refused (`residency_route_required`). The path an agent used is
  recorded from what the server verified (`agent.route_changed`).
- **Audit flooding.** Unauthenticated relay noise is metric-only. Refusals by a
  registered relay are audited at most once per relay and reason per minute,
  with a suppressed count.

Residual risk:

- A relay sees agent bearer credentials in transit, like any TLS terminator,
  so relay registration and key changes require platform admin plus step-up.
- A compromised relay can alter unsigned heartbeat fields (monitoring
  assignments, inventory requests) for agents that route through it. It can
  delay traffic up to the forward-age bound.
- Residency is ingress-only.
- The deployable relay service is not built yet.

## Audit log: tamper-evidence

Every meaningful action appends an `AuditEvent` to a **hash chain**: each event
stores `prev_hash` (the previous event's hash) and `event_hash` (the SHA-256 of
this event's canonical content, including `prev_hash`). Because each event
commits to its predecessor, altering or deleting any event breaks the chain from
that point forward.

`GET /api/v1/audit/verify` walks the chain and returns the first broken event, if
any. This is demonstrated by a test that mutates one field of one row and
confirms detection.

### Detail redaction: no secret enters the chain (issue #115)

The audit chain is durable and externally published, so a secret written into
an event's `detail` would be *permanently* preserved and hard to expunge.
`audit.record` therefore runs every event's `detail` through one central,
deterministic boundary (`app/core/redaction.py`) **before** a sequence is
allocated or the value is hashed and stored. Each action has an exact field
schema. Unknown actions, field drift, malformed/nested objects, non-canonical
numbers, and oversized values fail closed. PEM/JWT/credential-labelled values
are redacted, while arbitrary operator/agent prose is stored only as SHA-256
plus byte count.

Registered public evidence—Merkle roots, event hashes, replay nonces, target
IDs, policy decisions, timestamps, and counts—remains readable because
accountability and independent verification depend on it. The stored safe form
is the only representation ever hashed, so chain and anchor verification remain
reproducible. The reviewed producer inventory and exact stored fields are in
[`AUDIT-EVENTS.md`](AUDIT-EVENTS.md); the cross-surface credential review is in
[`REDACTION-AUDIT.md`](REDACTION-AUDIT.md).

### External verifiability: Merkle anchoring

The local hash chain proves internal consistency but not *when* an event
existed — a sufficiently privileged attacker could rebuild the entire chain
consistently and the chain check alone would pass. The anchoring layer closes
this:

- `POST /api/v1/audit/anchors` (operator+) computes a **Merkle root** over the
  `event_hash` values of every event in the chain (in ascending `seq` order;
  the legacy prefix's `seq` was frozen from the historical `(ts, id)` order by
  migration 0007) and stores it as an `AuditAnchor` covering that prefix. The
  act of anchoring is itself audited (`audit.anchored`).
- `GET /api/v1/audit/anchors/{id}/verify` recomputes the root over the covered
  prefix and compares — any alteration, removal, or reordering of covered
  events is detected, **including a fully consistent chain rebuild** (this is
  demonstrated by a test that rebuilds the chain and shows the chain check
  passing while the anchor check fails).
- The Merkle construction is documented in `app/core/anchor.py` so an external
  verifier can reimplement it: leaves are hex-decoded `event_hash` values;
  levels pair left-to-right with SHA-256(left‖right); an unpaired node is
  carried up unchanged; a single leaf is its own root.

**The root must leave the building.** An anchor row in the same database
proves nothing against an attacker who owns that database — they can rebuild
anchors too. A scheduled publisher (`app/core/anchor_publish.py`, issue #76)
carries each anchor's Merkle root to an external immutable destination and
records a tamper-evident receipt. Two backends ship: an S3-compatible bucket
with Object Lock (COMPLIANCE mode — un-deletable until its retention date, even
by the account root) and an append-only filesystem/WORM directory. Publication
is idempotent (content-addressed keys), retried on outage, and lag past a
threshold alerts. Credentials never enter a receipt. A standalone verifier
(`scripts/verify_anchor_receipt.py`) recomputes the root from read-only event
hashes and the artifact downloaded from the destination, so history can be
validated without trusting — or writing to — the NodeLink database. Publication
is opt-in (the operator chooses and operates the destination) and logs a loud
warning in production when unconfigured. See `docs/AUDIT-ANCHORING.md`.

## Summary of gaps to close before production

| # | Gap | Severity | Status |
|---|-----|----------|--------|
| 1 | Management API unauthenticated | Critical | **Closed** — operator authN + role-based authZ |
| 2 | No token revocation / login rate-limit | Medium | **Closed** — per-operator `token_generation` bump revokes all outstanding JWTs (self + admin endpoints, audited); sliding-window 429 throttle on `/auth/login` per (IP, email). Limiter is per-process — use a shared store when running multiple workers |
| 3 | Command expiry/version/nonce are not signed | Critical | **Closed** — `command-v3` binds schema version, issued-at, expiry, nonce, and signing-key ID with shared Go/Python verification; staged key rotation/compromise/rollback are operator-run and rehearsed (`scripts/rotate_command_key.py`, `docs/KEY-ROTATION.md`) |
| 4 | TLS not enforced by scaffold | High | **Mostly closed** — ENVIRONMENT=production fails startup on unsafe config; proxy trust is explicit; deployment path is documented; optional agent SPKI pinning retains normal PKI, supports overlap, and fails closed (`docs/CERTIFICATE-PINNING.md`). Certificate lifecycle monitoring and deployment evidence remain |
| 5 | Audit chain not externally anchored | Medium | **Mostly closed** — a scheduled publisher writes each anchor's Merkle root to an external immutable destination (S3 Object Lock or a WORM filesystem) with tamper-evident receipts, idempotent retry, lag alerting, and a clean-room verifier. Publication is opt-in (loud when unconfigured); the operator still chooses and operates the destination |
| 6 | Agent runs commands at its own privilege | By design | Partial — installable service (Gate 2) runs as `LocalSystem`; least-privilege service account still open |
| 7 | Agent was foreground-only (no unattended operation) | High | **Closed (Gate 2)** — installable Windows service: auto-start at boot, SCM crash-recovery, rotated file logging, and a network-resilient check-in loop (backoff + jitter) |
| 8 | No agent revocation/quarantine or DPAPI credential protection | Critical | **Mostly closed** — explicit active/quarantined/revoked trust states with reasoned, audited operator transitions; revoked credentials fail auth without an oracle and outstanding work is expired; quarantined agents get bare acks only; identity is DPAPI-protected with a restricted DACL on Windows (envelope-versioned, atomic plaintext migration, no plaintext fallback). Windows service/installer lifecycle automation for these paths remains with issue #23 |
| 9 | Command stdout/stderr and queue policy are unbounded | High | **Closed** — stdout/stderr are capped (256 KiB each, 384 KiB combined, excess counted not buffered) with deterministic UTF-8-safe truncation recorded in command and audit data; dispatch payloads are capped at 64 KiB; per-agent outstanding-command admission (configurable, refuses at dispatch) and a per-heartbeat FIFO batch cap bound queue depth, with the agent executing one command at a time |
| 10 | Audit ordering is not monotonic and anchors remain local | High | **Closed** — every event carries a unique monotonic seq assigned under a serialized append (advisory lock + unique constraint) and bound into its hash; verification/anchoring walk seq order and detect gaps/reorders; anchors are published to external immutable storage with receipts and clean-room verification (`docs/AUDIT-ANCHORING.md`) |
| 11 | No production migrations, automated restore, or rollback rehearsal | High | **Mostly closed** — Alembic startup guard; encrypted backup/isolated restore; and a fail-closed planner requiring rollout pause, named compatible components/schema, matching backup, and explicit data-loss approval. PostgreSQL CI rehearses N→bad N+1→N and verifies operators, agents, commands, audit chain, and anchors (`docs/ROLLBACK.md`). Production schedule evidence and a timed operator drill remain |
| 12 | Windows artifacts are unsigned and release evidence lacks SBOM/provenance | High | Partial — releases publish an SPDX SBOM (Go + Python), signed SLSA build-provenance attestations, and checksums for every artifact; Authenticode signing remains open (needs a paid certificate) |
| 13 | Client/site records are not authorization tenants | High | **Closed** — `Client` is the authorization tenant; default-deny operator memberships, per-client roles, platform-admin bypass, 404 anti-oracle behavior, scoped queries, and isolation tests landed in issue #66 |
| 14 | Operator authentication is single-factor | High | **Mostly closed (issue #67)** — phishing-resistant WebAuthn second factor with single-use purpose-bound challenges, signed `amr`/step-up session claims gating operator-management and factor reconfiguration, bcrypt-hashed single-use recovery codes that never satisfy step-up, and an admin-only step-up-gated reset for device loss. Enforcement stages `off`/`optional`/`required` with configuration-only rollback. Attestation is not verified, so authenticator provenance is unestablished; the second-factor rate limiter is process-local (`docs/MFA.md`) |
| 15 | Operator sessions are opaque and revocable only in bulk | Medium | **Closed (issue #69)** — sessions are server-side rows bound to a signed `sid`; inventory shows device context, revocation is individual and takes effect on the next request, and absolute/idle ceilings are enforced on read. Break-glass supplies audited, reviewed, time-bounded emergency access that cannot provision more of itself. Activation rate limiting is process-local (`docs/ADMIN-SESSIONS.md`) |
| 16 | No unattended integration credential; public API surface, pagination, idempotency, and deprecation undefined | Medium | **Closed (issue #72)** — tenant-confined, ceiling-capped, expiring, hash-stored API tokens restricted to a registered public route set; committed OpenAPI with drift and breaking-change tests; `Idempotency-Key` on command dispatch; per-token budgets; RFC 9745/8594 deprecation headers; signed webhook event catalog with JSON Schema and vectors. Rate limits are process-local and there is no dashboard token UI yet (`docs/PUBLIC-API.md`) |
