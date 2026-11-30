# Pending release-note facts

Facts that landed on `main` after the last tag and that the **next** tag's
source manifest (`release-notes/<tag>.json`) must state — a minimum agent
version for a new capability, a new known limitation, an operator action a
change creates.

A feature branch records its release-visible consequences here as it lands.
When a tag is cut, they are folded into that tag's manifest and the entry is
cleared, so this file lists only what no manifest carries yet.

## Pending

Nothing yet.

## Carried

Everything merged between v0.1.12 and v0.1.13 is stated in
[`v0.1.13.json`](v0.1.13.json): Wake-on-LAN through same-site proxies (#369),
support tickets and ticket-to-chat (#350, #353), the schedule pickers and
frequency dropdown (#358, #366, #381), the retention-policy UI (#311, partial),
the assistant widget (#301), the PowerShell runner (#336), the scheduled-task
fixes (#383, #385, #390), and the tenant access module with its audit
attribution and dangling-agent status change (#327). Earlier facts are in the
earlier manifests.

Note for whoever cuts the next tag: v0.1.13 adds migrations 0052 through 0054,
so its rollback to v0.1.12 restores a 0051 backup. That evidence was rehearsed
against a disposable database. A tag that adds a migration must again take and
verify a fresh backup of the real database before promoting. A tag that adds
none rolls back to v0.1.13 at 0054, and no release has yet produced 0054
recovery-point evidence, so that tag must take and verify one rather than
reuse v0.1.13's 0051 evidence.
