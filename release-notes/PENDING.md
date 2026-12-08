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

Everything merged between v0.1.13 and v0.1.14 is stated in
[`v0.1.14.json`](v0.1.14.json): the installer stopping running Support trays
before an upgrade replaces them, with the v0.1.13 workaround (#396), and the
grouped endpoint inventory cards (#398). Earlier facts are in the earlier
manifests.

Note for whoever cuts the next tag: v0.1.14 adds no migration, and its
rollback evidence includes the first 0054 recovery point, rehearsed against a
disposable database. A tag that adds no migration rolls back to v0.1.14 at
0054 and may cite that backup. A tag that adds a migration must take and
verify a fresh backup of the real database before promoting.
