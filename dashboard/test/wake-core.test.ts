// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import test from "node:test";

import {
  WAKE_PREREQUISITES_URL,
  decideWakeAction,
  wakeStatusFromUnknown,
  type WakeStatusData,
} from "../src/lib/wake-core.ts";

const pendingWake = {
  id: "wake-1",
  target_agent_id: "agent-1",
  status: "pending",
  requested_by_email: "op@example.test",
  proxies: [
    { agent_id: "p1", hostname: "FRONT-DESK", command_id: "c1" },
    { agent_id: "p2", hostname: "BACK-OFFICE", command_id: "c2" },
  ],
  mac_count: 1,
  created_at: "2026-11-28T12:00:00Z",
  decided_at: null,
};

function status(overrides: Partial<WakeStatusData> = {}): WakeStatusData {
  return { available: true, reason: null, latest: null, ...overrides };
}

const offline = { status: "offline", trustState: "active" } as const;

test("an offline endpoint with a proxy and a MAC can be woken", () => {
  assert.deepEqual(decideWakeAction({ ...offline, wake: status() }), { kind: "available", notice: null });
});

test("Wake is hidden while the endpoint is online", () => {
  assert.equal(decideWakeAction({ status: "online", trustState: "active", wake: status() }).kind, "hidden");
});

test("Wake is hidden for a revoked endpoint", () => {
  assert.equal(decideWakeAction({ status: "offline", trustState: "revoked", wake: status() }).kind, "hidden");
});

test("a quarantined endpoint can still be woken", () => {
  assert.equal(decideWakeAction({ status: "offline", trustState: "quarantined", wake: status() }).kind, "available");
});

test("no online wake proxy disables Wake with the reason", () => {
  const action = decideWakeAction({ ...offline, wake: status({ available: false, reason: "wake_no_proxy_online" }) });
  assert.equal(action.kind, "disabled");
  assert.match(action.kind === "disabled" ? action.reason : "", /No other endpoint in this site is online/);
});

test("an unknown MAC disables Wake and says to collect inventory", () => {
  const action = decideWakeAction({ ...offline, wake: status({ available: false, reason: "wake_no_mac_known" }) });
  assert.equal(action.kind, "disabled");
  assert.match(action.kind === "disabled" ? action.reason : "", /collect inventory/i);
});

test("a role that cannot wake sees Wake disabled", () => {
  const action = decideWakeAction({ ...offline, wake: status({ available: false, reason: "wake_not_authorized" }) });
  assert.equal(action.kind, "disabled");
  assert.match(action.kind === "disabled" ? action.reason : "", /role/i);
});

test("the server reporting the target online hides Wake even if the list is stale", () => {
  const action = decideWakeAction({ ...offline, wake: status({ available: false, reason: "wake_target_online" }) });
  assert.equal(action.kind, "hidden");
});

test("unloadable wake availability disables Wake rather than guessing", () => {
  const action = decideWakeAction({ ...offline, wake: null });
  assert.equal(action.kind, "disabled");
});

test("a pending wake names its proxies and waits for the heartbeat", () => {
  const action = decideWakeAction({
    ...offline,
    wake: status({ available: false, reason: "wake_already_pending", latest: wakeStatusFromUnknown({ available: false, reason: "wake_already_pending", latest: pendingWake })!.latest }),
  });
  assert.deepEqual(action, { kind: "pending", message: "Wake sent via FRONT-DESK, BACK-OFFICE, waiting for heartbeat…" });
});

test("a wake with no response re-enables Wake with a prerequisites notice", () => {
  const latest = wakeStatusFromUnknown({ available: true, reason: null, latest: { ...pendingWake, status: "no_response" } })!.latest;
  const action = decideWakeAction({ ...offline, wake: status({ latest }) });
  assert.equal(action.kind, "available");
  assert.deepEqual(action.kind === "available" ? action.notice : null, {
    text: "No response: the endpoint did not check in before the wake timed out.",
    href: WAKE_PREREQUISITES_URL,
  });
});

test("wake status parsing drops unknown fields and rejects bad shapes", () => {
  const parsed = wakeStatusFromUnknown({
    available: false,
    reason: "wake_already_pending",
    latest: { ...pendingWake, smuggled: "x", proxies: [{ ...pendingWake.proxies[0], token: "x" }] },
    extra: "x",
  });
  assert.ok(parsed);
  assert.ok(!JSON.stringify(parsed).includes('"x"'));
  assert.equal(wakeStatusFromUnknown({ available: "yes", reason: null, latest: null }), null);
  assert.equal(wakeStatusFromUnknown({ available: false, reason: "made_up", latest: null }), null);
  assert.equal(wakeStatusFromUnknown({ available: true, reason: null, latest: { ...pendingWake, status: "woke" } }), null);
});
