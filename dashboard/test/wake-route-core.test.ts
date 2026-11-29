// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import test from "node:test";

import { handleGetWake, handleRequestWake } from "../src/lib/wake-route-core.ts";
import { SENTINEL, apiError, bffContract, request, sessionFor, upstream } from "./bff-contract.ts";

const wake = {
  id: "wake-1",
  target_agent_id: "agent-1",
  status: "pending",
  requested_by_email: "op@example.test",
  proxies: [{ agent_id: "p1", hostname: "FRONT-DESK", command_id: "c1", leaked: SENTINEL }],
  mac_count: 1,
  created_at: "2026-11-28T12:00:00Z",
  decided_at: null,
  smuggled: SENTINEL,
};
const wakeStatus = { available: false, reason: "wake_already_pending", latest: wake, extra: SENTINEL };
const path = "/api/endpoints/agent-1/wake";

bffContract([
  {
    name: "read wake availability",
    minRole: "readonly",
    mutation: false,
    upstreamResult: wakeStatus,
    invoke: ({ getSession, call }) => handleGetWake(request(path), "agent-1", { getSession, getEndpointWake: call }),
  },
  {
    name: "request a wake",
    minRole: "operator",
    mutation: true,
    upstreamResult: wake,
    invoke: ({ getSession, origin, call }) =>
      handleRequestWake(request(path, "POST", {}, origin), "agent-1", { getSession, requestEndpointWake: call }),
  },
]);

test("request a wake forwards the endpoint id and answers 201 with the wake", async () => {
  const double = upstream(wake);
  const response = await handleRequestWake(request(path, "POST", {}), "agent-1", {
    getSession: sessionFor("operator"),
    requestEndpointWake: double.fn,
  });
  assert.equal(response.status, 201);
  assert.equal(double.calls[0][1], "agent-1");
  const body = await response.json();
  assert.equal(body.wake.id, "wake-1");
  assert.equal(body.wake.proxies[0].hostname, "FRONT-DESK");
});

test("refusals pass the upstream status through with operator text", async () => {
  for (const [status, code, text] of [
    [409, "wake_no_proxy_online", /No other endpoint in this site is online/],
    [409, "wake_already_pending", /already pending/],
    [409, "approval_required", /approval/],
    [404, null, /not found/],
    [403, "wake_not_authorized", /role/],
  ] as const) {
    const response = await handleRequestWake(request(path, "POST", {}), "agent-1", {
      getSession: sessionFor("admin"),
      requestEndpointWake: async () => {
        throw apiError(status, code);
      },
    });
    assert.equal(response.status, status);
    assert.match((await response.json()).error, text);
  }
});

test("an unexpected upstream wake shape is a 502, not a pass-through", async () => {
  const response = await handleRequestWake(request(path, "POST", {}), "agent-1", {
    getSession: sessionFor("admin"),
    requestEndpointWake: async () => ({ id: 7 }),
  });
  assert.equal(response.status, 502);
});

test("an unreadable availability answer is a 502", async () => {
  const response = await handleGetWake(request(path), "agent-1", {
    getSession: sessionFor("readonly"),
    getEndpointWake: async () => ({ available: "maybe" }),
  });
  assert.equal(response.status, 502);
});
