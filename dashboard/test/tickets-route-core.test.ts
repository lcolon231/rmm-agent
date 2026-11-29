// SPDX-License-Identifier: AGPL-3.0-only
// Operator side of support tickets (issues #350, #353): the list, detail,
// new-ticket badge, and start-support-chat route cores, held to the shared
// BFF contract.

import assert from "node:assert/strict";
import test from "node:test";

import { handleGetTicket, handleListTickets, handleStartTicketChat, handleTicketNewCount } from "../src/lib/tickets-route-core.ts";
import { ticketDetailFromUnknown, ticketSummariesFromUnknown } from "../src/lib/support-ticket-core.ts";
import { SENTINEL, apiError, bffContract, request, revokedSession, sessionFor, sessionToken, upstream } from "./bff-contract.ts";

const ticketId = "0b6f5c1e-7d1a-4a52-9f53-6f0d9a1c2b3e";
const summary = {
  id: ticketId,
  number: 4,
  agent_id: "agent-1",
  endpoint: "PC-1",
  subject: "Printer offline",
  status: "open",
  priority: "normal",
  category: null,
  assignee: null,
  created_at: "2026-11-28T12:00:00Z",
  new: true,
  intake_token: SENTINEL,
};
const detail = {
  ...summary,
  description: "It shows offline.",
  submitter_username: "CLINIC\\jdoe",
  context: { hostname: "PC-1", os: "windows 10.0", agent_version: "0.1.13", last_heartbeat_at: "2026-11-28T11:58:00Z", ip: SENTINEL },
  support_conversation_id: null,
  endpoint_trusted: true,
  chat_launch_capable: true,
};
const conversationId = "5d2c4b1a-9e8f-4c3d-8b7a-6f5e4d3c2b1a";
const startPath = `/api/support/tickets/${ticketId}/support-chat`;

bffContract([
  {
    name: "list tickets",
    minRole: "operator",
    mutation: false,
    upstreamResult: [summary],
    invoke: ({ getSession, call }) => handleListTickets(request("/api/support/tickets"), { getSession, getTickets: call }),
  },
  {
    name: "get ticket",
    minRole: "operator",
    mutation: false,
    upstreamResult: detail,
    invoke: ({ getSession, call }) =>
      handleGetTicket(request(`/api/support/tickets/${ticketId}`), ticketId, { getSession, getTicket: call }),
  },
  {
    name: "start support chat from a ticket",
    minRole: "operator",
    mutation: true,
    upstreamResult: { conversation_id: conversationId, status: "open", opened_by: "technician", token: SENTINEL },
    invoke: ({ getSession, origin, call }) =>
      handleStartTicketChat(request(startPath, "POST", undefined, origin), ticketId, { getSession, startTicketSupportChat: call }),
  },
]);

test("start support chat: answers 201 with only the conversation id", async () => {
  const double = upstream({ conversation_id: conversationId, status: "open" });
  const response = await handleStartTicketChat(request(startPath, "POST"), ticketId, {
    getSession: sessionFor("operator"),
    startTicketSupportChat: double.fn,
  });
  assert.equal(response.status, 201);
  assert.deepEqual(await response.json(), { conversation_id: conversationId });
  assert.deepEqual(double.calls[0], [sessionToken, ticketId]);
});

test("start support chat: refusals keep their status and read as operator wording", async () => {
  const cases: [number, string | null, RegExp][] = [
    [409, "support_chat_unsupported", /must be updated/],
    [409, "support_chat_agent_untrusted", /not trusted/],
    [409, "support_ticket_endpoint_removed", /endpoint has been removed/],
    [404, null, /Ticket not found/],
    [403, null, /role cannot start support chat/],
  ];
  for (const [status, code, wording] of cases) {
    const response = await handleStartTicketChat(request(startPath, "POST"), ticketId, {
      getSession: sessionFor("operator"),
      startTicketSupportChat: async () => { throw apiError(status, code); },
    });
    assert.equal(response.status, status);
    assert.match((await response.json()).error, wording);
  }
});

test("new-ticket count: a revoked session is refused before forwarding", async () => {
  const double = upstream(2);
  const response = await handleTicketNewCount(request("/api/support/tickets/new-count"), {
    getSession: revokedSession,
    getTicketNewCount: double.fn,
  });
  assert.equal(response.status, 401);
  assert.equal(double.calls.length, 0);
});

test("new-ticket count: readonly reads zero without forwarding; failures and junk read zero", async () => {
  const double = upstream(2);
  const readonly = await handleTicketNewCount(request("/x"), { getSession: sessionFor("readonly"), getTicketNewCount: double.fn });
  assert.deepEqual(await readonly.json(), { new: 0 });
  assert.equal(double.calls.length, 0);

  const operator = await handleTicketNewCount(request("/x"), { getSession: sessionFor("operator"), getTicketNewCount: double.fn });
  assert.deepEqual(await operator.json(), { new: 2 });

  const junk = await handleTicketNewCount(request("/x"), { getSession: sessionFor("operator"), getTicketNewCount: async () => -1 });
  assert.deepEqual(await junk.json(), { new: 0 });

  const failed = await handleTicketNewCount(request("/x"), {
    getSession: sessionFor("operator"),
    getTicketNewCount: async () => { throw apiError(500); },
  });
  assert.equal(failed.status, 200);
  assert.deepEqual(await failed.json(), { new: 0 });
});

test("a cross-tenant or missing ticket reads as not found, not as an outage", async () => {
  const response = await handleGetTicket(request(`/api/support/tickets/${ticketId}`), ticketId, {
    getSession: sessionFor("operator"),
    getTicket: async () => { throw apiError(404); },
  });
  assert.equal(response.status, 404);
});

test("ticket parsers keep allowlisted fields and refuse malformed records", () => {
  assert.deepEqual(Object.keys(ticketSummariesFromUnknown({ tickets: [summary] })![0]).sort(), [
    "agent_id", "assignee", "category", "created_at", "endpoint", "id", "new", "number", "priority", "status", "subject",
  ]);
  const parsed = ticketDetailFromUnknown(detail)!;
  assert.equal(parsed.description, "It shows offline.");
  assert.deepEqual(parsed.context, { hostname: "PC-1", os: "windows 10.0", agent_version: "0.1.13", last_heartbeat_at: "2026-11-28T11:58:00Z" });
  for (const bad of [
    { ...summary, id: "not-a-uuid" },
    { ...summary, number: 0 },
    { ...summary, status: "deleted" },
    { ...summary, priority: "p0" },
    { ...summary, new: "yes" },
  ]) assert.equal(ticketSummariesFromUnknown({ tickets: [bad] }), null, JSON.stringify(bad));
  assert.equal(ticketDetailFromUnknown({ ...detail, context: null }), null);
  assert.equal(ticketDetailFromUnknown({ ...detail, description: 7 }), null);
});

test("ticket detail carries the support chat link and fails the launch gate closed", () => {
  const linked = ticketDetailFromUnknown({ ...detail, support_conversation_id: conversationId })!;
  assert.equal(linked.support_conversation_id, conversationId);
  assert.equal(linked.chat_launch_capable, true);
  assert.equal(linked.endpoint_trusted, true);
  // Junk never becomes a link, and a missing or malformed gate reads as "cannot launch".
  const junk = ticketDetailFromUnknown({ ...detail, support_conversation_id: "../admin", endpoint_trusted: "yes", chat_launch_capable: undefined })!;
  assert.equal(junk.support_conversation_id, null);
  assert.equal(junk.endpoint_trusted, false);
  assert.equal(junk.chat_launch_capable, false);
});
