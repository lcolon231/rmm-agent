// SPDX-License-Identifier: AGPL-3.0-only
// Ticket pages (issue #350): a missing or cross-tenant ticket is the not-found
// page, an outage is not, and a readonly role is told why it sees nothing.
import assert from "node:assert/strict";
import { mock, test } from "node:test";
import { render, screen } from "@testing-library/react";

import type { DashboardSessionState } from "@/lib/dashboard-auth-core";
import { NodelinkApiError } from "@/lib/nodelink-api-core";

class NavigationSignal extends Error {}

let session: DashboardSessionState = { kind: "anonymous" };
let loadTicket: () => Promise<unknown> = async () => null;
const getTickets = mock.fn(async () => []);

mock.module("@/lib/dashboard-session", { namedExports: { getDashboardSession: async () => session } });
mock.module("@/lib/tickets", { namedExports: { getTicket: () => loadTicket(), getTickets } });
mock.module("next/navigation", {
  namedExports: {
    notFound: () => { throw new NavigationSignal("not-found"); },
    redirect: (to: string) => { throw new NavigationSignal(`redirect:${to}`); },
    useRouter: () => ({ push: () => {} }),
  },
});

const { default: TicketPage } = await import("@/app/support/tickets/[ticketId]/page");
const { default: TicketsPage } = await import("@/app/support/tickets/page");

const ticketId = "11111111-1111-4111-8111-111111111111";
function signedIn(role: "readonly" | "operator"): DashboardSessionState {
  return { kind: "authenticated", operator: { id: "op-1", email: "tech@example.com", role }, sessionToken: "session-token" } as DashboardSessionState;
}
const visit = () => TicketPage({ params: Promise.resolve({ ticketId }) });

test("an anonymous visitor is redirected to sign in", async () => {
  session = { kind: "anonymous" };
  await assert.rejects(visit(), { message: "redirect:/login" });
  await assert.rejects(TicketsPage(), { message: "redirect:/login" });
});

test("a 404 from the API, missing or cross-tenant, becomes the not-found page", async () => {
  session = signedIn("operator");
  loadTicket = async () => { throw new NodelinkApiError(404, "Ticket not found"); };
  await assert.rejects(visit(), { message: "not-found" });
});

test("any other failure renders an error state, not a not-found page", async () => {
  session = signedIn("operator");
  loadTicket = async () => { throw new NodelinkApiError(500, "boom"); };
  render(await visit());
  assert.match(screen.getByRole("alert").textContent ?? "", /This ticket could not be loaded/);
});

test("a readonly operator is told their role cannot view tickets, and nothing is fetched", async () => {
  session = signedIn("readonly");
  getTickets.mock.resetCalls();
  render(await TicketsPage());
  assert.ok(screen.getByText("Your role cannot view tickets"));
  assert.equal(getTickets.mock.callCount(), 0);
});

test("an operator can start a support chat from a ticket on a launch-capable endpoint", async () => {
  session = signedIn("operator");
  loadTicket = async () => ({
    id: ticketId, number: 3, agent_id: "22222222-2222-4222-8222-222222222222", endpoint: "PC-1", subject: "Printer offline",
    status: "open", priority: "normal", category: null, assignee: null, created_at: "2026-11-28T12:00:00Z", new: false,
    description: "It shows offline.", submitter_username: null,
    context: { hostname: "PC-1", os: "windows", agent_version: "0.1.13", last_heartbeat_at: null },
    support_conversation_id: null, endpoint_trusted: true, chat_launch_capable: true,
  });
  render(await visit());
  assert.equal(screen.getByRole("button", { name: /Start support chat/ }).hasAttribute("disabled"), false);
});
