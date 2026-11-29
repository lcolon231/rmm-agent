// SPDX-License-Identifier: AGPL-3.0-only
// Operator ticket views (issues #350, #353): list states, the new marker,
// endpoint links, end-user text rendered as text, and starting a support chat.
import assert from "node:assert/strict";
import { mock, test } from "node:test";
import { act, fireEvent, render, screen, within } from "@testing-library/react";

import type { TicketDetail } from "@/lib/support-ticket-core";

const push = mock.fn<(href: string) => void>();
mock.module("next/navigation", { namedExports: { useRouter: () => ({ push }) } });
const { TicketDetailView, TicketList } = await import("@/components/tickets/ticket-views");

const agent = "22222222-2222-4222-8222-222222222222";
const hostile = `<img src=x onerror="globalThis.pwned=1">`;
const ticket: TicketDetail = {
  id: "11111111-1111-4111-8111-111111111111",
  number: 3,
  agent_id: agent,
  endpoint: "PC-1",
  subject: hostile,
  status: "open",
  priority: "normal",
  category: null,
  assignee: null,
  created_at: "2026-11-28T12:00:00Z",
  new: true,
  description: hostile,
  submitter_username: null,
  context: { hostname: "PC-1", os: "windows 10.0", agent_version: "0.1.13", last_heartbeat_at: null },
  support_conversation_id: null,
  endpoint_trusted: true,
  chat_launch_capable: true,
};
const conversation = "33333333-3333-4333-8333-333333333333";

test("the list shows load failures and emptiness distinctly", () => {
  const { unmount } = render(<TicketList tickets={null} />);
  assert.match(screen.getByRole("alert").textContent ?? "", /Tickets could not be loaded/);
  unmount();
  render(<TicketList tickets={[]} />);
  assert.ok(screen.getByText("No tickets"));
});

test("a listed ticket links to its detail, is marked new, and its subject is text", () => {
  render(<TicketList tickets={[ticket]} />);
  const row = screen.getByRole("link", { name: hostile }).closest("tr")!;
  assert.equal(screen.getByRole("link", { name: hostile }).getAttribute("href"), `/support/tickets/${ticket.id}`);
  assert.ok(within(row).getByText("New"));
  assert.ok(within(row).getByText("#3"));
  assert.equal(document.querySelector("img"), null);
});

test("the detail links to the endpoint inventory and alerts and renders the description as text", () => {
  render(<TicketDetailView ticket={ticket} canStartChat />);
  const links = within(screen.getByRole("navigation", { name: "Endpoint links" }));
  assert.equal(links.getByRole("link", { name: "Inventory" }).getAttribute("href"), `/endpoints/${agent}/inventory`);
  assert.equal(links.getByRole("link", { name: "Alerts" }).getAttribute("href"), `/alerts?endpoint=${agent}`);
  assert.ok(screen.getByText(hostile));
  assert.equal(document.querySelector("img"), null);
  assert.ok(screen.getByText("Unassigned"));
  assert.ok(screen.getByText("Never"));
});

test("a ticket whose endpoint was removed has no endpoint links", () => {
  render(<TicketDetailView ticket={{ ...ticket, agent_id: null }} canStartChat />);
  assert.equal(screen.queryByRole("navigation", { name: "Endpoint links" }), null);
  assert.ok(screen.getByText("This endpoint has been removed."));
});


const startButton = () => screen.getByRole("button", { name: /Start support chat/ });

test("starting a support chat posts for this ticket and opens the conversation", async () => {
  const original = globalThis.fetch;
  const calls: [string, RequestInit | undefined][] = [];
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    calls.push([url, init]);
    return Response.json({ conversation_id: conversation }, { status: 201 });
  }) as typeof fetch;
  try {
    render(<TicketDetailView ticket={ticket} canStartChat />);
    assert.equal(startButton().hasAttribute("disabled"), false);
    await act(async () => { fireEvent.click(startButton()); });
    assert.equal(calls.length, 1);
    assert.equal(calls[0][0], `/api/support/tickets/${ticket.id}/support-chat`);
    assert.equal(calls[0][1]?.method, "POST");
    assert.equal(push.mock.calls.at(-1)?.arguments[0], `/support/${conversation}`);
  } finally {
    globalThis.fetch = original;
  }
});

test("the button is disabled when the endpoint cannot honor a technician launch", () => {
  render(<TicketDetailView ticket={{ ...ticket, chat_launch_capable: false }} canStartChat />);
  assert.equal(startButton().hasAttribute("disabled"), true);
  assert.match(startButton().getAttribute("title") ?? "", /Update the endpoint agent/);
});

test("a viewer cannot start a chat", () => {
  render(<TicketDetailView ticket={ticket} canStartChat={false} />);
  assert.equal(startButton().hasAttribute("disabled"), true);
  assert.match(startButton().getAttribute("title") ?? "", /role cannot start support chat/);
});

test("a linked conversation is reachable from the ticket", () => {
  const { unmount } = render(<TicketDetailView ticket={ticket} canStartChat />);
  assert.equal(screen.queryByRole("link", { name: "Open support chat" }), null);
  unmount();
  render(<TicketDetailView ticket={{ ...ticket, support_conversation_id: conversation }} canStartChat />);
  assert.equal(screen.getByRole("link", { name: "Open support chat" }).getAttribute("href"), `/support/${conversation}`);
});

test("a ticket whose endpoint was removed offers no support chat", () => {
  render(<TicketDetailView ticket={{ ...ticket, agent_id: null, endpoint_trusted: false, chat_launch_capable: false }} canStartChat />);
  assert.equal(screen.queryByRole("button", { name: /Start support chat/ }), null);
});
