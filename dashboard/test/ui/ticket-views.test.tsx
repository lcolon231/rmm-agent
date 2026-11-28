// SPDX-License-Identifier: AGPL-3.0-only
// Operator ticket views (issue #350): list states, the new marker, endpoint
// links, and end-user text rendered as text.
import assert from "node:assert/strict";
import { test } from "node:test";
import { render, screen, within } from "@testing-library/react";

import { TicketDetailView, TicketList } from "@/components/tickets/ticket-views";
import type { TicketDetail } from "@/lib/support-ticket-core";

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
};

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
  render(<TicketDetailView ticket={ticket} />);
  const links = within(screen.getByRole("navigation", { name: "Endpoint links" }));
  assert.equal(links.getByRole("link", { name: "Inventory" }).getAttribute("href"), `/endpoints/${agent}/inventory`);
  assert.equal(links.getByRole("link", { name: "Alerts" }).getAttribute("href"), `/alerts?endpoint=${agent}`);
  assert.ok(screen.getByText(hostile));
  assert.equal(document.querySelector("img"), null);
  assert.ok(screen.getByText("Unassigned"));
  assert.ok(screen.getByText("Never"));
});

test("a ticket whose endpoint was removed has no endpoint links", () => {
  render(<TicketDetailView ticket={{ ...ticket, agent_id: null }} />);
  assert.equal(screen.queryByRole("navigation", { name: "Endpoint links" }), null);
  assert.ok(screen.getByText("This endpoint has been removed."));
});
