// SPDX-License-Identifier: AGPL-3.0-only
import "server-only";

import { nodelinkApiRequest } from "@/lib/nodelink-api";
import { ticketDetailFromUnknown, ticketSummariesFromUnknown, type TicketDetail, type TicketSummary } from "@/lib/support-ticket-core";

export async function getTickets(sessionToken: string): Promise<TicketSummary[]> {
  const tickets = ticketSummariesFromUnknown(await nodelinkApiRequest<unknown>("/api/v1/support/tickets", { method: "GET", sessionToken }));
  if (!tickets) throw new Error("The management service returned invalid tickets.");
  return tickets;
}

export async function getTicket(sessionToken: string, ticketId: string): Promise<TicketDetail> {
  const ticket = ticketDetailFromUnknown(
    await nodelinkApiRequest<unknown>(`/api/v1/support/tickets/${encodeURIComponent(ticketId)}`, { method: "GET", sessionToken }),
  );
  if (!ticket) throw new Error("The management service returned an invalid ticket.");
  return ticket;
}

export async function getTicketNewCount(sessionToken: string): Promise<number> {
  const value = await nodelinkApiRequest<unknown>("/api/v1/support/tickets/new-count", { method: "GET", sessionToken });
  const count = (value as { new?: unknown } | null)?.new;
  return Number.isSafeInteger(count) && Number(count) >= 0 ? Number(count) : 0;
}

/** Launch (or reuse) the endpoint's support chat and link it to the ticket. */
export async function startTicketSupportChat(sessionToken: string, ticketId: string): Promise<unknown> {
  return nodelinkApiRequest<unknown>(`/api/v1/support/tickets/${encodeURIComponent(ticketId)}/support-chat`, { method: "POST", sessionToken });
}
