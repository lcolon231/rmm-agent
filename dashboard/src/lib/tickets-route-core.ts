// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Route cores for the operator side of support tickets (issues #350, #353).
 *
 * The ticket routes in `server/app/api/support_tickets.py` require the
 * operator role, so readonly sessions are refused here before any token is
 * forwarded, except the new-ticket badge, which every signed-in operator
 * polls and which reads zero for a role that cannot see tickets.
 */

import { authorizeSession, isRecord, isSameOriginRequest, json, upstreamError, type GetSession } from "./bff-route-core.ts";
import { supportStartErrorMessage } from "./support-route-core.ts";
import { ticketDetailFromUnknown, ticketSummariesFromUnknown } from "./support-ticket-core.ts";

const SIGNED_OUT = "Sign in to view tickets.";
const FORBIDDEN = "Your role cannot view tickets.";

function requireOperator(getSession: GetSession) {
  return authorizeSession(getSession, { minRole: "operator", signedOut: SIGNED_OUT, forbidden: FORBIDDEN });
}

export async function handleListTickets(
  _request: Request,
  deps: { getSession: GetSession; getTickets: (sessionToken: string) => Promise<unknown> },
): Promise<Response> {
  const auth = await requireOperator(deps.getSession);
  if (auth instanceof Response) return auth;
  try {
    // The lib returns the parsed array; re-wrap so the allowlist runs here too.
    const tickets = ticketSummariesFromUnknown({ tickets: await deps.getTickets(auth.sessionToken) });
    return tickets ? json({ tickets }) : json({ error: "Tickets are temporarily unavailable." }, 502);
  } catch {
    return json({ error: "Tickets are temporarily unavailable." }, 502);
  }
}

export async function handleGetTicket(
  _request: Request,
  ticketId: string,
  deps: { getSession: GetSession; getTicket: (sessionToken: string, ticketId: string) => Promise<unknown> },
): Promise<Response> {
  const auth = await requireOperator(deps.getSession);
  if (auth instanceof Response) return auth;
  try {
    const ticket = ticketDetailFromUnknown(await deps.getTicket(auth.sessionToken, ticketId));
    return ticket ? json(ticket) : json({ error: "Ticket is unavailable." }, 502);
  } catch (error) {
    // The server answers 404 for both missing and cross-tenant tickets.
    if (upstreamError(error)?.status === 404) return json({ error: "Ticket not found." }, 404);
    return json({ error: "Ticket is unavailable." }, 502);
  }
}

export async function handleTicketNewCount(
  _request: Request,
  deps: { getSession: GetSession; getTicketNewCount: (sessionToken: string) => Promise<unknown> },
): Promise<Response> {
  const auth = await authorizeSession(deps.getSession, { minRole: "readonly", signedOut: SIGNED_OUT, forbidden: FORBIDDEN });
  if (auth instanceof Response) return auth;
  if (auth.role === "readonly") return json({ new: 0 });
  try {
    const count = await deps.getTicketNewCount(auth.sessionToken);
    return json({ new: Number.isSafeInteger(count) && Number(count) >= 0 ? Number(count) : 0 });
  } catch {
    // A badge must never break the shell; a failed poll reads as "nothing new".
    return json({ new: 0 });
  }
}

const START_FAILED = "NodeLink Support could not be started. Try again.";

function ticketChatErrorMessage(code: string | null, status: number): string {
  if (code === "support_ticket_endpoint_removed") return "This ticket's endpoint has been removed, so support chat cannot be started.";
  // The ticket, not the endpoint, is what a 404 hides here.
  if (status === 404) return "Ticket not found.";
  if (status === 403) return "Your role cannot start support chat for this ticket.";
  return supportStartErrorMessage(code, status);
}

export async function handleStartTicketChat(
  request: Request,
  ticketId: string,
  deps: { getSession: GetSession; startTicketSupportChat: (sessionToken: string, ticketId: string) => Promise<unknown> },
): Promise<Response> {
  if (!isSameOriginRequest(request)) return json({ error: "Support chat request was rejected." }, 403);
  const auth = await authorizeSession(deps.getSession, {
    minRole: "operator",
    signedOut: "Sign in to start support chat.",
    forbidden: "Your role cannot start support chat for this ticket.",
  });
  if (auth instanceof Response) return auth;
  try {
    const result = await deps.startTicketSupportChat(auth.sessionToken, ticketId);
    if (!isRecord(result) || typeof result.conversation_id !== "string") return json({ error: START_FAILED }, 502);
    return json({ conversation_id: result.conversation_id }, 201);
  } catch (error) {
    const upstream = upstreamError(error);
    if (!upstream) return json({ error: START_FAILED }, 502);
    const status = upstream.status >= 400 && upstream.status < 600 ? upstream.status : 502;
    return json({ error: ticketChatErrorMessage(upstream.code, upstream.status) }, status);
  }
}
