// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Route cores for the operator side of support tickets (issue #350).
 *
 * The ticket routes in `server/app/api/support_tickets.py` require the
 * operator role, so readonly sessions are refused here before any token is
 * forwarded, except the new-ticket badge, which every signed-in operator
 * polls and which reads zero for a role that cannot see tickets.
 */

import { authorizeSession, json, upstreamError, type GetSession } from "./bff-route-core.ts";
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
