// SPDX-License-Identifier: AGPL-3.0-only

import { getDashboardSession } from "@/lib/dashboard-session";
import { startTicketSupportChat } from "@/lib/tickets";
import { handleStartTicketChat } from "@/lib/tickets-route-core";

export const dynamic = "force-dynamic";

export async function POST(request: Request, context: { params: Promise<{ ticketId: string }> }) {
  const { ticketId } = await context.params;
  return handleStartTicketChat(request, ticketId, { getSession: getDashboardSession, startTicketSupportChat });
}
