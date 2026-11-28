// SPDX-License-Identifier: AGPL-3.0-only

import { getDashboardSession } from "@/lib/dashboard-session";
import { getTicket } from "@/lib/tickets";
import { handleGetTicket } from "@/lib/tickets-route-core";

export const dynamic = "force-dynamic";

export async function GET(request: Request, context: { params: Promise<{ ticketId: string }> }) {
  const { ticketId } = await context.params;
  return handleGetTicket(request, ticketId, { getSession: getDashboardSession, getTicket });
}
