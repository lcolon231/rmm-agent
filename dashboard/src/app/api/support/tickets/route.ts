// SPDX-License-Identifier: AGPL-3.0-only

import { getDashboardSession } from "@/lib/dashboard-session";
import { getTickets } from "@/lib/tickets";
import { handleListTickets } from "@/lib/tickets-route-core";

export const dynamic = "force-dynamic";

export function GET(request: Request) {
  return handleListTickets(request, { getSession: getDashboardSession, getTickets });
}
