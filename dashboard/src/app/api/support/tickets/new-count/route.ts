// SPDX-License-Identifier: AGPL-3.0-only

import { getDashboardSession } from "@/lib/dashboard-session";
import { getTicketNewCount } from "@/lib/tickets";
import { handleTicketNewCount } from "@/lib/tickets-route-core";

export const dynamic = "force-dynamic";

export function GET(request: Request) {
  return handleTicketNewCount(request, { getSession: getDashboardSession, getTicketNewCount });
}
