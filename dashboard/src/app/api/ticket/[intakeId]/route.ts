// SPDX-License-Identifier: AGPL-3.0-only
import { getRuntimeConfig } from "@/lib/runtime-config";
import { handleTicketSubmit } from "@/lib/support-ticket-route-core";

export const dynamic = "force-dynamic";
export async function POST(request: Request, context: { params: Promise<{ intakeId: string }> }) {
  return handleTicketSubmit(request, (await context.params).intakeId, getRuntimeConfig().apiBaseUrl);
}
