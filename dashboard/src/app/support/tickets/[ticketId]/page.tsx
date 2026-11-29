// SPDX-License-Identifier: AGPL-3.0-only

import { notFound, redirect } from "next/navigation";

import { PageHeader, PageStack } from "@/components/shell/page-header";
import { TicketDetailView, TicketStatusBadge } from "@/components/tickets/ticket-views";
import { ErrorState } from "@/components/ui/states";
import { upstreamError } from "@/lib/bff-route-core";
import { getDashboardSession } from "@/lib/dashboard-session";
import { getTicket } from "@/lib/tickets";

export const dynamic = "force-dynamic";

export default async function TicketPage({ params }: { params: Promise<{ ticketId: string }> }) {
  const session = await getDashboardSession();
  if (session.kind !== "authenticated") redirect("/login");
  const { ticketId } = await params;

  const [result] = await Promise.allSettled([getTicket(session.sessionToken, ticketId)]);
  // Missing and cross-tenant tickets are both a 404 upstream.
  if (result.status === "rejected" && upstreamError(result.reason)?.status === 404) notFound();
  const ticket = result.status === "fulfilled" ? result.value : null;

  return (
    <PageStack>
      <PageHeader
        breadcrumb={[{ label: "Support" }, { label: "Tickets", href: "/support/tickets" }, { label: ticket ? `#${ticket.number}` : "Ticket" }]}
        title={ticket ? ticket.subject : "Ticket"}
        status={ticket ? <TicketStatusBadge status={ticket.status} /> : undefined}
        description={ticket ? `Ticket #${ticket.number} from ${ticket.endpoint ?? "an unknown endpoint"}.` : undefined}
      />
      {ticket ? <TicketDetailView ticket={ticket} canStartChat={session.operator.role !== "readonly"} /> : <ErrorState body="This ticket could not be loaded." />}
    </PageStack>
  );
}
