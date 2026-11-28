// SPDX-License-Identifier: AGPL-3.0-only

import { Lock } from "lucide-react";
import { redirect } from "next/navigation";

import { PageHeader, PageStack } from "@/components/shell/page-header";
import { TicketList } from "@/components/tickets/ticket-views";
import { EmptyState } from "@/components/ui/states";
import { getDashboardSession } from "@/lib/dashboard-session";
import type { TicketSummary } from "@/lib/support-ticket-core";
import { getTickets } from "@/lib/tickets";

export const dynamic = "force-dynamic";

export default async function TicketsPage() {
  const session = await getDashboardSession();
  if (session.kind !== "authenticated") redirect("/login");

  // The server requires the operator role; say so rather than show an outage.
  const readonly = session.operator.role === "readonly";
  let tickets: TicketSummary[] | null = null;
  if (!readonly) {
    const result = await Promise.allSettled([getTickets(session.sessionToken)]);
    if (result[0].status === "fulfilled") tickets = result[0].value;
  }

  return (
    <PageStack>
      <PageHeader
        breadcrumb={[{ label: "Support" }, { label: "Tickets" }]}
        title="Tickets"
        description="Requests end users submitted from their computers. Open tickets are listed first. A ticket stops counting as new once someone opens it."
      />
      {readonly ? (
        <EmptyState icon={Lock} title="Your role cannot view tickets" body="Ask an administrator for the operator role to see tickets end users submit." />
      ) : (
        <TicketList tickets={tickets} />
      )}
    </PageStack>
  );
}
