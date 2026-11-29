// SPDX-License-Identifier: AGPL-3.0-only

import Link from "next/link";
import { Inbox } from "lucide-react";
import type { ReactNode } from "react";

import { formatChatTimestamp } from "@/lib/support-chat-core";
import { TICKET_STATUS_LABELS, type TicketDetail, type TicketStatus, type TicketSummary } from "@/lib/support-ticket-core";

import { SupportChatLaunchButton } from "../support-chat-launch-button";
import { cx, focusRing } from "../ui/cx";
import { cardClass } from "../ui/stat-tile";
import { EmptyState, ErrorState } from "../ui/states";
import { StatusBadge, type StatusTone } from "../ui/status-badge";

const STATUS_TONES: Record<TicketStatus, StatusTone> = { open: "warn", in_progress: "info", resolved: "ok", closed: "off" };
const linkClass = cx("font-semibold text-(--primary-strong) underline-offset-2 hover:underline", focusRing);

export function TicketStatusBadge({ status }: { status: TicketStatus }) {
  return <StatusBadge tone={STATUS_TONES[status]}>{TICKET_STATUS_LABELS[status]}</StatusBadge>;
}

export function TicketList({ tickets }: { tickets: TicketSummary[] | null }) {
  if (tickets === null) return <ErrorState body="Tickets could not be loaded. No ticket data is shown." />;
  if (tickets.length === 0) {
    return <EmptyState icon={Inbox} title="No tickets" body="Tickets end users submit from their computers appear here." />;
  }
  return (
    <div className={cx(cardClass, "overflow-x-auto")}>
      <table className="w-full min-w-[720px] border-collapse text-left text-sm">
        <caption className="sr-only">Tickets</caption>
        <thead className="border-b border-(--line) text-xs font-semibold text-(--muted)">
          <tr>
            {["Ticket", "Subject", "Endpoint", "Status", "Priority", "Submitted"].map((h) => (
              <th key={h} scope="col" className="px-5 py-3">{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {tickets.map((ticket) => (
            <tr key={ticket.id} className="border-b border-(--line) last:border-b-0">
              <td className="px-5 py-3.5 font-(family-name:--font-data) text-[13px]">#{ticket.number}</td>
              <td className="px-5 py-3.5">
                <Link href={`/support/tickets/${ticket.id}`} prefetch={false} className={linkClass}>{ticket.subject}</Link>
                {ticket.new ? (
                  <span className="ml-2 rounded-full bg-(--primary-tint) px-2 py-0.5 text-xs font-semibold text-(--primary-press)">New</span>
                ) : null}
              </td>
              <td className="px-5 py-3.5">{ticket.endpoint ?? "Unknown endpoint"}</td>
              <td className="px-5 py-3.5"><TicketStatusBadge status={ticket.status} /></td>
              <td className="px-5 py-3.5 capitalize">{ticket.priority}</td>
              <td className="px-5 py-3.5 text-(--muted)">
                <time dateTime={ticket.created_at}>{formatChatTimestamp(ticket.created_at)}</time>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-0.5">
      <dt className="text-xs font-semibold text-(--muted)">{label}</dt>
      <dd className="m-0 text-sm text-(--ink)">{children}</dd>
    </div>
  );
}

/** A ticket gives the end user no way to reply, so the operator follows up in
 * a support chat on the ticket's endpoint (issue #353). */
function TicketSupportChat({ ticket, canStartChat }: { ticket: TicketDetail; canStartChat: boolean }) {
  const conversation = ticket.support_conversation_id;
  return (
    <section aria-label="Support chat" className={cx(cardClass, "grid gap-3 px-5 py-4")}>
      <h2 className="m-0 text-sm font-semibold text-(--ink)">Support chat</h2>
      <SupportChatLaunchButton
        launchPath={`/api/support/tickets/${encodeURIComponent(ticket.id)}/support-chat`}
        capable={ticket.chat_launch_capable}
        trusted={ticket.endpoint_trusted}
        canOpen={canStartChat}
      />
      {conversation ? (
        <Link className={cx(linkClass, "text-sm")} href={`/support/${encodeURIComponent(conversation)}`}>Open support chat</Link>
      ) : null}
    </section>
  );
}

export function TicketDetailView({ ticket, canStartChat }: { ticket: TicketDetail; canStartChat: boolean }) {
  const heartbeat = ticket.context.last_heartbeat_at;
  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
      <section aria-label="Description" className={cx(cardClass, "grid content-start gap-2 px-6 py-5")}>
        <h2 className="m-0 text-base font-semibold text-(--ink)">Description</h2>
        {/* Rendered as text: the end user's words are never interpreted as markup. */}
        <p className="m-0 text-sm leading-normal whitespace-pre-wrap">{ticket.description}</p>
      </section>
      <aside className="grid content-start gap-4">
        <section aria-label="Ticket" className={cx(cardClass, "px-5 py-4")}>
          <dl className="m-0 grid gap-3">
            <Fact label="Status"><TicketStatusBadge status={ticket.status} /></Fact>
            <Fact label="Priority"><span className="capitalize">{ticket.priority}</span></Fact>
            <Fact label="Category">{ticket.category ?? "None"}</Fact>
            <Fact label="Assignee">{ticket.assignee ?? "Unassigned"}</Fact>
            <Fact label="Submitted by">{ticket.submitter_username ?? "Not reported"}</Fact>
            <Fact label="Submitted"><time dateTime={ticket.created_at}>{formatChatTimestamp(ticket.created_at)}</time></Fact>
          </dl>
        </section>
        <section aria-label="Endpoint at submission" className={cx(cardClass, "px-5 py-4")}>
          <h2 className="m-0 mb-3 text-sm font-semibold text-(--ink)">Endpoint at submission</h2>
          <dl className="m-0 grid gap-3">
            <Fact label="Hostname">{ticket.context.hostname || "Unknown"}</Fact>
            <Fact label="Operating system">{ticket.context.os || "Unknown"}</Fact>
            <Fact label="Agent version">{ticket.context.agent_version || "Unknown"}</Fact>
            <Fact label="Last heartbeat">{heartbeat ? <time dateTime={heartbeat}>{formatChatTimestamp(heartbeat)}</time> : "Never"}</Fact>
          </dl>
          {ticket.agent_id ? (
            <nav aria-label="Endpoint links" className="mt-4 flex flex-wrap gap-4 text-sm">
              <Link className={linkClass} href={`/endpoints/${encodeURIComponent(ticket.agent_id)}/inventory`}>Inventory</Link>
              <Link className={linkClass} href={`/alerts?endpoint=${encodeURIComponent(ticket.agent_id)}`}>Alerts</Link>
            </nav>
          ) : (
            <p className="m-0 mt-4 text-sm text-(--muted)">This endpoint has been removed.</p>
          )}
        </section>
        {ticket.agent_id ? <TicketSupportChat ticket={ticket} canStartChat={canStartChat} /> : null}
      </aside>
    </div>
  );
}
