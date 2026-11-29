// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Support tickets (issues #350, #353): the end user's single-use intake link, the
 * form's byte bounds, and allowlisting parsers for the operator views.
 */

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const intakeToken = /^[A-Za-z0-9_-]{43}$/;

export const TICKET_SUBJECT_MAX_BYTES = 200;
export const TICKET_DESCRIPTION_MAX_BYTES = 4096;

export function byteLength(text: string): number {
  return new TextEncoder().encode(text).length;
}

// --- End user ----------------------------------------------------------------

export type TicketAccess = { intake: string; token: string; expires: number };

/** Read `#i=<intake>&t=<token>&expires=<time>`; anything else is no access. */
export function readTicketAccess(fragment: string): TicketAccess | null {
  const params = new URLSearchParams(fragment.replace(/^#/, ""));
  const intake = params.get("i") ?? "";
  const token = params.get("t") ?? "";
  const expires = Date.parse(params.get("expires") ?? "");
  return uuid.test(intake) && intakeToken.test(token) && Number.isFinite(expires) ? { intake, token, expires } : null;
}

export function isIntakeToken(value: string): boolean {
  return intakeToken.test(value);
}

export function ticketIntakeApiPath(intakeId: string): string | null {
  return uuid.test(intakeId) ? `/api/v1/support/ticket-intakes/${intakeId}` : null;
}

/** The form's own validation; the server enforces the same bounds. */
export function ticketFormError(subject: string, description: string): string | null {
  if (!subject.trim()) return "Enter a subject.";
  if (byteLength(subject.trim()) > TICKET_SUBJECT_MAX_BYTES) return "The subject is too long (maximum 200 bytes).";
  if (!description.trim()) return "Describe the problem.";
  if (byteLength(description) > TICKET_DESCRIPTION_MAX_BYTES) return "The description is too long (maximum 4,096 bytes).";
  return null;
}

/** End-user wording for a server refusal code. */
export function ticketRefusalMessage(code: string | null, status: number): string {
  switch (code) {
    case "support_ticket_token_expired":
      return "This link has expired. Open NodeLink Support on your computer to start a new ticket.";
    case "support_ticket_token_invalid":
      return "This link has already been used or is no longer valid. Open NodeLink Support on your computer to start a new ticket.";
    case "support_ticket_open_limit":
      return "This computer already has the maximum number of open tickets. Your IT team will follow up on those first.";
    case "support_ticket_subject_too_large":
    case "support_ticket_description_too_large":
      return "Your ticket is too long once sensitive text is removed. Shorten it and try again.";
    case "support_ticket_subject_required":
    case "support_ticket_description_required":
      return "Enter a subject and a description.";
    default:
      return status === 429 ? "Too many attempts. Please wait a minute." : "Your ticket could not be submitted. Try again shortly.";
  }
}

// --- Operator ----------------------------------------------------------------

export type TicketStatus = "open" | "in_progress" | "resolved" | "closed";
export type TicketPriority = "low" | "normal" | "high" | "urgent";
const STATUSES: readonly string[] = ["open", "in_progress", "resolved", "closed"];
const PRIORITIES: readonly string[] = ["low", "normal", "high", "urgent"];

export type TicketSummary = {
  id: string;
  number: number;
  agent_id: string | null;
  endpoint: string | null;
  subject: string;
  status: TicketStatus;
  priority: TicketPriority;
  category: string | null;
  assignee: string | null;
  created_at: string;
  new: boolean;
};

export type TicketContext = { hostname: string; os: string; agent_version: string; last_heartbeat_at: string | null };
export type TicketDetail = TicketSummary & {
  description: string;
  submitter_username: string | null;
  context: TicketContext;
  /** The support chat last started from this ticket (issue #353). */
  support_conversation_id: string | null;
  endpoint_trusted: boolean;
  /** Whether the endpoint can honor a technician-initiated chat launch. */
  chat_launch_capable: boolean;
};

function record(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

function optionalString(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function summaryFromUnknown(value: unknown): TicketSummary | null {
  const r = record(value);
  if (!r || typeof r.id !== "string" || !uuid.test(r.id)) return null;
  if (!Number.isSafeInteger(r.number) || Number(r.number) < 1) return null;
  if (typeof r.status !== "string" || !STATUSES.includes(r.status)) return null;
  if (typeof r.priority !== "string" || !PRIORITIES.includes(r.priority)) return null;
  if (typeof r.subject !== "string" || typeof r.created_at !== "string" || typeof r.new !== "boolean") return null;
  return {
    id: r.id,
    number: Number(r.number),
    agent_id: optionalString(r.agent_id),
    endpoint: optionalString(r.endpoint),
    subject: r.subject,
    status: r.status as TicketStatus,
    priority: r.priority as TicketPriority,
    category: optionalString(r.category),
    assignee: optionalString(r.assignee),
    created_at: r.created_at,
    new: r.new,
  };
}

export function ticketSummariesFromUnknown(value: unknown): TicketSummary[] | null {
  const list = record(value)?.tickets;
  if (!Array.isArray(list)) return null;
  const out = list.map(summaryFromUnknown);
  return out.some((item) => item === null) ? null : (out as TicketSummary[]);
}

export function ticketDetailFromUnknown(value: unknown): TicketDetail | null {
  const summary = summaryFromUnknown(value);
  const r = record(value);
  const context = record(r?.context);
  if (!summary || !r || !context || typeof r.description !== "string") return null;
  if (typeof context.hostname !== "string" || typeof context.os !== "string" || typeof context.agent_version !== "string") return null;
  return {
    ...summary,
    description: r.description,
    submitter_username: optionalString(r.submitter_username),
    context: {
      hostname: context.hostname,
      os: context.os,
      agent_version: context.agent_version,
      last_heartbeat_at: optionalString(context.last_heartbeat_at),
    },
    support_conversation_id: typeof r.support_conversation_id === "string" && uuid.test(r.support_conversation_id) ? r.support_conversation_id : null,
    // Anything but an explicit true keeps the launch button disabled.
    endpoint_trusted: r.endpoint_trusted === true,
    chat_launch_capable: r.chat_launch_capable === true,
  };
}

export const TICKET_STATUS_LABELS: Record<TicketStatus, string> = {
  open: "Open",
  in_progress: "In progress",
  resolved: "Resolved",
  closed: "Closed",
};
