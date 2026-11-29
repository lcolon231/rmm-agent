# Endpoint support tickets

> **Status: in progress.** Flow, threat model, and bounds describe the tracer
> bullet shipped in issue #350 and the ticket-to-chat follow-up in #353. The remaining sections are filled in
> as the support-tickets work lands. Until a section is filled in, it states
> what that section will cover. It does not describe behavior.

A **ticket** (see [`../GLOSSARY.md`](../GLOSSARY.md)) is a request an end user
submits from an endpoint for an operator to triage and resolve. Unlike
[support chat](SUPPORT-CHAT.md), it is asynchronous: the end user submits it and
walks away, and an operator picks it up later.
[ADR-0002](adr/0002-tickets-are-separate-from-support-chat-and-the-tray-polls.md)
records why tickets are separate from chat and why end users are notified by
tray polling.

## Flow

Shipped in issue #350 as a tracer bullet. The tray entry point comes later, so
today the flow starts when the agent calls the intake route directly.

1. An agent that is trusted and advertises `support-ticket-v1` calls
   `POST /api/v1/support/agent/ticket-intakes` with its own agent credential.
   The body may carry `submitter_username`, the Windows user at the endpoint.
   It is nullable until the tray fills it in.
2. The server mints a single-use **intake token** and returns a form URL,
   `<support_chat_base_url>/ticket#i=<intake id>&t=<token>&expires=<time>`. As
   with support chat, the token rides in the URL **fragment**, so it never
   reaches access logs or a `Referer` header.
3. The end-user form, served next to the support chat page, asks for a subject
   and a description. Submitting it calls
   `POST /api/v1/support/ticket-intakes/<intake id>` with the token. This spends
   the token, and the page shows the ticket number. There is no status page and
   no further interaction.
4. The server scrubs both fields with `redaction.scrub_text` and stores only
   the scrubbed text. The ticket records its endpoint and a context snapshot
   taken at submission: hostname, OS, agent version, and last heartbeat. A new
   ticket is `open`, priority `normal`, with no category and no assignee.
   Ticket numbers count up per tenant, so a number reveals nothing about other
   tenants.
5. Operators see the ticket on the dashboard's **Tickets** page in the Support
   nav group. The page has a tenant-scoped list, a detail view that links to the
   endpoint's inventory and alerts, and a badge counting tickets no operator
   has opened yet. Opening a ticket clears it from the badge. Triage and
   resolution come later.
6. A ticket gives the end user no way to reply, so the detail view has a
   **Start support chat** button (issue #353). It calls
   `POST /api/v1/support/tickets/<id>/support-chat`, which runs the existing
   technician-initiated launch ([support chat](SUPPORT-CHAT.md)) on the
   ticket's endpoint: the same trust, `support-chat-launch-v1` capability, and
   open-rate rules, and the same one-open-conversation-per-endpoint rule, so
   starting again while a conversation is open reuses it. The ticket records
   the conversation in `support_conversation_id` and the detail view links to
   it. The button is disabled unless the endpoint is trusted and advertises
   `support-chat-launch-v1`, exactly as on the endpoint page. A ticket whose
   endpoint was removed offers no chat (409 `support_ticket_endpoint_removed`).
   When chat retention prunes the conversation, the link is cleared and the
   ticket stays.

## Threat model and authorization

| Surface | Authorized by | Enforced claim |
|---|---|---|
| Agent router `POST /api/v1/support/agent/ticket-intakes` | The agent's existing bearer credential. The agent must be trusted and advertise `support-ticket-v1` | The intake belongs to that endpoint and that endpoint's tenant |
| Intake router `POST /api/v1/support/ticket-intakes/<id>` | The intake token alone | The browser holds an unspent credential for exactly one intake, on an endpoint that is still trusted |
| Operator router `GET /api/v1/support/tickets[/<id>, /new-count]` | Operator session + tenant membership (operator role) | The operator can already see that tenant. Cross-tenant or missing tickets return 404, never 403 |
| Operator router `POST /api/v1/support/tickets/<id>/support-chat` | Operator session (operator role) + `client_operator` or higher in the ticket's tenant | Cross-tenant or missing tickets return 404; a tenant viewer gets 403. The endpoint must still be trusted and launch-capable (409 otherwise) |

The intake token is the only new credential. It is
`secrets.token_urlsafe(32)`. Only its SHA-256 is stored, and it is compared in
constant time. It is scoped to one intake and expires after
`support_ticket_intake_ttl_seconds`. Submissions are rate-limited per intake.
Submitting clears the stored hash, so the link cannot be reused. Quarantining
or revoking the endpoint stops its intake tokens working. The credentials are
separate in both directions: an agent credential never matches an intake
token's hash, and an intake token never authenticates as an agent.

A form link pasted into any free text (a ticket, a chat message) is a live
credential, so `scrub_text` redacts `/ticket#…` URLs the same way it redacts
`/chat#…` URLs. A refused submission (bad input, or the open-ticket cap) does
not spend the token, so the end user can fix the input and resubmit.

`ticket.created` is the only ticket audit event. Starting a chat from a ticket
records the existing `support_chat.opened` and `support_chat.token_minted`
events, with the operator as actor, as a launch from the endpoint page does. It records the ticket id, number, and
intake id, never the subject, description, submitter username, or token
([`AUDIT-EVENTS.md`](AUDIT-EVENTS.md)). The actor is the role
`support_ticket:end_user`, because the token proves nothing about who typed
the ticket.

## Bounds

All of these are enforced by the server. Each cap can be lowered but not
raised above its default.

| Bound | Setting | Default | Refusal |
|---|---|---|---|
| Subject bytes (after trimming, before and after scrubbing) | `support_ticket_max_subject_bytes` | 200 (max 200) | 400 `support_ticket_subject_too_large`; empty is `support_ticket_subject_required` |
| Description bytes (before and after scrubbing) | `support_ticket_max_description_bytes` | 4096 (max 4096) | 400 `support_ticket_description_too_large`; empty is `support_ticket_description_required` |
| Open plus in-progress tickets per endpoint | `support_ticket_max_open_per_agent` | 5 (1–5) | 409 `support_ticket_open_limit`, both at intake and at submission |
| Intakes per endpoint per rolling hour | `support_ticket_max_intakes_per_hour` | 5 (1–5) | 429 `support_ticket_intake_rate_limited` |
| Intake token lifetime | `support_ticket_intake_ttl_seconds` | 900 (60–3600) | 401 `support_ticket_token_expired` |

The intake bound counts intake rows in the database, not an in-process
counter, so it holds across workers and restarts. Both per-endpoint bounds are
checked while holding the endpoint's row lock.

## Code

| Surface | Server | Dashboard |
|---|---|---|
| Agent, intake, and operator routers | `server/app/api/support_tickets.py` | |
| Chat launch shared with the endpoint page | `launch_technician_chat` in `server/app/api/support_chat.py` | `src/components/support-chat-launch-button.tsx` |
| Intake token, bounds, submission, audit | `server/app/core/support_tickets.py` | |
| End-user form and its proxy | | `src/app/ticket/page.tsx`, `src/components/support-ticket-form.tsx`, `src/app/api/ticket/[intakeId]/route.ts` → `src/lib/support-ticket-route-core.ts` |
| Operator pages and BFF routes (including `[ticketId]/support-chat`) | | `src/app/support/tickets/`, `src/app/api/support/tickets/` → `src/lib/tickets-route-core.ts`, `src/lib/tickets.ts` |
| Tests | `server/tests/test_support_tickets.py` | `test/support-ticket-route-core.test.ts`, `test/tickets-route-core.test.ts`, `test/ui/*ticket*.test.tsx` |

## Notifications

_To be written: the tray's parameterless poll and what the end user sees. There
is no service-to-tray push (ADR-0002)._

## Retention

_To be written: how long ticket data is kept, and how that differs from
lifecycle audit events, which are never pruned
([`RETENTION.md`](RETENTION.md))._
