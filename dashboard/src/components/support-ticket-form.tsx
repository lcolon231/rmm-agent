// SPDX-License-Identifier: AGPL-3.0-only
"use client";
import { useEffect, useRef, useState } from "react";
import { byteLength, readTicketAccess, TICKET_DESCRIPTION_MAX_BYTES, TICKET_SUBJECT_MAX_BYTES, ticketFormError, type TicketAccess } from "@/lib/support-ticket-core";
import { Button } from "./ui/button";
import { cx } from "./ui/cx";
import { Input, Textarea } from "./ui/field";
import { cardClass } from "./ui/stat-tile";

const NO_ACCESS = "Open NodeLink Support on your computer to start a ticket.";

export function SupportTicketForm() {
  const access = useRef<TicketAccess | null>(null);
  const [ready, setReady] = useState(false);
  const [subject, setSubject] = useState("");
  const [description, setDescription] = useState("");
  const [error, setError] = useState("");
  const [sending, setSending] = useState(false);
  const [number, setNumber] = useState<number | null>(null);
  // A spent, expired, or refused link cannot be retried from this page.
  const [ended, setEnded] = useState(false);

  useEffect(() => {
    // The token lives only in memory; drop it from the address bar and history.
    access.current = readTicketAccess(window.location.hash);
    window.history.replaceState(null, "", window.location.pathname);
    queueMicrotask(() => {
      setReady(true);
      if (!access.current) { setEnded(true); setError(NO_ACCESS); }
    });
  }, []);

  async function submit() {
    const auth = access.current;
    const invalid = ticketFormError(subject, description);
    if (!auth || invalid || sending) { if (invalid) setError(invalid); return; }
    setSending(true);
    setError("");
    try {
      const response = await fetch(`/api/ticket/${auth.intake}`, {
        method: "POST", cache: "no-store", credentials: "omit",
        headers: { Authorization: `Bearer ${auth.token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ subject, description }), signal: AbortSignal.timeout(20000),
      });
      const body = await response.json();
      if (response.ok && Number.isSafeInteger(body.number)) {
        access.current = null;
        setNumber(body.number);
        return;
      }
      if ([401, 403].includes(response.status) || body.code === "support_ticket_open_limit") setEnded(true);
      setError(typeof body.error === "string" ? body.error : "Your ticket could not be submitted. Try again shortly.");
    } catch {
      setError("Your ticket could not be confirmed. Check with your IT team before submitting again.");
    } finally {
      setSending(false);
    }
  }

  const subjectTooLarge = byteLength(subject.trim()) > TICKET_SUBJECT_MAX_BYTES;
  const descriptionTooLarge = byteLength(description) > TICKET_DESCRIPTION_MAX_BYTES;
  const disabled = !ready || ended || sending;
  return <main className="min-h-screen bg-(--fog) px-4 py-10 text-(--slate) max-[540px]:p-0">
    <section className={cx(cardClass, "mx-auto max-w-[700px] overflow-hidden max-[540px]:min-h-screen max-[540px]:rounded-none")}>
      <header className="border-b border-(--line) px-6 py-5">
        <p className="m-0 text-[13px] font-semibold text-(--primary-strong)">NodeLink</p>
        <h1 className="m-0 mt-1 text-2xl leading-[1.3] font-semibold text-(--ink)">Submit a ticket</h1>
        <p className="m-0 mt-1 text-sm text-(--muted)">Tell your IT support team what is wrong. They will follow up.</p>
      </header>
      {error && <p role="alert" className="m-0 border-b border-(--line) bg-(--red-soft) px-6 py-3 text-sm text-(--red)">{error}</p>}
      {number !== null ? <section role="status" className="grid gap-2 px-6 py-6 text-sm leading-normal">
        <h2 className="m-0 text-lg font-semibold text-(--ink)">Ticket #{number} submitted</h2>
        <p className="m-0">Your IT support team has your ticket. Quote ticket #{number} if you contact them about it. You can close this tab.</p>
      </section> : <form onSubmit={e => { e.preventDefault(); void submit(); }} className="grid gap-4 px-6 py-5">
        <p className="m-0 text-sm text-(--muted)">Your ticket is linked to this computer. Do not include passwords or other sensitive information.</p>
        <Input id="ticket-subject" label="Subject" value={subject} onChange={e => setSubject(e.target.value)} disabled={disabled} maxLength={200} required
          error={subjectTooLarge ? "Subject is too long (maximum 200 bytes)." : undefined} />
        <Textarea id="ticket-description" label="Description" value={description} onChange={e => setDescription(e.target.value)} disabled={disabled} rows={6} maxLength={4096} required
          placeholder="What happened, and what were you trying to do?"
          error={descriptionTooLarge ? "Description is too long (maximum 4,096 bytes)." : undefined} />
        <div className="flex justify-end"><Button type="submit" variant="primary" disabled={disabled || !subject.trim() || !description.trim() || subjectTooLarge || descriptionTooLarge}>
          {sending ? "Submitting…" : "Submit ticket"}</Button></div>
      </form>}
    </section></main>;
}
