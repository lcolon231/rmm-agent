// SPDX-License-Identifier: AGPL-3.0-only

"use client";

import { Power } from "lucide-react";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";

import { decideWakeAction, wakeStatusFromUnknown, type WakeStatusData } from "@/lib/wake-core";

import { Button } from "./ui/button";

/** How often a pending wake re-reads its outcome. */
const POLL_MS = 10_000;

/** The parsed wake status, or null when it could not be read. */
async function fetchWake(path: string): Promise<WakeStatusData | null> {
  try {
    const response = await fetch(path, { cache: "no-store" });
    const body = (await response.json().catch(() => ({}))) as { wake?: unknown };
    return response.ok ? wakeStatusFromUnknown(body.wake) : null;
  } catch {
    return null;
  }
}

/**
 * Wake an offline endpoint through same-site wake proxies (issue #369).
 *
 * Reads availability from `/api/endpoints/{id}/wake` (or starts from
 * `initialWake`), posts the wake there, and while a wake is pending re-reads
 * the outcome until the target's heartbeat arrives or it reads No response.
 */
export function WakeEndpointButton({
  endpointId,
  status,
  trustState,
  initialWake,
}: {
  endpointId: string;
  status: string;
  trustState: string;
  /** undefined: fetch on mount; null: availability could not be loaded. */
  initialWake?: WakeStatusData | null;
}) {
  const router = useRouter();
  const path = `/api/endpoints/${encodeURIComponent(endpointId)}/wake`;
  const [wake, setWake] = useState<WakeStatusData | null | undefined>(initialWake);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [woke, setWoke] = useState(false);
  const sawPending = useRef(initialWake?.latest?.status === "pending");

  const apply = useCallback((next: WakeStatusData | null) => {
    setWake(next);
    if (next?.latest?.status === "pending") sawPending.current = true;
    if (sawPending.current && next?.latest?.status === "succeeded") {
      // The target's heartbeat arrived: refresh so the page shows it Online.
      sawPending.current = false;
      setWoke(true);
      router.refresh();
    }
  }, [router]);

  const load = useCallback(async () => apply(await fetchWake(path)), [apply, path]);

  useEffect(() => {
    if (initialWake !== undefined) return;
    let cancelled = false;
    void fetchWake(path).then((next) => {
      if (!cancelled) apply(next);
    });
    return () => {
      cancelled = true;
    };
  }, [initialWake, path, apply]);

  const pending = wake?.latest?.status === "pending";
  useEffect(() => {
    if (!pending) return;
    const timer = setInterval(() => void load(), POLL_MS);
    return () => clearInterval(timer);
  }, [pending, load]);

  if (woke) {
    return <p role="status" className="m-0 text-sm font-semibold text-(--success-strong)">Online: the endpoint checked in after the wake.</p>;
  }
  if (wake === undefined) return null;

  const action = decideWakeAction({ status, trustState, wake });
  if (action.kind === "hidden") return null;

  const send = async () => {
    if (action.kind !== "available" || sending) return;
    setSending(true);
    setError(null);
    try {
      const response = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
      const body = (await response.json().catch(() => ({}))) as { error?: unknown };
      if (!response.ok) setError(typeof body.error === "string" ? body.error : "The wake could not be sent. Try again.");
      // Re-read either way: a refusal such as "already pending" still has a
      // wake worth showing.
      await load();
    } catch {
      setError("The wake could not be sent. Try again.");
    } finally {
      setSending(false);
    }
  };

  if (action.kind === "pending") {
    return (
      <p role="status" className="m-0 flex items-center gap-2 text-sm text-(--slate)">
        <Power size={15} aria-hidden="true" /> {action.message}
      </p>
    );
  }

  return (
    <div className="grid justify-items-start gap-1.5">
      <Button
        icon={Power}
        disabled={action.kind === "disabled" || sending}
        onClick={send}
        title={action.kind === "disabled" ? action.reason : "Send a Wake-on-LAN packet from another endpoint in this site"}
      >
        {sending ? "Sending wake…" : "Wake"}
      </Button>
      {action.kind === "disabled" ? <small className="text-xs text-(--muted)">{action.reason}</small> : null}
      {action.notice ? (
        <small role="alert" className="text-xs text-(--slate)">
          {action.notice.text}{" "}
          <a href={action.notice.href} target="_blank" rel="noreferrer" className="font-semibold underline">
            Check the endpoint prerequisites
          </a>
        </small>
      ) : null}
      {error ? <small role="alert" className="text-xs text-(--red)">{error}</small> : null}
    </div>
  );
}
