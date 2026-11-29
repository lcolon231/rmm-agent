// SPDX-License-Identifier: AGPL-3.0-only
"use client";
import { Bot, Maximize2, X } from "lucide-react";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";

import { cx, focusRing } from "../ui/cx";
import { FOCUSABLE } from "../ui/use-modal";
import { AssistantChat, type AssistantClient } from "./assistant-chat";

const PANEL_ID = "assistant-panel";
const OPEN_KEY = "nodelink.assistant.open";
const UUID = /^[a-f0-9-]{36}$/i;

type AssistantContext = { clientId?: string; endpointId?: string };

function remember(open: boolean) {
  try {
    window.localStorage.setItem(OPEN_KEY, open ? "1" : "0");
  } catch {
    /* storage blocked: the panel state lasts this page only */
  }
}

function decoded(segment: string) {
  try {
    return decodeURIComponent(segment);
  } catch {
    return null;
  }
}

/**
 * The /assistant page's checks: a client must be one the operator can see and an
 * endpoint must look like an id. Unlike the page, the endpoint is kept without a
 * client, because on an endpoint page the operator picks the client in the panel.
 */
function urlContext(clients: AssistantClient[], pathname: string, search: string): AssistantContext {
  const params = new URLSearchParams(search);
  const client = params.get("client_id");
  const segment = /^\/endpoints\/([^/]+)/.exec(pathname)?.[1];
  const endpoint = segment ? decoded(segment) : params.get("endpoint_id");
  return {
    clientId: clients.some(item => item.id === client) ? client! : undefined,
    endpointId: endpoint && UUID.test(endpoint) ? endpoint : undefined,
  };
}

/** The full page with the context the chat was opened with, so nothing unchecked is carried over. */
function fullPageHref({ clientId, endpointId }: AssistantContext) {
  const params = new URLSearchParams();
  if (clientId) params.set("client_id", clientId);
  if (endpointId) params.set("endpoint_id", endpointId);
  const query = params.toString();
  return query ? `/assistant?${query}` : "/assistant";
}

/** Floating launcher and panel that keep the AI assistant one click away on every shell page. */
export function AssistantWidget({ clients, pathname }: { clients: AssistantClient[]; pathname: string }) {
  const [open, setOpen] = useState(false);
  // Status is fetched on first open, not per page render, through the
  // allowlisted BFF route; any failure reads as "unavailable".
  const [state, setState] = useState<string | null>(null);
  // Captured when the chat first mounts; the chat keeps its own state after that.
  const [context, setContext] = useState<AssistantContext | null>(null);
  const launcher = useRef<HTMLButtonElement>(null);
  const body = useRef<HTMLDivElement>(null);
  const focusPending = useRef(false);

  // Read after mount so the server render and first client paint agree; a
  // restored panel opens without moving focus.
  useEffect(() => {
    queueMicrotask(() => {
      try {
        if (window.localStorage.getItem(OPEN_KEY) === "1") openRestored();
      } catch {
        /* storage blocked: start closed */
      }
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps -- restore once per mount
  }, []);

  useEffect(() => {
    if (!open || state !== null) return;
    let stale = false;
    fetch("/api/assistant/status", { cache: "no-store" })
      .then(response => response.ok ? response.json() : null)
      .then(value => { if (!stale) setState(typeof value?.state === "string" ? value.state : "unavailable"); })
      .catch(() => { if (!stale) setState("unavailable"); });
    return () => { stale = true; };
  }, [open, state]);

  // Focus moves only on an operator's open, once the chat has rendered: the
  // message box when it can be typed in, otherwise the first control.
  useEffect(() => {
    if (!open || state === null || !focusPending.current) return;
    focusPending.current = false;
    const root = body.current;
    (root?.querySelector<HTMLElement>("#assistant-message:not([disabled])") ?? root?.querySelector<HTMLElement>(FOCUSABLE) ?? root)?.focus();
  }, [open, state]);

  function openRestored() {
    setContext(current => current ?? urlContext(clients, pathname, window.location.search));
    setOpen(true);
  }

  function openByOperator() {
    focusPending.current = true;
    openRestored();
    remember(true);
  }

  function hide() {
    setOpen(false);
    remember(false);
    launcher.current?.focus();
  }

  return <>
    <button ref={launcher} type="button" aria-label="AI assistant" aria-expanded={open} aria-controls={context ? PANEL_ID : undefined} onClick={() => open ? hide() : openByOperator()}
      className={cx("fixed right-6 bottom-6 z-40 grid size-14 place-items-center rounded-full bg-(--primary-strong) text-white shadow-[0_10px_28px_rgb(24_16_46/22%)]", focusRing)}>
      <Bot size={24} aria-hidden="true" />
    </button>
    {context && <div id={PANEL_ID} role="dialog" aria-labelledby={`${PANEL_ID}-title`} hidden={!open}
      onKeyDown={event => { if (event.key === "Escape") { event.preventDefault(); hide(); } }}
      className={cx("fixed inset-0 z-40 flex flex-col overflow-hidden bg-(--paper) text-sm text-(--slate)",
        "min-[850px]:inset-auto min-[850px]:right-6 min-[850px]:bottom-24 min-[850px]:h-[min(720px,calc(100vh-8rem))] min-[850px]:w-[400px]",
        "min-[850px]:rounded-[14px] min-[850px]:border min-[850px]:border-(--line) min-[850px]:shadow-(--shadow)",
        "motion-safe:transition-[opacity,translate] motion-safe:duration-150 motion-safe:starting:translate-y-2 motion-safe:starting:opacity-0")}>
      <header className="flex items-center gap-2 border-b border-(--line) px-5 py-3">
        <Bot size={18} aria-hidden="true" className="text-(--primary-strong)" />
        <h2 id={`${PANEL_ID}-title`} className="m-0 flex-1 text-base font-semibold text-(--ink)">AI assistant</h2>
        <Link href={fullPageHref(context)} onClick={hide}
          className={cx("inline-flex items-center gap-1 rounded px-1 text-[13px] text-(--primary-strong)", focusRing)}>
          <Maximize2 size={14} aria-hidden="true" />Open full page</Link>
        <button type="button" aria-label="Close assistant" onClick={hide}
          className={cx("grid size-8 place-items-center rounded-lg text-(--muted) hover:bg-(--fog) hover:text-(--ink)", focusRing)}>
          <X size={18} aria-hidden="true" /></button>
      </header>
      <div ref={body} tabIndex={-1} className="flex min-h-0 flex-1 flex-col overflow-y-auto outline-none">
        {state === null ? <p role="status" className="m-0 p-5 text-(--muted)">Checking the assistant…</p> :
          <AssistantChat clients={clients} initialClientId={context.clientId} endpointId={context.endpointId} state={state} variant="panel" />}
      </div>
    </div>}
  </>;
}
