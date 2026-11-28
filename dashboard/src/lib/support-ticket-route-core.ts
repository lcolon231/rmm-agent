// SPDX-License-Identifier: AGPL-3.0-only

/**
 * End-user ticket-form proxy (issue #350). The browser holds only the
 * single-use intake token; this forwards it and the form to the intake route
 * and returns nothing but the ticket number.
 */

import { isSameOriginRequest, json } from "./bff-route-core.ts";
import { isIntakeToken, ticketIntakeApiPath, ticketRefusalMessage } from "./support-ticket-core.ts";

const MAX_BODY_BYTES = 32768;

async function readBounded(request: Request): Promise<string | null> {
  // Bound actual streamed bytes, not the caller-controlled Content-Length.
  const reader = request.body?.getReader();
  if (!reader) return "";
  const decoder = new TextDecoder();
  let length = 0;
  let body = "";
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      length += chunk.value.length;
      if (length > MAX_BODY_BYTES) {
        await reader.cancel();
        return null;
      }
      body += decoder.decode(chunk.value, { stream: true });
    }
    return body + decoder.decode();
  } finally {
    reader.releaseLock();
  }
}

export async function handleTicketSubmit(request: Request, intakeId: string, baseUrl: string, fetchImpl: typeof fetch = fetch) {
  const path = ticketIntakeApiPath(intakeId);
  if (!path || request.method !== "POST") return json({ error: "Invalid ticket request." }, 400);
  if (!isSameOriginRequest(request)) return json({ error: "Request origin refused." }, 403);
  const authorization = request.headers.get("authorization") ?? "";
  const [scheme, token = ""] = authorization.split(" ");
  if (scheme !== "Bearer" || !isIntakeToken(token)) return json({ error: "Open NodeLink Support on your computer to start a ticket." }, 401);
  if (!request.headers.get("content-type")?.startsWith("application/json")) return json({ error: "Invalid ticket request." }, 400);
  const body = await readBounded(request);
  if (body === null) return json({ error: "Your ticket is too large." }, 400);
  try {
    JSON.parse(body);
  } catch {
    return json({ error: "Invalid ticket request." }, 400);
  }
  try {
    const upstream = await fetchImpl(new URL(path, baseUrl), {
      method: "POST", body, cache: "no-store", redirect: "error",
      headers: { Authorization: authorization, "Content-Type": "application/json" }, signal: AbortSignal.timeout(15000),
    });
    const raw: unknown = await upstream.json();
    if (!upstream.ok) {
      const detail = raw && typeof raw === "object" ? (raw as { detail?: { code?: unknown } }).detail : undefined;
      const code = typeof detail?.code === "string" && /^support_ticket_[a-z_]+$/.test(detail.code) ? detail.code : "support_ticket_unavailable";
      const status = [400, 401, 403, 409, 422, 429].includes(upstream.status) ? upstream.status : 503;
      return json({ error: ticketRefusalMessage(code, status), code }, status);
    }
    const number = raw && typeof raw === "object" ? (raw as { number?: unknown }).number : undefined;
    if (!Number.isSafeInteger(number) || Number(number) < 1) return json({ error: "Your ticket could not be confirmed." }, 502);
    return json({ number: Number(number) }, 201);
  } catch {
    return json({ error: "Support is temporarily unavailable. Try again shortly." }, 503);
  }
}
