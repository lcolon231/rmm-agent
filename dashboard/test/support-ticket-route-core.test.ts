// SPDX-License-Identifier: AGPL-3.0-only
// The end-user ticket-form proxy (issue #350): request guards, the streamed
// body bound, upstream refusals, and response shaping.

import assert from "node:assert/strict";
import test from "node:test";

import { readTicketAccess, ticketFormError } from "../src/lib/support-ticket-core.ts";
import { handleTicketSubmit } from "../src/lib/support-ticket-route-core.ts";

const intake = "11111111-1111-4111-8111-111111111111";
const token = "a".repeat(43);
const origin = "https://dashboard.test";
const api = "https://api.test";
const form = { subject: "Printer offline", description: "Second floor." };

const never: typeof fetch = async () => {
  throw new Error("must not reach the API");
};

function submitRequest({ method = "POST", body = JSON.stringify(form), headers = {} }: { method?: string; body?: BodyInit; headers?: Record<string, string> } = {}) {
  return new Request(`${origin}/api/ticket/${intake}`, {
    method,
    body: method === "GET" ? undefined : body,
    headers: { Authorization: `Bearer ${token}`, Origin: origin, "Content-Type": "application/json", ...headers },
    ...(body instanceof ReadableStream ? { duplex: "half" } : {}),
  } as RequestInit);
}

function answering(status: number, payload: unknown, seen: { url?: string; init?: RequestInit } = {}): typeof fetch {
  return async (input, init) => {
    seen.url = String(input);
    seen.init = init;
    return Response.json(payload, { status });
  };
}

test("bad intake ids, methods, origins, and bearers are refused before any upstream call", async () => {
  assert.equal((await handleTicketSubmit(submitRequest(), "../agents", api, never)).status, 400);
  assert.equal((await handleTicketSubmit(submitRequest({ method: "GET" }), intake, api, never)).status, 400);
  assert.equal((await handleTicketSubmit(submitRequest({ headers: { Origin: "https://evil.test" } }), intake, api, never)).status, 403);
  for (const authorization of ["", "Bearer short", `Basic ${token}`]) {
    const response = await handleTicketSubmit(submitRequest({ headers: { Authorization: authorization } }), intake, api, never);
    assert.equal(response.status, 401, authorization);
    assert.match((await response.json()).error, /Open NodeLink Support/);
  }
});

test("the body must be JSON, parse, and stay under the streamed byte bound", async () => {
  assert.equal((await handleTicketSubmit(submitRequest({ headers: { "Content-Type": "text/plain" } }), intake, api, never)).status, 400);
  assert.equal((await handleTicketSubmit(submitRequest({ body: "{nope" }), intake, api, never)).status, 400);
  let cancelled = false;
  let sent = 0;
  const chunk = new TextEncoder().encode("x".repeat(16_384));
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (sent++ < 3) controller.enqueue(chunk);
      else controller.close();
    },
    cancel() {
      cancelled = true;
    },
  });
  const response = await handleTicketSubmit(submitRequest({ body, headers: { "Content-Length": "2" } }), intake, api, never);
  assert.equal(response.status, 400);
  assert.equal(cancelled, true, "the rest of the upload is not read");
});

test("a submission forwards only the token and form to the intake route and returns only the number", async () => {
  const seen: { url?: string; init?: RequestInit } = {};
  const response = await handleTicketSubmit(submitRequest(), intake, api, answering(201, { number: 12, ticket_id: "leak" }, seen));
  assert.equal(response.status, 201);
  assert.deepEqual(await response.json(), { number: 12 });
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal(seen.url, `${api}/api/v1/support/ticket-intakes/${intake}`);
  assert.equal(new Headers(seen.init?.headers).get("authorization"), `Bearer ${token}`);
  assert.deepEqual(JSON.parse(String(seen.init?.body)), form);
});

test("upstream refusals keep their coded reason and allowed status; anything else is unavailable", async () => {
  const expired = await handleTicketSubmit(submitRequest(), intake, api, answering(401, { detail: { code: "support_ticket_token_expired" } }));
  assert.equal(expired.status, 401);
  assert.match((await expired.json()).error, /expired/);
  const capped = await handleTicketSubmit(submitRequest(), intake, api, answering(409, { detail: { code: "support_ticket_open_limit" } }));
  assert.equal(capped.status, 409);
  assert.equal((await capped.json()).code, "support_ticket_open_limit");
  const limited = await handleTicketSubmit(submitRequest(), intake, api, answering(429, { detail: { code: "support_ticket_rate_limited" } }));
  assert.equal(limited.status, 429);
  const odd = await handleTicketSubmit(submitRequest(), intake, api, answering(500, { detail: { code: "<script>" } }));
  assert.equal(odd.status, 503);
  assert.equal((await odd.json()).code, "support_ticket_unavailable");
  const malformed = await handleTicketSubmit(submitRequest(), intake, api, answering(201, { number: "twelve" }));
  assert.equal(malformed.status, 502);
  const down = await handleTicketSubmit(submitRequest(), intake, api, async () => { throw new Error("offline"); });
  assert.equal(down.status, 503);
});

test("the intake link and form bounds are read strictly", () => {
  const expires = "2026-11-28T12:15:00+00:00";
  assert.deepEqual(readTicketAccess(`#i=${intake}&t=${token}&expires=${encodeURIComponent(expires)}`), { intake, token, expires: Date.parse(expires) });
  assert.equal(readTicketAccess(`#i=${intake}&t=short&expires=${expires}`), null);
  assert.equal(readTicketAccess(`#i=nope&t=${token}&expires=${expires}`), null);
  assert.equal(readTicketAccess(`#i=${intake}&t=${token}`), null);
  assert.equal(ticketFormError(" ", "d"), "Enter a subject.");
  assert.match(ticketFormError("é".repeat(101), "d") ?? "", /subject is too long/);
  assert.equal(ticketFormError("s", "\n"), "Describe the problem.");
  assert.match(ticketFormError("s", "é".repeat(2049)) ?? "", /description is too long/);
  assert.equal(ticketFormError("s".repeat(200), "d".repeat(4096)), null);
});
