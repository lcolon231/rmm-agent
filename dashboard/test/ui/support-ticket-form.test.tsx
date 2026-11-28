// SPDX-License-Identifier: AGPL-3.0-only
// The end-user ticket form (issue #350): where the intake token lives, what a
// submission sends, and what each refusal leaves the user able to do.
import assert from "node:assert/strict";
import { test } from "node:test";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";

import { SupportTicketForm } from "@/components/support-ticket-form";

const intake = "11111111-1111-4111-8111-111111111111";
const token = "T".repeat(43);

function visit(path: string) {
  window.history.replaceState(null, "", path);
}

async function fill(subject: string, description: string) {
  fireEvent.change(await screen.findByLabelText("Subject"), { target: { value: subject } });
  fireEvent.change(screen.getByLabelText("Description"), { target: { value: description } });
}

const submitButton = () => screen.getByRole("button", { name: "Submit ticket" });

test("the token is read from the fragment, scrubbed from the address bar, and sent only as a header", async (t) => {
  const fetchMock = t.mock.method(globalThis, "fetch", async () => new Response(JSON.stringify({ number: 7 }), { status: 201 }));
  visit(`/ticket#i=${intake}&t=${token}&expires=2099-01-01T00%3A00%3A00Z`);
  render(<SupportTicketForm />);
  await waitFor(() => assert.equal(window.location.hash, ""));
  assert.ok(!window.location.href.includes(token));

  await fill("Printer offline", "Second floor.");
  fireEvent.click(submitButton());
  assert.equal((await screen.findByRole("status")).querySelector("h2")?.textContent, "Ticket #7 submitted");

  const [url, init] = fetchMock.mock.calls[0].arguments as [string, RequestInit];
  assert.equal(url, `/api/ticket/${intake}`);
  assert.equal(init.credentials, "omit");
  assert.equal((init.headers as Record<string, string>).Authorization, `Bearer ${token}`);
  assert.deepEqual(JSON.parse(String(init.body)), { subject: "Printer offline", description: "Second floor." });
  // The confirmation replaces the form: there is nothing further to submit.
  assert.equal(screen.queryByRole("button", { name: "Submit ticket" }), null);
});

test("without a fragment link the form is disabled and nothing is sent", async (t) => {
  const fetchMock = t.mock.method(globalThis, "fetch", async () => new Response("{}"));
  visit(`/ticket?i=${intake}&t=${token}`);
  render(<SupportTicketForm />);
  assert.match((await screen.findByRole("alert")).textContent ?? "", /Open NodeLink Support/);
  assert.equal((screen.getByLabelText("Subject") as HTMLInputElement).disabled, true);
  assert.equal(fetchMock.mock.callCount(), 0);
});

test("an oversized description is flagged and cannot be submitted", async () => {
  visit(`/ticket#i=${intake}&t=${token}&expires=2099-01-01T00%3A00%3A00Z`);
  render(<SupportTicketForm />);
  await fill("Subject", "é".repeat(2049));
  assert.ok(screen.getByText("Description is too long (maximum 4,096 bytes)."));
  assert.equal((submitButton() as HTMLButtonElement).disabled, true);
});

test("a spent or expired link ends the form; a fixable refusal keeps it open", async (t) => {
  let answer = { status: 400, body: { error: "Enter a subject and a description.", code: "support_ticket_subject_required" } };
  t.mock.method(globalThis, "fetch", async () => new Response(JSON.stringify(answer.body), { status: answer.status }));
  visit(`/ticket#i=${intake}&t=${token}&expires=2099-01-01T00%3A00%3A00Z`);
  render(<SupportTicketForm />);
  await fill("Subject", "Body");
  fireEvent.click(submitButton());
  assert.equal((await screen.findByRole("alert")).textContent, "Enter a subject and a description.");
  assert.equal((screen.getByLabelText("Subject") as HTMLInputElement).disabled, false);

  answer = { status: 403, body: { error: "This link has already been used or is no longer valid.", code: "support_ticket_token_invalid" } };
  fireEvent.click(submitButton());
  await waitFor(() => assert.match(screen.getByRole("alert").textContent ?? "", /already been used/));
  assert.equal((screen.getByLabelText("Subject") as HTMLInputElement).disabled, true);
});
