// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { beforeEach, test, type TestContext } from "node:test";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";

import { AssistantWidget } from "@/components/assistant/assistant-widget";

const CLIENT = "55555555-5555-4555-8555-555555555555";
const clients = [{ id: CLIENT, name: "Lakeshore" }];

function stubAssistant(t: TestContext, state: string | "throw" = "available") {
  const calls: string[] = [];
  t.mock.method(globalThis, "fetch", async (input: RequestInfo | URL) => {
    const url = String(input);
    calls.push(url);
    if (url === "/api/assistant/status") {
      if (state === "throw") throw new TypeError("network down");
      return Response.json({ state });
    }
    return Response.json({ items: [] });
  });
  return calls;
}

function launcher() {
  return screen.getByRole("button", { name: "AI assistant" });
}

beforeEach(() => {
  window.localStorage.clear();
  window.history.replaceState(null, "", "/alerts");
});

test("the panel is hidden until the launcher opens it, and a second click or Escape closes it", async (t) => {
  const calls = stubAssistant(t);
  render(<AssistantWidget clients={clients} pathname="/alerts" />);

  assert.equal(screen.queryByRole("dialog"), null);
  assert.equal(launcher().getAttribute("aria-expanded"), "false");
  assert.equal(calls.length, 0, "nothing is fetched until the operator opens the panel");

  fireEvent.click(launcher());
  const panel = await screen.findByRole("dialog", { name: "AI assistant" });
  assert.equal(launcher().getAttribute("aria-expanded"), "true");
  assert.equal(launcher().getAttribute("aria-controls"), panel.id);

  fireEvent.click(launcher());
  assert.equal(screen.queryByRole("dialog"), null);

  fireEvent.click(launcher());
  fireEvent.keyDown(await screen.findByRole("dialog", { name: "AI assistant" }), { key: "Escape" });
  assert.equal(screen.queryByRole("dialog"), null);
  assert.equal(launcher().getAttribute("aria-expanded"), "false");
});

test("opening focuses the message box for the client in the URL, and closing returns focus to the launcher", async (t) => {
  stubAssistant(t);
  window.history.replaceState(null, "", `/alerts?client_id=${CLIENT}`);
  render(<AssistantWidget clients={clients} pathname="/alerts" />);

  launcher().focus();
  fireEvent.click(launcher());
  await waitFor(() => assert.equal(document.activeElement?.id, "assistant-message"));
  assert.equal((screen.getByLabelText("Client") as HTMLSelectElement).value, CLIENT);

  fireEvent.keyDown(document.activeElement!, { key: "Escape" });
  assert.ok(document.activeElement === launcher(), "focus returns to the launcher");

  fireEvent.click(launcher());
  await waitFor(() => assert.equal(document.activeElement?.id, "assistant-message"));
  fireEvent.click(screen.getByRole("button", { name: "Close assistant" }));
  assert.ok(document.activeElement === launcher(), "focus returns to the launcher");
});

test("a client the operator cannot see is not pre-selected, and focus falls back to the client picker", async (t) => {
  stubAssistant(t);
  window.history.replaceState(null, "", "/alerts?client_id=99999999-9999-4999-8999-999999999999");
  render(<AssistantWidget clients={clients} pathname="/alerts" />);

  fireEvent.click(launcher());
  await waitFor(() => assert.ok(document.activeElement === screen.getByLabelText("Client"), "focus falls back to the client picker"));
  assert.equal((screen.getByLabelText("Client") as HTMLSelectElement).value, "");
});

test("the open state survives navigation without stealing focus on the next page", async (t) => {
  stubAssistant(t);
  const first = render(<AssistantWidget clients={clients} pathname="/alerts" />);
  fireEvent.click(launcher());
  await screen.findByRole("dialog", { name: "AI assistant" });
  assert.equal(window.localStorage.getItem("nodelink.assistant.open"), "1");
  first.unmount();

  // A cross-section navigation remounts the shell.
  render(<AssistantWidget clients={clients} pathname="/endpoints" />);
  await screen.findByRole("dialog", { name: "AI assistant" });
  assert.equal(launcher().getAttribute("aria-expanded"), "true");
  assert.ok(document.activeElement === document.body, "a restored panel leaves focus where the page put it");

  fireEvent.click(launcher());
  assert.equal(window.localStorage.getItem("nodelink.assistant.open"), "0");
});

test("on an endpoint page the composer is pre-filled with that endpoint once a client is selected", async (t) => {
  stubAssistant(t);
  const endpoint = "77777777-7777-4777-8777-777777777777";
  window.history.replaceState(null, "", `/endpoints/${endpoint}`);
  render(<AssistantWidget clients={clients} pathname={`/endpoints/${endpoint}`} />);

  fireEvent.click(launcher());
  const client = await screen.findByLabelText("Client");
  fireEvent.change(client, { target: { value: CLIENT } });
  const box = screen.getByLabelText("Ask about the selected client") as HTMLTextAreaElement;
  assert.equal(box.disabled, false);
  assert.equal(box.value, `Investigate endpoint ${endpoint}: show its status and telemetry.`);
});

test("an endpoint segment that is not an id never reaches the composer", async (t) => {
  stubAssistant(t);
  window.history.replaceState(null, "", `/endpoints/new?client_id=${CLIENT}`);
  render(<AssistantWidget clients={clients} pathname="/endpoints/new" />);

  fireEvent.click(launcher());
  const box = await screen.findByLabelText("Ask about the selected client") as HTMLTextAreaElement;
  assert.equal(box.value, "");
});

test("a status the operator cannot use shows the existing explanation, including when the status request fails", async (t) => {
  for (const [state, copy] of [
    ["disabled", "The assistant is not enabled for this operator."],
    ["unconfigured", "The assistant is awaiting server configuration."],
    ["throw", "The assistant is temporarily unavailable."],
  ] as const) {
    await t.test(state, async (t) => {
      stubAssistant(t, state);
      const { unmount } = render(<AssistantWidget clients={clients} pathname="/alerts" />);
      fireEvent.click(launcher());
      assert.ok(await screen.findByText(copy));
      assert.equal(screen.queryByLabelText("Ask about the selected client"), null);
      unmount();
      window.localStorage.clear();
    });
  }
});

test("the panel links to the full page with the same client and endpoint, and adds no page heading", async (t) => {
  stubAssistant(t);
  const endpoint = "77777777-7777-4777-8777-777777777777";
  window.history.replaceState(null, "", `/endpoints/${endpoint}?client_id=${CLIENT}&tab=alerts`);
  render(<AssistantWidget clients={clients} pathname={`/endpoints/${endpoint}`} />);

  fireEvent.click(launcher());
  const panel = await screen.findByRole("dialog", { name: "AI assistant" });
  await screen.findByLabelText("Ask about the selected client");
  assert.equal(screen.getByRole("link", { name: "Open full page" }).getAttribute("href"),
    `/assistant?client_id=${CLIENT}&endpoint_id=${endpoint}`);
  assert.equal(panel.querySelector("h1"), null);
});

test("a malformed endpoint segment is ignored instead of breaking the panel", async (t) => {
  stubAssistant(t);
  window.history.replaceState(null, "", "/endpoints/%E0");
  render(<AssistantWidget clients={clients} pathname="/endpoints/%E0" />);

  assert.equal(launcher().hasAttribute("aria-controls"), false, "nothing to control before the panel exists");
  fireEvent.click(launcher());
  const box = await screen.findByLabelText("Ask about the selected client") as HTMLTextAreaElement;
  assert.equal(box.value, "");
  assert.equal(screen.getByRole("link", { name: "Open full page" }).getAttribute("href"), "/assistant");
});

test("blocked storage degrades to a closed panel that still opens", async (t) => {
  stubAssistant(t);
  t.mock.method(Storage.prototype, "getItem", () => { throw new DOMException("blocked", "SecurityError"); });
  t.mock.method(Storage.prototype, "setItem", () => { throw new DOMException("blocked", "SecurityError"); });
  render(<AssistantWidget clients={clients} pathname="/alerts" />);

  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(screen.queryByRole("dialog"), null);
  fireEvent.click(launcher());
  assert.ok(await screen.findByRole("dialog", { name: "AI assistant" }));
});
