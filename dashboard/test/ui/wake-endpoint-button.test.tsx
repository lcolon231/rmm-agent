// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { mock, test } from "node:test";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { AppRouterContext, type AppRouterInstance } from "next/dist/shared/lib/app-router-context.shared-runtime";

import { WakeEndpointButton } from "@/components/wake-endpoint-button";
import { WAKE_PREREQUISITES_URL, type WakeStatusData } from "@/lib/wake-core";

const pendingWake = {
  id: "wake-1",
  status: "pending",
  proxies: [{ agent_id: "p1", hostname: "FRONT-DESK", command_id: "c1" }],
  mac_count: 1,
  created_at: "2026-11-28T12:00:00Z",
  decided_at: null,
} as const;

function renderButton(props: { status?: string; trustState?: string; initialWake?: WakeStatusData | null }) {
  const refresh = mock.fn();
  const router = { refresh, push: mock.fn(), replace: mock.fn(), back: mock.fn(), forward: mock.fn(), prefetch: mock.fn() };
  render(
    <AppRouterContext.Provider value={router as unknown as AppRouterInstance}>
      <WakeEndpointButton endpointId="agent/1" status={props.status ?? "offline"} trustState={props.trustState ?? "active"} initialWake={props.initialWake} />
    </AppRouterContext.Provider>,
  );
  return { refresh };
}

test("Wake posts to the same-origin BFF route, then shows which proxy sent it", async (t) => {
  const fetchMock = t.mock.method(globalThis, "fetch", async (_url: string, init?: RequestInit) =>
    init?.method === "POST"
      ? Response.json({ wake: pendingWake }, { status: 201 })
      : Response.json({ wake: { available: false, reason: "wake_already_pending", latest: pendingWake } }),
  );
  renderButton({ initialWake: { available: true, reason: null, latest: null } });

  fireEvent.click(screen.getByRole("button", { name: "Wake" }));

  await waitFor(() => assert.ok(screen.getByText("Wake sent via FRONT-DESK, waiting for heartbeat…")));
  const [url, init] = fetchMock.mock.calls[0].arguments as [string, RequestInit];
  assert.equal(url, "/api/endpoints/agent%2F1/wake");
  assert.equal(init.method, "POST");
  assert.equal(screen.queryByRole("button", { name: "Wake" }), null);
});

test("a disabled Wake says why and sends nothing", async (t) => {
  const fetchMock = t.mock.method(globalThis, "fetch", async () => Response.json({}));
  renderButton({ initialWake: { available: false, reason: "wake_no_mac_known", latest: null } });
  const button = screen.getByRole("button", { name: "Wake" }) as HTMLButtonElement;
  assert.equal(button.disabled, true);
  assert.ok(screen.getByText(/Collect inventory the next time it is online/));
  fireEvent.click(button);
  assert.equal(fetchMock.mock.callCount(), 0);
});

test("an online endpoint shows no Wake control", () => {
  renderButton({ status: "online", initialWake: { available: false, reason: "wake_target_online", latest: null } });
  assert.equal(screen.queryByRole("button", { name: "Wake" }), null);
});

test("No response links to the endpoint prerequisites", () => {
  renderButton({ initialWake: { available: true, reason: null, latest: { ...pendingWake, status: "no_response", proxies: [...pendingWake.proxies] } } });
  assert.match(screen.getByRole("alert").textContent ?? "", /No response/);
  assert.equal(screen.getByRole("link", { name: "Check the endpoint prerequisites" }).getAttribute("href"), WAKE_PREREQUISITES_URL);
});

test("without initial data the control reads availability itself", async (t) => {
  t.mock.method(globalThis, "fetch", async () =>
    Response.json({ wake: { available: false, reason: "wake_no_proxy_online", latest: null } }));
  renderButton({});
  await waitFor(() => assert.ok(screen.getByText(/No other endpoint in this site is online/)));
});
