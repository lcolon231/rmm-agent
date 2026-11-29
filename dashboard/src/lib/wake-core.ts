// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Wake an offline endpoint through same-site wake proxies (issue #369).
 *
 * The server decides whether a wake is possible and reports a reason code
 * (`GET /api/v1/endpoints/{id}/wake`). This core allowlists that answer and
 * turns it, together with the endpoint's status and trust state, into what the
 * Wake control shows. A proxy only ever reports "packet sent"; the wake is
 * done when the target's own heartbeat arrives, so the pending state waits on
 * that, never on a command result.
 */

export const WAKE_PREREQUISITES_URL =
  "https://github.com/lcolon231/rmm-agent/blob/main/docs/WAKE-ON-LAN.md#endpoint-prerequisites";

const REASONS = [
  "wake_not_authorized",
  "wake_target_revoked",
  "wake_target_online",
  "wake_no_mac_known",
  "wake_no_proxy_online",
  "wake_already_pending",
] as const;
export type WakeReason = (typeof REASONS)[number];

const OUTCOMES = ["pending", "succeeded", "no_response"] as const;
export type WakeOutcome = (typeof OUTCOMES)[number];

export type WakeProxy = { agent_id: string; hostname: string; command_id: string };

export type WakeRecord = {
  id: string;
  status: WakeOutcome;
  proxies: WakeProxy[];
  mac_count: number;
  created_at: string;
  decided_at: string | null;
};

export type WakeStatusData = { available: boolean; reason: WakeReason | null; latest: WakeRecord | null };

export type WakeNotice = { text: string; href: string };

export type WakeAction =
  | { kind: "hidden" }
  | { kind: "available"; notice: WakeNotice | null }
  | { kind: "disabled"; reason: string; notice: WakeNotice | null }
  | { kind: "pending"; message: string };

const DISABLED_REASONS: Record<Exclude<WakeReason, "wake_target_online" | "wake_target_revoked" | "wake_already_pending">, string> = {
  wake_not_authorized: "Your role cannot wake endpoints.",
  wake_no_mac_known:
    "NodeLink has no MAC address for this endpoint. Collect inventory the next time it is online.",
  wake_no_proxy_online: "No other endpoint in this site is online to send the wake.",
};

const NO_RESPONSE: WakeNotice = {
  text: "No response: the endpoint did not check in before the wake timed out.",
  href: WAKE_PREREQUISITES_URL,
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function proxyFromUnknown(raw: unknown): WakeProxy | null {
  if (!isRecord(raw)) return null;
  const { agent_id, hostname, command_id } = raw;
  if (typeof agent_id !== "string" || typeof hostname !== "string" || typeof command_id !== "string") return null;
  return { agent_id, hostname, command_id };
}

export function wakeFromUnknown(raw: unknown): WakeRecord | null {
  if (!isRecord(raw)) return null;
  const { id, status, proxies, mac_count, created_at, decided_at } = raw;
  if (typeof id !== "string" || !OUTCOMES.includes(status as WakeOutcome)) return null;
  if (!Array.isArray(proxies) || typeof mac_count !== "number" || typeof created_at !== "string") return null;
  if (decided_at !== null && typeof decided_at !== "string") return null;
  const parsed = proxies.map(proxyFromUnknown);
  if (parsed.some((proxy) => proxy === null)) return null;
  return {
    id,
    status: status as WakeOutcome,
    proxies: parsed as WakeProxy[],
    mac_count,
    created_at,
    decided_at,
  };
}

export function wakeStatusFromUnknown(raw: unknown): WakeStatusData | null {
  if (!isRecord(raw) || typeof raw.available !== "boolean") return null;
  const reason = raw.reason;
  if (reason !== null && !REASONS.includes(reason as WakeReason)) return null;
  const latest = raw.latest === null ? null : wakeFromUnknown(raw.latest);
  if (raw.latest !== null && latest === null) return null;
  return { available: raw.available, reason: reason as WakeReason | null, latest };
}

/** What the Wake control shows for one endpoint. */
export function decideWakeAction(input: {
  status: string;
  trustState: string;
  wake: WakeStatusData | null;
}): WakeAction {
  if (input.trustState === "revoked" || input.status === "online") return { kind: "hidden" };
  const { wake } = input;
  if (wake === null) {
    return { kind: "disabled", reason: "Wake availability could not be loaded.", notice: null };
  }
  if (wake.reason === "wake_target_online" || wake.reason === "wake_target_revoked") return { kind: "hidden" };
  if (wake.latest?.status === "pending") {
    const via = wake.latest.proxies.map((proxy) => proxy.hostname).join(", ");
    return { kind: "pending", message: `Wake sent via ${via}, waiting for heartbeat…` };
  }
  const notice = wake.latest?.status === "no_response" ? NO_RESPONSE : null;
  if (wake.reason === null) return { kind: "available", notice };
  if (wake.reason === "wake_already_pending") {
    // Pending without a readable latest wake: nothing to wait on visibly.
    return { kind: "disabled", reason: "A wake is already pending for this endpoint.", notice };
  }
  return { kind: "disabled", reason: DISABLED_REASONS[wake.reason], notice };
}

/** Operator-facing text for a refused wake request. */
export function wakeRequestErrorMessage(code: string | null, status: number): string {
  if (code === "wake_already_pending") return "A wake is already pending for this endpoint.";
  if (code === "wake_target_online") return "This endpoint is already online.";
  if (code === "wake_target_revoked") return "A revoked endpoint cannot be woken.";
  if (code === "wake_no_mac_known") return DISABLED_REASONS.wake_no_mac_known;
  if (code === "wake_no_proxy_online") return DISABLED_REASONS.wake_no_proxy_online;
  if (code === "approval_required") return "Waking this endpoint needs an approval first.";
  if (status === 404) return "The endpoint was not found or is outside your client access.";
  if (status === 403) return DISABLED_REASONS.wake_not_authorized;
  return "The wake could not be sent. Try again.";
}
