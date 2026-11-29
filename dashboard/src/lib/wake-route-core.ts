// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Route cores for waking an offline endpoint (issue #369).
 *
 * Role floors mirror `server/app/api/management.py`: reading wake
 * availability is readonly, requesting a wake is operator. Both answers are
 * re-parsed through the wake allowlist in `wake-core.ts`.
 */

import {
  authorizeSession,
  isSameOriginRequest,
  json,
  upstreamError,
  type GetSession,
} from "./bff-route-core.ts";
import { wakeFromUnknown, wakeRequestErrorMessage, wakeStatusFromUnknown } from "./wake-core.ts";

type EndpointCall = (sessionToken: string, endpointId: string) => Promise<unknown>;

const STATUS_UNAVAILABLE = "Wake availability is unavailable.";
const WAKE_FAILED = "The wake could not be sent. Try again.";
const passthroughStatuses = new Set([401, 403, 404, 409, 429, 503]);

export async function handleGetWake(
  _request: Request,
  endpointId: string,
  deps: { getSession: GetSession; getEndpointWake: EndpointCall },
): Promise<Response> {
  const auth = await authorizeSession(deps.getSession, {
    minRole: "readonly",
    signedOut: "Sign in to view wake availability.",
    forbidden: "Your role cannot view wake availability.",
  });
  if (auth instanceof Response) return auth;
  try {
    const wake = wakeStatusFromUnknown(await deps.getEndpointWake(auth.sessionToken, endpointId));
    return wake ? json({ wake }) : json({ error: STATUS_UNAVAILABLE }, 502);
  } catch (error) {
    const status = upstreamError(error)?.status;
    return json({ error: STATUS_UNAVAILABLE }, status === 401 || status === 404 ? status : 502);
  }
}

export async function handleRequestWake(
  request: Request,
  endpointId: string,
  deps: { getSession: GetSession; requestEndpointWake: EndpointCall },
): Promise<Response> {
  if (!isSameOriginRequest(request)) return json({ error: "Wake request was rejected." }, 403);
  const auth = await authorizeSession(deps.getSession, {
    minRole: "operator",
    signedOut: "Sign in to wake endpoints.",
    forbidden: "Your role cannot wake endpoints.",
  });
  if (auth instanceof Response) return auth;
  try {
    const wake = wakeFromUnknown(await deps.requestEndpointWake(auth.sessionToken, endpointId));
    return wake ? json({ wake }, 201) : json({ error: WAKE_FAILED }, 502);
  } catch (error) {
    const upstream = upstreamError(error);
    if (!upstream) return json({ error: WAKE_FAILED }, 502);
    const status = passthroughStatuses.has(upstream.status) ? upstream.status : 502;
    return json({ error: wakeRequestErrorMessage(upstream.code, upstream.status) }, status);
  }
}
