// SPDX-License-Identifier: AGPL-3.0-only

import "server-only";

import { nodelinkApiRequest } from "@/lib/nodelink-api";

/** Wake availability and the latest wake for one endpoint (issue #369). */
export async function getEndpointWake(sessionToken: string, endpointId: string): Promise<unknown> {
  return nodelinkApiRequest<unknown>(`/api/v1/endpoints/${encodeURIComponent(endpointId)}/wake`, {
    method: "GET",
    sessionToken,
  });
}

/** Ask NodeLink to wake an offline endpoint through same-site wake proxies. */
export async function requestEndpointWake(sessionToken: string, endpointId: string): Promise<unknown> {
  return nodelinkApiRequest<unknown>(`/api/v1/endpoints/${encodeURIComponent(endpointId)}/wake`, {
    body: JSON.stringify({}),
    headers: { "Content-Type": "application/json" },
    method: "POST",
    sessionToken,
  });
}
