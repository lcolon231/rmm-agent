// SPDX-License-Identifier: AGPL-3.0-only

import type { NextRequest } from "next/server";

import { getDashboardSession } from "@/lib/dashboard-session";
import { getEndpointWake, requestEndpointWake } from "@/lib/wake";
import { handleGetWake, handleRequestWake } from "@/lib/wake-route-core";

export const dynamic = "force-dynamic";

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ endpointId: string }> },
) {
  const { endpointId } = await params;
  return handleGetWake(request, endpointId, { getSession: getDashboardSession, getEndpointWake });
}

export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ endpointId: string }> },
) {
  const { endpointId } = await params;
  return handleRequestWake(request, endpointId, { getSession: getDashboardSession, requestEndpointWake });
}
