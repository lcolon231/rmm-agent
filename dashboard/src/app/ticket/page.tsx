// SPDX-License-Identifier: AGPL-3.0-only
import type { Metadata } from "next";
import { SupportTicketForm } from "@/components/support-ticket-form";

export const metadata: Metadata = { title: "NodeLink Support", robots: { index: false, follow: false }, referrer: "no-referrer" };
export default function TicketPage() { return <SupportTicketForm />; }
