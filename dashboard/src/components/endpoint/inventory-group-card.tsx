// SPDX-License-Identifier: AGPL-3.0-only

import { ChevronRight } from "lucide-react";

import type { InventoryGroup, InventorySummaryRow } from "@/lib/inventory-summary-core";

import { cx, focusRing } from "../ui/cx";
import { toneStyles } from "../ui/status-badge";
import { InventorySectionDetail } from "./inventory-section-detail";
import { Panel } from "./section-header";

function RowValue({ row }: { row: InventorySummaryRow }) {
  if (row.tone === null) return <span className="min-w-0 break-words text-(--ink)">{row.value}</span>;
  // Colour is never the only signal: the tone's icon and the words travel with it.
  const { text, icon: Icon } = toneStyles[row.tone];
  return (
    <span data-tone={row.tone} className={cx("inline-flex min-w-0 items-start gap-1.5 break-words font-semibold", text)}>
      <Icon size={15} aria-hidden="true" className="mt-0.5 shrink-0" />
      {row.value}
    </span>
  );
}

const rowGrid = "grid grid-cols-[minmax(0,8rem)_minmax(0,1fr)_14px] sm:grid-cols-[minmax(0,11rem)_minmax(0,1fr)_14px] items-start gap-3 px-5 py-3 text-sm";
const rowLabel = "text-[13px] text-(--muted)";

/** One card per group; each reported section is a row that expands to its full reading. */
export function InventoryGroupCard({ endpointId, group }: { endpointId: string; group: InventoryGroup }) {
  return (
    <Panel title={group.title} className="min-w-0">
      <ul className="m-0 list-none divide-y divide-(--line) p-0">
        {group.rows.map((row) => (
          <li key={row.section}>
            {row.record === null ? (
              <div className={rowGrid}>
                <span className={rowLabel}>{row.label}</span>
                <RowValue row={row} />
              </div>
            ) : (
              <details className="group">
                <summary className={cx(rowGrid, "cursor-pointer list-none hover:bg-(--fog) [&::-webkit-details-marker]:hidden", focusRing)}>
                  <span className={rowLabel}>{row.label}</span>
                  <RowValue row={row} />
                  <ChevronRight size={14} aria-hidden="true" className="mt-1 text-(--muted) transition-transform group-open:rotate-90" />
                </summary>
                <div className="border-t border-(--line) bg-(--fog)/40 px-5 py-4">
                  <InventorySectionDetail endpointId={endpointId} section={row.record} />
                </div>
              </details>
            )}
          </li>
        ))}
      </ul>
    </Panel>
  );
}
