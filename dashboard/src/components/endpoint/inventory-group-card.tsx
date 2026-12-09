// SPDX-License-Identifier: AGPL-3.0-only

import { ChevronRight } from "lucide-react";

import type { InventoryGroup, InventorySummaryRow } from "@/lib/inventory-summary-core";

import { cx, focusRing } from "../ui/cx";
import { toneStyles } from "../ui/status-badge";
import { InventorySectionDetail } from "./inventory-section-detail";
import { Panel } from "./section-header";

/**
 * Primary reading plus its detail lines. Text wraps only at spaces; anything
 * clamped or truncated keeps its full text in `title`, and the whole payload
 * is one click away in the expanded row.
 */
function RowValue({ row }: { row: InventorySummaryRow }) {
  // Colour is never the only signal: the tone's icon and the words travel with it.
  const tone = row.tone === null ? null : toneStyles[row.tone];
  const Icon = tone?.icon;
  return (
    <span className="block min-w-0 flex-1">
      <span data-tone={row.tone ?? undefined} className={cx("flex items-start gap-1.5", tone ? cx("font-semibold", tone.text) : "text-(--ink)")}>
        {Icon ? <Icon size={15} aria-hidden="true" className="mt-0.5 shrink-0" /> : null}
        <span title={row.title ?? row.value} className="line-clamp-2 min-w-0 break-words">
          {row.value}
        </span>
      </span>
      {row.detail.length ? (
        // Indented past the tone icon so the detail lines up under the words.
        <span className={cx("mt-0.5 block text-xs text-(--muted)", Icon && "pl-[21px]")}>
          {row.detail.map((line, index) => (
            <span key={index} title={line} className="block truncate">
              {line}
            </span>
          ))}
        </span>
      ) : null}
    </span>
  );
}

// The card is the container: below ~340px the label stacks over the value
// instead of squeezing it, so the layout follows the card, not the viewport.
const rowClass = "flex items-start gap-3 px-5 py-3 text-sm";
const rowBody = "flex min-w-0 flex-1 flex-col gap-0.5 @min-[340px]:flex-row @min-[340px]:gap-3";
const rowLabel = "shrink-0 text-[13px] text-(--muted) @min-[340px]:w-36";
const chevronSlot = "mt-[3px] size-3.5 shrink-0";

function RowBody({ row }: { row: InventorySummaryRow }) {
  return (
    <span className={rowBody}>
      <span className={rowLabel}>{row.label}</span>
      <RowValue row={row} />
    </span>
  );
}

/** One card per group; each reported section is a row that expands to its full reading. */
export function InventoryGroupCard({ endpointId, group }: { endpointId: string; group: InventoryGroup }) {
  return (
    <Panel title={group.title} className="@container min-w-0">
      <ul className="m-0 list-none divide-y divide-(--line) p-0">
        {group.rows.map((row) => (
          <li key={row.section}>
            {row.record === null ? (
              <div className={rowClass}>
                <RowBody row={row} />
                {/* Keeps values aligned with the rows that do have a chevron. */}
                <span aria-hidden="true" className={chevronSlot} />
              </div>
            ) : (
              <details className="group">
                <summary className={cx(rowClass, "cursor-pointer list-none hover:bg-(--fog) [&::-webkit-details-marker]:hidden", focusRing)}>
                  <RowBody row={row} />
                  <ChevronRight size={14} aria-hidden="true" className={cx(chevronSlot, "text-(--muted) transition-transform group-open:rotate-90")} />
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
