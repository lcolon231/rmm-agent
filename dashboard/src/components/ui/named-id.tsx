// SPDX-License-Identifier: AGPL-3.0-only

/** Monospace styling for a raw record ID. */
export const rawIdClass = "font-(family-name:--font-data) text-[13px] break-all";

/** A resolved name with its raw ID beneath, or the raw ID alone when the
 * record is gone or not visible to this operator. */
export function NamedId({ name, id }: { name: string | null; id: string }) {
  if (!name) return <span className={rawIdClass}>{id}</span>;
  return <span className="grid gap-0.5"><span>{name}</span><span className={`${rawIdClass} text-[12px] text-(--muted)`}>{id}</span></span>;
}
