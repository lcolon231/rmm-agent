// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Pure helpers behind the New schedule drawer and the schedule list (issue #358).
 *
 * Hiding a script here is a convenience; the management service refuses a
 * schedule pinned to an unapproved or retired version on its own.
 */

import type { ScheduledTaskTargetType } from "./scheduled-tasks-core.ts";
import type { ScriptItem, ScriptLanguage } from "./script-library-core.ts";

/** Library scripts a schedule may run unattended for the given kind. Scripts
 * with a required parameter are left out: schedules carry no parameter values. */
export function schedulableScripts(items: readonly ScriptItem[], kind: ScriptLanguage): ScriptItem[] {
  return items.filter((item) =>
    item.deprecated_at === null
    && item.latest.review?.state === "approved"
    && item.latest.language === kind
    && !item.latest.parameters.some((parameter) => parameter.required));
}

export type ScheduleFrequency = "daily" | "weekly" | "monthly" | "yearly";

/** What the drawer's "When it runs" fields hold. `time` is "HH:MM" as an
 * `<input type="time">` gives it; weekday is 0 (Sunday) to 6. */
export type ScheduleRecurrence = {
  frequency: ScheduleFrequency;
  time: string;
  weekday: number;
  dayOfMonth: number;
  month: number;
};

export const DEFAULT_RECURRENCE: ScheduleRecurrence = { frequency: "daily", time: "09:00", weekday: 1, dayOfMonth: 1, month: 1 };

export const WEEKDAY_NAMES = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"] as const;

export const MONTH_NAMES = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"] as const;

/** Monthly runs stop at the 28th so no month is skipped. */
export const LAST_MONTHLY_DAY = 28;

/** Days a yearly run may land on in the given month (1-12). February stops
 * at the 28th so the schedule still runs in non-leap years. */
export function daysInMonth(month: number): number {
  return month === 2 ? 28 : [4, 6, 9, 11].includes(month) ? 30 : 31;
}

/** The five-field cron expression the API stores for a recurrence, or null
 * when a field is out of range (an empty or partial time, for one). */
export function recurrenceToCron(recurrence: ScheduleRecurrence): string | null {
  const match = /^(\d{2}):(\d{2})$/.exec(recurrence.time);
  if (!match) return null;
  const hour = Number(match[1]);
  const minute = Number(match[2]);
  if (hour > 23 || minute > 59) return null;
  const at = `${minute} ${hour}`;
  switch (recurrence.frequency) {
    case "daily":
      return `${at} * * *`;
    case "weekly":
      return inRange(recurrence.weekday, 0, 6) ? `${at} * * ${recurrence.weekday}` : null;
    case "monthly":
      return inRange(recurrence.dayOfMonth, 1, LAST_MONTHLY_DAY) ? `${at} ${recurrence.dayOfMonth} * *` : null;
    case "yearly":
      return inRange(recurrence.month, 1, 12) && inRange(recurrence.dayOfMonth, 1, daysInMonth(recurrence.month))
        ? `${at} ${recurrence.dayOfMonth} ${recurrence.month} *`
        : null;
  }
}

/** A cron expression in words, such as "Weekly on Monday at 09:00", or null
 * for a shape the drawer does not build (ranges, steps, lists, names). */
export function cronToWords(cron: string): string | null {
  const fields = cron.trim().split(/\s+/);
  if (fields.length !== 5) return null;
  const [minute, hour, day, month, weekday] = fields.map((field) => (field === "*" ? "*" : /^\d+$/.test(field) ? Number(field) : null));
  if ([minute, hour, day, month, weekday].includes(null) || minute === "*" || !inRange(minute as number, 0, 59)) return null;
  const mm = String(minute).padStart(2, "0");
  if (hour === "*") return day === "*" && month === "*" && weekday === "*" ? `Hourly at :${mm}` : null;
  if (!inRange(hour as number, 0, 23)) return null;
  const at = `at ${String(hour).padStart(2, "0")}:${mm}`;
  if (day === "*" && month === "*" && weekday === "*") return `Daily ${at}`;
  if (day === "*" && month === "*") return inRange(weekday as number, 0, 6) ? `Weekly on ${WEEKDAY_NAMES[weekday as number]} ${at}` : null;
  if (weekday !== "*" || day === "*") return null;
  if (month === "*") return inRange(day as number, 1, 31) ? `Monthly on day ${day} ${at}` : null;
  return inRange(month as number, 1, 12) && inRange(day as number, 1, 31) ? `Yearly on ${MONTH_NAMES[(month as number) - 1]} ${day} ${at}` : null;
}

function inRange(value: number, low: number, high: number): boolean {
  return Number.isInteger(value) && value >= low && value <= high;
}

/** The part of the client navigation response the site picker needs. */
export type NavigationClients = {
  items: ReadonlyArray<{ name: string; sites: ReadonlyArray<{ id: string; name: string }> }>;
};

export type ScheduleOption = { id: string; label: string };

export type SiteOptionGroup = { client: string; options: ScheduleOption[] };

/** Visible sites grouped by client, labelled "Client — Site" so same-named
 * sites at different clients stay distinguishable. Clients without sites are dropped. */
export function siteOptionGroups(navigation: NavigationClients): SiteOptionGroup[] {
  return navigation.items
    .filter((client) => client.sites.length > 0)
    .map((client) => ({
      client: client.name,
      options: client.sites.map((site) => ({ id: site.id, label: `${client.name} — ${site.name}` })),
    }));
}

/** What the schedules page loads for the drawer's pickers and for naming
 * targets and scripts. Each is null when it could not be loaded. */
export type ScheduleSources = {
  scripts: ScriptItem[] | null;
  sites: SiteOptionGroup[] | null;
  endpoints: ScheduleOption[] | null;
};

export const NO_SCHEDULE_SOURCES: ScheduleSources = { scripts: null, sites: null, endpoints: null };

/** Display names by id. Only each script's latest version is known from the
 * list API, so a schedule pinned to an older version falls back to its raw ID. */
export function scheduleDisplayNames(sources: ScheduleSources) {
  const sites = new Map((sources.sites ?? []).flatMap((group) => group.options).map((site) => [site.id, site.label]));
  const endpoints = new Map((sources.endpoints ?? []).map((endpoint) => [endpoint.id, endpoint.label]));
  const scripts = new Map((sources.scripts ?? []).map((item) => [item.latest.id, `${item.name} · v${item.latest.version}`]));
  return {
    target: (targetType: ScheduledTaskTargetType, id: string) => (targetType === "site" ? sites : endpoints).get(id) ?? null,
    script: (versionId: string) => scripts.get(versionId) ?? null,
  };
}
