// SPDX-License-Identifier: AGPL-3.0-only

import {
  sectionLabel,
  statusLabel,
  statusTone,
  type InventorySectionRecord,
  type InventorySectionStatus,
} from "./inventory-core";

/**
 * The endpoint inventory page groups its sections into three cards — Hardware,
 * Protection, Software — with one summary line per section, instead of one
 * full-payload tile per section. The full payload stays one click away.
 */

/** Mirrors the dashboard's fixed status vocabulary (`StatusBadge`). */
export type SummaryTone = "ok" | "warn" | "crit" | "off";

export type InventoryGroupId = "hardware" | "protection" | "software" | "other";

export type InventorySummaryRow = {
  section: string;
  label: string;
  /** Short primary reading of the section, or why there is none. */
  value: string;
  /** Secondary lines under the value (free space, primary IP, one per administrator). */
  detail: string[];
  /** The raw string, when `value` is a cleaned-up version of it (CPU trademark marks). */
  title: string | null;
  /**
   * Health judgement, set only where the schema defines one (antivirus off,
   * system volume unencrypted, ...). Hardware and software rows have none, so
   * a reading is never coloured green merely for having been collected.
   */
  tone: SummaryTone | null;
  /** `null` when the section has never been reported. */
  record: InventorySectionRecord | null;
};

export type InventoryGroup = { id: InventoryGroupId; title: string; rows: InventorySummaryRow[] };

const GROUPS: { id: InventoryGroupId; title: string; sections: [string, string][] }[] = [
  {
    id: "hardware",
    title: "Hardware",
    sections: [
      ["system", "Model"],
      ["cpu", "Processor"],
      ["memory", "Memory"],
      ["storage", "Storage"],
      ["network", "Network"],
    ],
  },
  {
    id: "protection",
    title: "Protection",
    sections: [
      ["security_bitlocker", "Disk encryption (BitLocker)"],
      ["security_defender", "Antivirus (Defender)"],
      ["security_secure_boot", "Secure Boot"],
      ["security_tpm", "Security chip (TPM)"],
      ["local_administrators", "Local administrators"],
    ],
  },
  {
    id: "software",
    title: "Software",
    sections: [
      ["installed_software", "Installed applications"],
      ["installed_packages", "Managed packages"],
      ["windows_updates", "Windows Updates"],
    ],
  },
];

/** Defender's own default for "signatures out of date" (AVSignatureDue). */
export const STALE_SIGNATURE_HOURS = 7 * 24;

type Payload = Record<string, unknown>;

function text(value: unknown): string | null {
  return typeof value === "string" && value.trim() !== "" ? value.trim() : null;
}

function count(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : null;
}

function list(value: unknown): Payload[] {
  return Array.isArray(value) ? value.filter((item): item is Payload => item !== null && typeof item === "object") : [];
}

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

/** Binary units labelled the way Windows labels them (GB, TB). */
export function formatCapacity(bytes: number): string {
  const gib = bytes / 1024 ** 3;
  if (gib >= 1024) return `${(gib / 1024).toFixed(1).replace(/\.0$/, "")} TB`;
  if (gib >= 10) return `${Math.round(gib)} GB`;
  if (gib >= 1) return `${gib.toFixed(1).replace(/\.0$/, "")} GB`;
  return `${Math.round(bytes / 1024 ** 2)} MB`;
}

function joined(parts: (string | null)[]): string | null {
  const present = parts.filter((part): part is string => part !== null);
  return present.length ? present.join(" · ") : null;
}

type Reading = { value: string | null; tone: SummaryTone | null; detail?: string[]; title?: string | null };
type Blocked = { value: string; tone: SummaryTone };

function lines(detail: (string | null)[]): string[] {
  return detail.filter((line): line is string => line !== null);
}

const plain = (value: string | null, detail: (string | null)[] = []): Reading => ({ value, tone: null, detail: lines(detail) });

function isSystemMount(mount: string | null): boolean {
  return mount !== null && /^c:\\?$/i.test(mount);
}

/** "HP" + "HP OmniBook X" reads "HP OmniBook X", not "HP HP OmniBook X". */
function modelName(manufacturer: string | null, model: string | null): string | null {
  if (manufacturer && model) {
    const lower = model.toLowerCase();
    const prefix = manufacturer.toLowerCase();
    return lower === prefix || lower.startsWith(`${prefix} `) ? model : `${manufacturer} ${model}`;
  }
  return model ?? manufacturer;
}

/** Display only: "Intel(R) Core(TM) Ultra 7" reads "Intel Core Ultra 7"; the raw name stays in `title`. */
export function cleanProcessorName(name: string): string {
  return name.replace(/\((?:R|TM|C)\)|[®™©]/gi, "").replace(/\s+/g, " ").trim();
}

/** Administrators listed one per line; past this the rest are a count, the full list one click away. */
const ADMIN_LINES = 5;

const SUMMARIES: Record<string, (payload: Payload) => Reading> = {
  system: (p) => {
    const name = modelName(text(p.manufacturer), text(p.model));
    return name ? plain(name, [text(p.chassis)]) : plain(text(p.chassis));
  },

  cpu: (p) => {
    const physical = count(p.physical_cores);
    const logical = count(p.logical_cores);
    const cores = physical !== null ? `${plural(physical, "core")}${logical !== null && logical !== physical ? ` / ${logical} threads` : ""}` : null;
    const raw = text(p.name);
    const name = raw ? cleanProcessorName(raw) || raw : null;
    // With no name the core count is the only reading, so it moves up.
    if (name === null) return plain(cores);
    return { ...plain(name, [cores]), title: name !== raw ? raw : null };
  },

  memory: (p) => {
    const total = count(p.total_bytes);
    const modules = list(p.modules).length;
    return plain(joined([total !== null ? formatCapacity(total) : null, modules ? plural(modules, "module") : null]));
  },

  storage: (p) => {
    const disks = list(p.disks);
    const size = disks.reduce((sum, disk) => sum + (count(disk.size_bytes) ?? 0), 0);
    const system = list(p.volumes).find((volume) => isSystemMount(text(volume.mount_point)));
    const free = system ? count(system.free_bytes) : null;
    const total = system ? count(system.size_bytes) : null;
    const disksLine = disks.length ? joined([plural(disks.length, "disk"), size ? formatCapacity(size) : null]) : null;
    const systemLine = free !== null && total !== null ? `C: ${formatCapacity(free)} free of ${formatCapacity(total)}` : null;
    return disksLine ? plain(disksLine, [systemLine]) : plain(systemLine);
  },

  network: (p) => {
    const adapters = list(p.adapters);
    const address = adapters
      .flatMap((adapter) => (Array.isArray(adapter.addresses) ? adapter.addresses : []))
      .map(text)
      .find((candidate) => candidate !== null && /^\d{1,3}(\.\d{1,3}){3}$/.test(candidate));
    return adapters.length ? plain(plural(adapters.length, "adapter"), [address ?? null]) : plain(address ?? null);
  },

  security_bitlocker: (p) => {
    const volumes = list(p.volumes);
    if (!volumes.length) return { value: "No volumes reported", tone: "off" };
    const system = volumes.find((volume) => volume.is_system_volume === true) ?? volumes.find((volume) => isSystemMount(text(volume.mount_point)));
    const unprotected = volumes.filter((volume) => volume.protection_status === "off").length;
    if (!system) return { value: unprotected ? `${unprotected} of ${plural(volumes.length, "volume")} unprotected` : "System volume not identified", tone: "off" };
    const mount = text(system.mount_point) ?? "system volume";
    if (system.protection_status === "off") return { value: `Off on ${mount}`, tone: "crit" };
    if (system.protection_status !== "on") return { value: `Unknown on ${mount}`, tone: "off" };
    if (unprotected) return { value: `On for ${mount}; ${unprotected} other ${unprotected === 1 ? "volume" : "volumes"} off`, tone: "warn" };
    return { value: volumes.length > 1 ? `On, all ${volumes.length} volumes` : `On (${mount})`, tone: "ok" };
  },

  security_defender: (p) => {
    const others = Array.isArray(p.third_party_products) ? p.third_party_products.map(text).filter(Boolean) : [];
    switch (p.provider_state) {
      case "disabled":
        return { value: "Off", tone: "crit", detail: ["No active antivirus"] };
      case "active": {
        if (p.realtime_protection_enabled === false) return { value: "On", tone: "warn", detail: ["Real-time protection is off"] };
        const age = count(p.antivirus_signature_age_hours);
        if (age === null) return { value: "On", tone: "ok" };
        const days = Math.floor(age / 24);
        if (age > STALE_SIGNATURE_HOURS) return { value: "On", tone: "warn", detail: [`Signatures ${plural(days, "day")} old`] };
        return { value: "On", tone: "ok", detail: [`Signatures ${days < 1 ? "< 1 day" : plural(days, "day")} old`] };
      }
      case "passive":
      case "third_party":
        return others.length
          ? { value: "Standing down", tone: "ok", detail: [`For ${others.join(", ")}`] }
          : { value: "Standing down", tone: "off", detail: ["Primary antivirus not identified"] };
      default:
        return { value: "Role could not be determined", tone: "off" };
    }
  },

  security_secure_boot: (p) => {
    if (p.enabled === true) return { value: "On", tone: "ok" };
    if (p.enabled === false) return { value: "Off", tone: "warn" };
    return { value: "Unknown", tone: "off" };
  },

  security_tpm: (p) => {
    const version = text(p.spec_version)?.split(",")[0]?.trim() ?? null;
    if (p.present === false) return { value: "Not present", tone: "warn" };
    if (p.ready === true) return { value: `Ready${version ? ` (${version})` : ""}`, tone: "ok" };
    if (p.present === true) return { value: `Present, not ready${version ? ` (${version})` : ""}`, tone: "warn" };
    return { value: "Unknown", tone: "off" };
  },

  local_administrators: (p) => {
    const names = list(p.members).map((member) => text(member.name)).filter((name): name is string => name !== null);
    if (!names.length) return { value: "No members reported", tone: "off" };
    // Who should be an administrator is site policy, so membership is shown, not judged.
    const shown = names.length > ADMIN_LINES ? names.slice(0, ADMIN_LINES - 1) : names;
    const rest = names.length - shown.length;
    return plain(plural(names.length, "member"), [...shown, rest ? `+${rest} more` : null]);
  },

  installed_software: (p) => plain(plural(list(p.entries).length, "application")),

  installed_packages: (p) => {
    const installed = list(p.installed).length;
    const upgradable = list(p.upgradable).length;
    return plain(joined([plural(installed, "package"), upgradable ? `${upgradable} with upgrades` : "all current", text(p.source)]));
  },

  windows_updates: (p) => {
    const missing = list(p.missing).length;
    return {
      value: joined([missing ? `${plural(missing, "update")} missing` : "No missing updates", p.reboot_required === true ? "restart pending" : null]),
      tone: missing ? "warn" : "ok",
    };
  },
};

/** Why a non-`ok` section has no trustworthy reading. */
function statusReading(status: InventorySectionStatus): Blocked | null {
  if (statusTone(status) === "failed") return { value: statusLabel(status), tone: "crit" };
  if (status === "unsupported") return { value: "Not supported on this endpoint", tone: "off" };
  return null;
}

export function summarizeSection(record: InventorySectionRecord): Omit<InventorySummaryRow, "label" | "record"> {
  const blocked = statusReading(record.status);
  if (blocked) return { section: record.section, ...blocked, detail: [], title: null };
  const summarize = SUMMARIES[record.section];
  const reading = summarize ? summarize(record.payload ?? {}) : plain(null);
  return {
    section: record.section,
    value: reading.value ?? "No details reported",
    tone: reading.tone,
    detail: reading.value === null ? [] : (reading.detail ?? []),
    title: reading.title ?? null,
  };
}

/**
 * Sections in the order operators read them. Sections that never reported
 * keep their row, so a coverage gap shows where the reading would be; sections
 * this page does not know yet land in "Other" rather than disappearing.
 */
export function groupInventory(sections: InventorySectionRecord[], missing: string[]): InventoryGroup[] {
  const bySection = new Map(sections.map((record) => [record.section, record]));
  const missingSet = new Set(missing);
  const placed = new Set<string>();

  const row = (section: string, label: string): InventorySummaryRow | null => {
    placed.add(section);
    const record = bySection.get(section);
    if (record) return { ...summarizeSection(record), label, record };
    if (missingSet.has(section)) return { section, label, value: "Never reported", tone: "off", detail: [], title: null, record: null };
    return null;
  };

  const groups: InventoryGroup[] = GROUPS.map(({ id, title, sections: entries }) => ({
    id,
    title,
    rows: entries.map(([section, label]) => row(section, label)).filter((r): r is InventorySummaryRow => r !== null),
  }));

  const leftovers = [...sections.map((record) => record.section), ...missing].filter((section) => !placed.has(section));
  const other = [...new Set(leftovers)]
    .map((section) => row(section, sectionLabel(section)))
    .filter((r): r is InventorySummaryRow => r !== null);
  if (other.length) groups.push({ id: "other", title: "Other", rows: other });

  return groups.filter((group) => group.rows.length > 0);
}
