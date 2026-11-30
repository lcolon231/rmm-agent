// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import test from "node:test";

import type { InventorySectionRecord } from "../src/lib/inventory-core.ts";
import { formatCapacity, groupInventory, summarizeSection } from "../src/lib/inventory-summary-core.ts";

function record(section: string, payload: Record<string, unknown>, overrides: Partial<InventorySectionRecord> = {}): InventorySectionRecord {
  return {
    id: `snap-${section}`,
    agent_id: "agent-1",
    section,
    status: "ok",
    collected_at: "2026-11-30T06:00:00Z",
    received_at: "2026-11-30T06:00:05Z",
    byte_size: 512,
    payload,
    ...overrides,
  } as InventorySectionRecord;
}

const GiB = 1024 ** 3;

test("hardware rows read as one line and carry no health tone", () => {
  assert.deepEqual(summarizeSection(record("system", { manufacturer: "Dell Inc.", model: "PowerEdge T350", chassis: "Tower" })), {
    section: "system",
    value: "Dell Inc. PowerEdge T350 · Tower",
    tone: null,
  });
  assert.equal(
    summarizeSection(record("cpu", { name: "Intel Xeon E-2314", physical_cores: 4, logical_cores: 4 })).value,
    "Intel Xeon E-2314 · 4 cores",
  );
  assert.equal(summarizeSection(record("memory", { total_bytes: 32 * GiB, modules: [{}, {}] })).value, "32 GB · 2 modules");
  assert.equal(
    summarizeSection(
      record("storage", {
        disks: [{ size_bytes: 480 * GiB }],
        volumes: [{ mount_point: "C:\\", size_bytes: 476 * GiB, free_bytes: 120 * GiB }],
      }),
    ).value,
    "1 disk, 480 GB · C: 120 GB free of 476 GB",
  );
  assert.equal(
    summarizeSection(record("network", { adapters: [{ addresses: ["fe80::1", "10.0.0.5"] }, { addresses: [] }] })).value,
    "2 adapters · 10.0.0.5",
  );
});

test("Defender that is switched off is critical; standing down for a named product is not", () => {
  assert.equal(summarizeSection(record("security_defender", { provider_state: "disabled" })).tone, "crit");
  assert.deepEqual(
    summarizeSection(record("security_defender", { provider_state: "third_party", third_party_products: ["Sophos"] })),
    { section: "security_defender", value: "Standing down for Sophos", tone: "ok" },
  );
  // Without a named primary there is nothing to vouch for, so it is not green.
  assert.equal(summarizeSection(record("security_defender", { provider_state: "passive" })).tone, "off");
  assert.equal(summarizeSection(record("security_defender", { provider_state: "active", realtime_protection_enabled: false })).tone, "warn");
  assert.equal(summarizeSection(record("security_defender", { provider_state: "active", antivirus_signature_age_hours: 24 * 9 })).value, "On, signatures 9 days old");
  assert.equal(summarizeSection(record("security_defender", { provider_state: "active", antivirus_signature_age_hours: 3 })).tone, "ok");
});

test("BitLocker judges the system volume and still flags unprotected data volumes", () => {
  assert.deepEqual(
    summarizeSection(record("security_bitlocker", { volumes: [{ mount_point: "C:", protection_status: "off", is_system_volume: true }] })),
    { section: "security_bitlocker", value: "Off on C:", tone: "crit" },
  );
  assert.equal(
    summarizeSection(
      record("security_bitlocker", {
        volumes: [
          { mount_point: "C:", protection_status: "on", is_system_volume: true },
          { mount_point: "D:", protection_status: "off" },
        ],
      }),
    ).tone,
    "warn",
  );
  assert.equal(summarizeSection(record("security_bitlocker", { volumes: [{ mount_point: "C:", protection_status: "on" }] })).value, "On (C:)");
});

test("Secure Boot, TPM and administrators read plainly", () => {
  assert.equal(summarizeSection(record("security_secure_boot", { enabled: false, firmware_type: "uefi" })).tone, "warn");
  assert.equal(summarizeSection(record("security_tpm", { present: true, ready: true, spec_version: "2.0, 0, 1.59" })).value, "Ready (2.0)");
  assert.equal(summarizeSection(record("security_tpm", { present: false })).tone, "warn");
  assert.equal(
    summarizeSection(record("local_administrators", { members: [{ name: "Administrator" }, { name: "CORP\\Domain Admins" }, { name: "it-admin" }] })).value,
    "3 members: Administrator, CORP\\Domain Admins, +1",
  );
});

test("a section that could not be read never shows a reading", () => {
  const denied = summarizeSection(record("security_bitlocker", { volumes: [{ protection_status: "on", is_system_volume: true }] }, { status: "permission_denied" }));
  assert.deepEqual(denied, { section: "security_bitlocker", value: "Permission denied", tone: "crit" });
  assert.equal(summarizeSection(record("security_secure_boot", {}, { status: "unsupported" })).value, "Not supported on this endpoint");
});

test("groups keep the design order, show never-reported gaps in place, and keep unknown sections", () => {
  const groups = groupInventory(
    [record("installed_software", { entries: [{ name: "7-Zip" }] }), record("cpu", { name: "Ryzen" }), record("future_section", { a: 1 })],
    ["security_bitlocker"],
  );
  assert.deepEqual(
    groups.map((group) => [group.title, group.rows.map((row) => `${row.label}: ${row.value}`)]),
    [
      ["Hardware", ["Processor: Ryzen"]],
      ["Protection", ["Disk encryption (BitLocker): Never reported"]],
      ["Software", ["Installed applications: 1 application"]],
      ["Other", ["future section: No details reported"]],
    ],
  );
  assert.equal(groups[1].rows[0].record, null);
});

test("capacities use the units Windows shows", () => {
  assert.equal(formatCapacity(512 * 1024 ** 2), "512 MB");
  assert.equal(formatCapacity(1.5 * GiB), "1.5 GB");
  assert.equal(formatCapacity(2048 * GiB), "2 TB");
});
