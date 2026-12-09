// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import test from "node:test";

import type { InventorySectionRecord } from "../src/lib/inventory-core.ts";
import { cleanProcessorName, formatCapacity, groupInventory, summarizeSection } from "../src/lib/inventory-summary-core.ts";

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

test("hardware rows split a short value from its detail and carry no health tone", () => {
  assert.deepEqual(summarizeSection(record("system", { manufacturer: "Dell Inc.", model: "PowerEdge T350", chassis: "Tower" })), {
    section: "system",
    value: "Dell Inc. PowerEdge T350",
    tone: null,
    detail: ["Tower"],
    title: null,
  });
  const reading = (section: string, payload: Record<string, unknown>) => {
    const { value, detail } = summarizeSection(record(section, payload));
    return [value, ...detail];
  };
  assert.deepEqual(reading("cpu", { name: "Intel Xeon E-2314", physical_cores: 4, logical_cores: 4 }), ["Intel Xeon E-2314", "4 cores"]);
  assert.deepEqual(reading("memory", { total_bytes: 32 * GiB, modules: [{}, {}] }), ["32 GB · 2 modules"]);
  assert.deepEqual(
    reading("storage", {
      disks: [{ size_bytes: 480 * GiB }],
      volumes: [{ mount_point: "C:\\", size_bytes: 476 * GiB, free_bytes: 120 * GiB }],
    }),
    ["1 disk · 480 GB", "C: 120 GB free of 476 GB"],
  );
  assert.deepEqual(reading("network", { adapters: [{ addresses: ["fe80::1", "10.0.0.5"] }, { addresses: [] }] }), ["2 adapters", "10.0.0.5"]);
  assert.deepEqual(reading("installed_software", { entries: [{}, {}] }), ["2 applications"]);
});

test("a model that already names its manufacturer is not prefixed twice", () => {
  assert.equal(summarizeSection(record("system", { manufacturer: "HP", model: "HP OmniBook X Flip Laptop 14" })).value, "HP OmniBook X Flip Laptop 14");
  // A shared prefix that is not the whole first word is a different name.
  assert.equal(summarizeSection(record("system", { manufacturer: "HP", model: "HPE ProLiant" })).value, "HP HPE ProLiant");
});

test("processor marks are stripped for display and the raw name kept for the tooltip", () => {
  assert.equal(cleanProcessorName("Intel(R) Core(TM) Ultra 7 256V"), "Intel Core Ultra 7 256V");
  assert.deepEqual(summarizeSection(record("cpu", { name: "Intel(R) Core(TM) Ultra 7 256V", physical_cores: 8, logical_cores: 8 })), {
    section: "cpu",
    value: "Intel Core Ultra 7 256V",
    tone: null,
    detail: ["8 cores"],
    title: "Intel(R) Core(TM) Ultra 7 256V",
  });
  assert.equal(summarizeSection(record("cpu", { name: "AMD Ryzen 7" })).title, null);
});

test("Defender that is switched off is critical; standing down for a named product is not", () => {
  assert.deepEqual(summarizeSection(record("security_defender", { provider_state: "disabled" })), {
    section: "security_defender",
    value: "Off",
    tone: "crit",
    detail: ["No active antivirus"],
    title: null,
  });
  const sophos = summarizeSection(record("security_defender", { provider_state: "third_party", third_party_products: ["Sophos"] }));
  assert.deepEqual([sophos.value, sophos.tone, sophos.detail], ["Standing down", "ok", ["For Sophos"]]);
  // Without a named primary there is nothing to vouch for, so it is not green.
  assert.equal(summarizeSection(record("security_defender", { provider_state: "passive" })).tone, "off");
  assert.equal(summarizeSection(record("security_defender", { provider_state: "active", realtime_protection_enabled: false })).tone, "warn");
  assert.deepEqual(summarizeSection(record("security_defender", { provider_state: "active", antivirus_signature_age_hours: 24 * 9 })).detail, ["Signatures 9 days old"]);
  const fresh = summarizeSection(record("security_defender", { provider_state: "active", antivirus_signature_age_hours: 3 }));
  assert.deepEqual([fresh.value, fresh.tone, fresh.detail], ["On", "ok", ["Signatures < 1 day old"]]);
});

test("BitLocker judges the system volume and still flags unprotected data volumes", () => {
  assert.deepEqual(
    summarizeSection(record("security_bitlocker", { volumes: [{ mount_point: "C:", protection_status: "off", is_system_volume: true }] })),
    { section: "security_bitlocker", value: "Off on C:", tone: "crit", detail: [], title: null },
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
  const admins = summarizeSection(record("local_administrators", { members: [{ name: "Administrator" }, { name: "CORP\Domain Admins" }, { name: "it-admin" }] }));
  assert.deepEqual([admins.value, admins.detail], ["3 members", ["Administrator", "CORP\Domain Admins", "it-admin"]]);
  // A long membership stays bounded; the expanded row has the full list.
  const many = summarizeSection(record("local_administrators", { members: Array.from({ length: 9 }, (_, i) => ({ name: `admin-${i}` })) }));
  assert.deepEqual([many.value, many.detail], ["9 members", ["admin-0", "admin-1", "admin-2", "admin-3", "+5 more"]]);
});

test("a section that could not be read never shows a reading", () => {
  const denied = summarizeSection(record("security_bitlocker", { volumes: [{ protection_status: "on", is_system_volume: true }] }, { status: "permission_denied" }));
  assert.deepEqual(denied, { section: "security_bitlocker", value: "Permission denied", tone: "crit", detail: [], title: null });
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
