// SPDX-License-Identifier: AGPL-3.0-only
// The lint rule behind dashboard/AGENTS.md "Route cores": a route core builds
// on ./bff-route-core.ts rather than its own origin and response helpers.

import test from "node:test";
import { RuleTester } from "eslint";

import rule from "../eslint-rules/route-core-uses-bff.mjs";

const tester = new RuleTester({ languageOptions: { ecmaVersion: "latest", sourceType: "module" } });

test("route cores must import the shared BFF guard and use its origin check", () => {
  tester.run("route-core-uses-bff", rule, {
    valid: [
      'import { isSameOriginRequest, json } from "./bff-route-core.ts"; export const ok = isSameOriginRequest;',
      'import { json } from "./bff-route-core"; export const ok = json;',
    ],
    invalid: [
      { code: "export function json(v) { return Response.json(v); }", errors: [{ messageId: "missingImport" }] },
      {
        code: 'import { json } from "./bff-route-core.ts"; export const bad = (r) => r.headers.get("origin") === "x";',
        errors: [{ messageId: "manualOrigin" }],
      },
    ],
  });
});
