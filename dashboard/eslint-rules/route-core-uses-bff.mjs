// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Route cores build on ./bff-route-core.ts (dashboard/AGENTS.md "Route cores"):
 * they import it, and check the request origin with isSameOriginRequest rather
 * than reading the Origin header themselves.
 */
const BFF = /^\.\/bff-route-core(\.ts)?$/;

/** @type {import("eslint").Rule.RuleModule} */
const routeCoreUsesBff = {
  meta: {
    type: "problem",
    messages: {
      missingImport: "Build route cores on ./bff-route-core.ts (json, isSameOriginRequest, authorizeSession); copy a core that imports it.",
      manualOrigin: "Check the origin with isSameOriginRequest from ./bff-route-core.ts.",
    },
    schema: [],
  },
  create(context) {
    let imported = false;
    return {
      ImportDeclaration(node) {
        if (BFF.test(String(node.source.value))) imported = true;
      },
      CallExpression(node) {
        const { callee, arguments: args } = node;
        const readsOrigin = callee.type === "MemberExpression" && callee.property.type === "Identifier" && callee.property.name === "get"
          && args[0]?.type === "Literal" && typeof args[0].value === "string" && args[0].value.toLowerCase() === "origin";
        if (readsOrigin) context.report({ node, messageId: "manualOrigin" });
      },
      "Program:exit"(node) {
        if (!imported) context.report({ node, messageId: "missingImport" });
      },
    };
  },
};

export default routeCoreUsesBff;
