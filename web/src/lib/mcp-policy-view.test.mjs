import { mcpGateRows } from "@/lib/mcp-policy-view";

import assert from "node:assert/strict";
import test from "node:test";

// The GET /api/mcp/policy contract exactly as mcp/policy/engine.go serializes it.
const POLICY = {
  version: "1.0.0",
  scope_required: true,
  approval_required: true,
  read_only_tools: ["artex_health", "artex_list_tasks"],
  gated_tools: [
    {
      tool: "rhodawk_scope_compile",
      category: "scope_compile",
      scope_required: false,
      approval_required: true,
      notes: "Compiles a sealed scope manifest.",
    },
    {
      tool: "artex_create_task",
      category: "active",
      scope_required: true,
      approval_required: true,
      notes: "Creates and starts a task.",
    },
    {
      tool: "rhodawk_run_verify",
      category: "active",
      scope_required: true,
      approval_required: true,
    },
  ],
};

test("mcpGateRows normalizes the gated tool table sorted by tool name", () => {
  const rows = mcpGateRows(POLICY);
  assert.deepEqual(
    rows.map((r) => r.tool),
    ["artex_create_task", "rhodawk_run_verify", "rhodawk_scope_compile"],
  );
  assert.deepEqual(rows[0], {
    tool: "artex_create_task",
    category: "active",
    scope_required: true,
    approval_required: true,
    notes: "Creates and starts a task.",
  });
  // notes is omitempty in the Go contract — absent notes normalize to "".
  assert.equal(rows[1].notes, "");
  // scope_compile tools may skip the scope gate while keeping the approval gate.
  assert.equal(rows[2].scope_required, false);
  assert.equal(rows[2].approval_required, true);
});

test("mcpGateRows fail closed on missing or malformed fields", () => {
  assert.deepEqual(mcpGateRows(null), []);
  assert.deepEqual(mcpGateRows({ gated_tools: null }), []);
  assert.deepEqual(mcpGateRows({}), []);
  assert.deepEqual(mcpGateRows({ gated_tools: [{ scope_required: "yes" }] }), [
    { tool: "", category: "", scope_required: false, approval_required: false, notes: "" },
  ]);
});
