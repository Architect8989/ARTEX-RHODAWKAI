// Pure view helpers for the rhodawk-mcp governance policy card (PR18).
// Extracted without runtime imports so `node --test` can exercise them directly.

// McpGateRow is the normalized gated-tool row the policy table renders.
export interface McpGateRow {
  tool: string;
  category: string;
  scope_required: boolean;
  approval_required: boolean;
  notes: string;
}

// mcpGateRows normalizes the policy contract's gated_tools table
// (policy.GateSpec) into display rows sorted by tool name, so the table is
// stable regardless of the wire order and missing optional fields stay
// strings/booleans (the Go tags are omitempty on notes and plain bools on the
// gate bits).
export function mcpGateRows(
  policy: {
    gated_tools?:
      | { tool?: string; category?: string; scope_required?: boolean; approval_required?: boolean; notes?: string }[]
      | null;
  } | null,
): McpGateRow[] {
  return (policy?.gated_tools ?? [])
    .map((gate) => ({
      tool: gate.tool ?? "",
      category: gate.category ?? "",
      scope_required: gate.scope_required === true,
      approval_required: gate.approval_required === true,
      notes: gate.notes ?? "",
    }))
    .sort((a, b) => compareStrings(a.tool, b.tool));
}

// compareStrings is a plain code-unit comparator for the stable row order.
function compareStrings(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}
