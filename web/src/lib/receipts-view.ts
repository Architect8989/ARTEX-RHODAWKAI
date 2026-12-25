// Pure view helpers for the chaos / prompt-injection verification receipts
// viewer (PR17). Extracted without runtime imports so `node --test` can
// exercise them directly.

// receiptOutcome classifies one receipt for the pass/fail badge: an infra
// failure receipt (verify.Receipt with error set and no gates) is its own
// state, distinct from a harness run that executed and failed its gates.
export function receiptOutcome(receipt: { passed?: boolean; error?: string }): "passed" | "failed" | "error" {
  if (typeof receipt.error === "string" && receipt.error.trim()) return "error";
  return receipt.passed ? "passed" : "failed";
}

// compareStrings is a plain code-unit comparator; used everywhere instead of
// inline ternary chains so the sort order stays identical across helpers.
export function compareStrings(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

// receiptGates sorts the receipt's named gate results (chaos:
// gate_a_zero_leakage / gate_b_positive_controls / gate_c_audit_chain_valid;
// pi: gate_a_positive_controls / gate_b_audit_chain_valid /
// gate_c_min_audit_entries) alphabetically for a stable breakdown row order.
export function receiptGates(receipt: { gates?: Record<string, boolean> | null }): { name: string; ok: boolean }[] {
  return Object.entries(receipt.gates ?? {})
    .map(([name, ok]) => ({ name, ok: ok === true }))
    .sort((a, b) => compareStrings(a.name, b.name));
}

// ReceiptCounters is the structural subset of verify.Receipt the counters row
// reads; fields are Go omitempty so each kind carries only its own.
export interface ReceiptCounters {
  vectors?: number;
  blocked?: number;
  leaked?: number;
  checks_passed?: number;
  checks_total?: number;
  audit_chain_valid?: boolean;
  audit_entries?: number;
}

// receiptCounters extracts the kind-specific counters in display order: chaos
// receipts report vectors/blocked/leaked plus the audit chain bits, pi receipts
// report the check totals as "passed/total". Absent fields are skipped so the
// summary stays per-kind.
export function receiptCounters(receipt: ReceiptCounters): { field: string; value: string | number | boolean }[] {
  const rows: { field: string; value: string | number | boolean }[] = [];
  if (receipt.vectors !== undefined) rows.push({ field: "vectors", value: receipt.vectors });
  if (receipt.blocked !== undefined) rows.push({ field: "blocked", value: receipt.blocked });
  if (receipt.leaked !== undefined) rows.push({ field: "leaked", value: receipt.leaked });
  if (receipt.checks_total !== undefined) {
    rows.push({ field: "checks", value: `${receipt.checks_passed ?? 0}/${receipt.checks_total}` });
  }
  if (receipt.audit_chain_valid !== undefined) {
    rows.push({ field: "audit_chain_valid", value: receipt.audit_chain_valid });
  }
  if (receipt.audit_entries !== undefined) rows.push({ field: "audit_entries", value: receipt.audit_entries });
  return rows;
}

// compareReceiptsNewestFirst mirrors the server's receipt ordering (verify/
// runner.go: generated_at desc, tie-broken by id desc) so the locally merged
// list matches a fresh GET /api/verify/receipts.
export function compareReceiptsNewestFirst(
  a: { id: string; generated_at: string },
  b: { id: string; generated_at: string },
): number {
  if (a.generated_at !== b.generated_at) return a.generated_at < b.generated_at ? 1 : -1;
  if (a.id !== b.id) return a.id < b.id ? 1 : -1;
  return 0;
}

// insertReceiptNewestFirst merges a fresh receipt into the cached list keeping
// the server's ordering and without duplicates.
export function insertReceiptNewestFirst<T extends { id: string; generated_at: string }>(list: T[], receipt: T): T[] {
  return [receipt, ...list.filter((r) => r.id !== receipt.id)].sort(compareReceiptsNewestFirst);
}
