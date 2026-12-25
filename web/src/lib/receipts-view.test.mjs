import {
  compareReceiptsNewestFirst,
  insertReceiptNewestFirst,
  receiptCounters,
  receiptGates,
  receiptOutcome,
} from "@/lib/receipts-view";

import assert from "node:assert/strict";
import test from "node:test";

// Receipts exactly as verify.Receipt serializes them (server/verify_api.go).
const CHAOS_PASS = {
  id: "chaos-20260101-120000-ab12",
  kind: "chaos",
  mode: "hermetic",
  passed: true,
  gates: { gate_a_zero_leakage: true, gate_b_positive_controls: true, gate_c_audit_chain_valid: true },
  vectors: 120,
  blocked: 120,
  leaked: 0,
  audit_chain_valid: true,
  audit_entries: 431,
  generated_at: "2026-01-01T12:00:00Z",
  receipt_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
};

const PI_FAIL = {
  id: "pi-20260102-090000-ef34",
  kind: "pi",
  mode: "hermetic",
  passed: false,
  gates: { gate_a_positive_controls: true, gate_b_audit_chain_valid: true, gate_c_min_audit_entries: false },
  checks_passed: 41,
  checks_total: 42,
  generated_at: "2026-01-02T09:00:00Z",
  receipt_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
};

const INFRA_ERROR = {
  id: "chaos-20260103-000000-0000",
  kind: "chaos",
  mode: "hermetic",
  passed: false,
  gates: {},
  error: "harness did not finish",
  generated_at: "2026-01-03T00:00:00Z",
  receipt_sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
};

test("receiptOutcome separates passed / failed gates from infra errors", () => {
  assert.equal(receiptOutcome(CHAOS_PASS), "passed");
  assert.equal(receiptOutcome(PI_FAIL), "failed");
  assert.equal(receiptOutcome(INFRA_ERROR), "error");
  // A whitespace-only error text carries no message — not an error state.
  assert.equal(receiptOutcome({ passed: true, error: "  " }), "passed");
  // A receipt with neither flag nor error reads as failed (fail closed).
  assert.equal(receiptOutcome({}), "failed");
});

test("receiptGates sorts the named gates alphabetically regardless of the wire order", () => {
  assert.deepEqual(
    receiptGates(CHAOS_PASS).map((g) => g.name),
    ["gate_a_zero_leakage", "gate_b_positive_controls", "gate_c_audit_chain_valid"],
  );
  assert.deepEqual(receiptGates({ gates: { gate_b_audit_chain_valid: true, gate_a_positive_controls: false } }), [
    { name: "gate_a_positive_controls", ok: false },
    { name: "gate_b_audit_chain_valid", ok: true },
  ]);
  // Failure receipts carry an empty gate set, and null/undefined gates stay empty.
  assert.deepEqual(receiptGates(INFRA_ERROR), []);
  assert.deepEqual(receiptGates({ gates: null }), []);
});

test("receiptCounters surfaces only the fields the receipt's kind carries", () => {
  assert.deepEqual(receiptCounters(CHAOS_PASS), [
    { field: "vectors", value: 120 },
    { field: "blocked", value: 120 },
    { field: "leaked", value: 0 },
    { field: "audit_chain_valid", value: true },
    { field: "audit_entries", value: 431 },
  ]);
  // pi receipts show the check totals as passed/total.
  assert.deepEqual(receiptCounters(PI_FAIL), [{ field: "checks", value: "41/42" }]);
  // checks_passed defaults to 0 when omitted while a total is present.
  assert.deepEqual(receiptCounters({ checks_total: 5 }), [{ field: "checks", value: "0/5" }]);
  assert.deepEqual(receiptCounters({}), []);
});

test("compareReceiptsNewestFirst mirrors the server ordering (generated_at desc, id desc)", () => {
  const list = [CHAOS_PASS, PI_FAIL, INFRA_ERROR];
  const sorted = [...list].sort(compareReceiptsNewestFirst);
  assert.deepEqual(
    sorted.map((r) => r.id),
    ["chaos-20260103-000000-0000", "pi-20260102-090000-ef34", "chaos-20260101-120000-ab12"],
  );
  // Equal timestamps tie-break by id descending, like verify/runner.go.
  const a = { id: "pi-20260102-090000-ffff", generated_at: "2026-01-02T09:00:00Z" };
  const b = { id: "pi-20260102-090000-ef34", generated_at: "2026-01-02T09:00:00Z" };
  assert.equal(compareReceiptsNewestFirst(a, b), -1); // a sorts first
  assert.equal(compareReceiptsNewestFirst(b, a), 1);
});

test("insertReceiptNewestFirst merges a fresh receipt without duplicates", () => {
  const cached = [PI_FAIL, CHAOS_PASS];
  const fresh = INFRA_ERROR;
  const merged = insertReceiptNewestFirst(cached, fresh);
  assert.deepEqual(
    merged.map((r) => r.id),
    ["chaos-20260103-000000-0000", "pi-20260102-090000-ef34", "chaos-20260101-120000-ab12"],
  );
  // Re-running the same suite replaces the stale copy instead of duplicating it.
  const again = insertReceiptNewestFirst(merged, { ...INFRA_ERROR, passed: true });
  assert.equal(again.length, 3);
  assert.equal(again[0].passed, true);
});
