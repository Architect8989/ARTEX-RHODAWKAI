import { gateRows, REPORT_GATE_FIELDS, reportGateMissing, validationOverallMeta } from "@/lib/validation-view";

import assert from "node:assert/strict";
import test from "node:test";

// A verdict exactly as db.PlatformValidation serializes it (the Go json tags,
// rejection_reasons/verifier_trace always materialized).
function verdict(overrides = {}) {
  return {
    status: "validated_finding",
    gate_verdict: "pass",
    technically_confirmed: true,
    chain_required_unproven: false,
    scope_enforced: true,
    evidence_linked: true,
    rejection_reasons: [],
    verifier_trace: [],
    ...overrides,
  };
}

test("validationOverallMeta maps every stored status to its badge tone", () => {
  assert.deepEqual(validationOverallMeta("validated_finding"), { key: "validated_finding", tone: "green" });
  assert.deepEqual(validationOverallMeta("rejected"), { key: "rejected", tone: "red" });
  assert.deepEqual(validationOverallMeta("needs_evidence"), { key: "needs_evidence", tone: "amber" });
  assert.deepEqual(validationOverallMeta("scanner_hit"), { key: "scanner_hit", tone: "slate" });
});

test("validationOverallMeta treats a missing verdict as unvalidated and stays neutral for unknown statuses", () => {
  assert.deepEqual(validationOverallMeta(null), { key: "unvalidated", tone: "slate" });
  assert.deepEqual(validationOverallMeta(undefined), { key: "unvalidated", tone: "slate" });
  assert.deepEqual(validationOverallMeta(""), { key: "unvalidated", tone: "slate" });
  assert.deepEqual(validationOverallMeta("some_future_status"), { key: "some_future_status", tone: "neutral" });
});

test("reportGateMissing lists every unmet report gate in display order", () => {
  // A finding that was never validated misses all three gates.
  assert.deepEqual(reportGateMissing({ platform_validation: null, report_ready: false }), [
    "validated_finding",
    "scope_enforced",
    "evidence_linked",
  ]);
  assert.deepEqual(reportGateMissing({}), [...REPORT_GATE_FIELDS]);
  // A rejected verdict with both gates green still misses the validated status.
  assert.deepEqual(
    reportGateMissing({
      platform_validation: verdict({ status: "rejected" }),
      report_ready: false,
    }),
    ["validated_finding"],
  );
  // Missing scope or evidence shows up individually.
  assert.deepEqual(
    reportGateMissing({
      platform_validation: verdict({ scope_enforced: false }),
      report_ready: false,
    }),
    ["scope_enforced"],
  );
  assert.deepEqual(
    reportGateMissing({
      platform_validation: verdict({ evidence_linked: false }),
      report_ready: false,
    }),
    ["evidence_linked"],
  );
  // A fully validated, report-ready finding exports.
  assert.deepEqual(reportGateMissing({ platform_validation: verdict(), report_ready: true }), []);
});

test("gateRows lays out the gate breakdown with the chain gate inverted", () => {
  const rows = gateRows(verdict());
  assert.deepEqual(
    rows.map((r) => r.field),
    ["gate_verdict", "technically_confirmed", "scope_enforced", "evidence_linked", "chain_required_unproven"],
  );
  assert.deepEqual(
    rows.map((r) => r.ok),
    ["pass", true, true, true, true],
  );
  // chain_required_unproven=true means the chain gate failed (displayed as not ok).
  const chainFailed = gateRows(verdict({ chain_required_unproven: true }));
  assert.equal(chainFailed[4].ok, false);
  // A missing gate_verdict stays an empty string rather than undefined.
  assert.equal(gateRows({})[0].ok, "");
  // Booleans are strict: absent gate fields read as failed, not undefined.
  assert.deepEqual(
    gateRows({})
      .slice(1)
      .map((r) => r.ok),
    [false, false, false, true],
  );
});
