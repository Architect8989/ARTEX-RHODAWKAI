import { budgetEventMetadata } from "./types.ts";
import assert from "node:assert/strict";
import test from "node:test";

// The exact metadata JSON emitted by the Go USD hard breaker
// (server/budget_gate.go emitBudgetEvent): the map {event, spent_usd,
// limit_usd, ...extra} is serialized flat at the top level — onUSDWarning adds
// "percent" (a spent fraction, the log prints Percent*100), onUSDBreach adds
// "end_reason":"budget" (db.EndReasonBudget).
const WARNING_WIRE = JSON.parse('{"event":"budget_warning","spent_usd":0.812345,"limit_usd":1,"percent":0.8123}');
const BREACH_WIRE = JSON.parse('{"event":"budget_breach","spent_usd":1.0042,"limit_usd":1,"end_reason":"budget"}');

test("budgetEventMetadata parses the flat budget_warning payload from emitBudgetEvent", () => {
  const meta = budgetEventMetadata(WARNING_WIRE);
  assert.ok(meta, "flat top-level budget_warning metadata must be recognized");
  assert.equal(meta.event, "budget_warning");
  assert.equal(meta.spent_usd, 0.812345);
  assert.equal(meta.limit_usd, 1);
  assert.equal(meta.percent, 0.8123);
  assert.equal(meta.end_reason, undefined);
});

test("budgetEventMetadata parses the flat budget_breach payload from emitBudgetEvent", () => {
  const meta = budgetEventMetadata(BREACH_WIRE);
  assert.ok(meta, "flat top-level budget_breach metadata must be recognized");
  assert.equal(meta.event, "budget_breach");
  assert.equal(meta.spent_usd, 1.0042);
  assert.equal(meta.limit_usd, 1);
  assert.equal(meta.percent, undefined);
  assert.equal(meta.end_reason, "budget");
});

test("budgetEventMetadata keeps metadata.budget as a nested fallback", () => {
  const meta = budgetEventMetadata({
    budget: { event: "budget_warning", spent_usd: 0.5, limit_usd: 2, percent: 0.25 },
  });
  assert.ok(meta, "nested metadata.budget must still be recognized");
  assert.equal(meta.event, "budget_warning");
  assert.equal(meta.spent_usd, 0.5);
  assert.equal(meta.limit_usd, 2);
  assert.equal(meta.percent, 0.25);
});

test("budgetEventMetadata returns null for non-budget metadata", () => {
  assert.equal(budgetEventMetadata(undefined), null);
  assert.equal(budgetEventMetadata({}), null);
  assert.equal(budgetEventMetadata({ llm_transition: { mode: "automatic", reason: "profile rotated" } }), null);
  // Flat shapes that are not a real emitBudgetEvent payload: the event name
  // alone (or without the spend snapshot) must not be reported as budget data.
  assert.equal(budgetEventMetadata({ event: "budget_warning" }), null);
  assert.equal(budgetEventMetadata({ event: "budget_warning", spent_usd: 1 }), null);
  assert.equal(budgetEventMetadata({ spent_usd: 1, limit_usd: 2 }), null);
  assert.equal(budgetEventMetadata({ budget: {} }), null);
});
