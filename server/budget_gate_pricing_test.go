package server

// budget_gate_pricing_test.go — the P1/L2 fail-closed pricing wiring suite
// (live-PG: skips cleanly without ARTEX_PG_DSN). An unpriced profile (the
// custom/OpenAI-compatible case, e.g. an NVIDIA NIM endpoint without pricing
// rows) must meter at the conservative ceiling rates so the USD breaker trips
// deterministically; only the explicit allow_zero_cost opt-in keeps $0.00.

import (
	"context"
	"errors"
	"iter"
	"testing"

	"github.com/Autumn-27/norma/llm"

	"github.com/Rhodawk-AI/platform/agent"
	"github.com/Rhodawk-AI/platform/db"
	"github.com/Rhodawk-AI/platform/governance/budget"
)

// staticLLM is a fake provider returning one fixed usage per Complete.
type staticLLM struct{}

var unpricedTurnUsage = llm.Usage{InputTokens: 100_000, OutputTokens: 50_000}

func (staticLLM) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.UserText("ok"), "end_turn", unpricedTurnUsage, nil
}

func (staticLLM) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func newPricingFixture(t *testing.T) *budgetFixture {
	t.Helper()
	f := newBudgetFixture(t)
	// Profiles: an unpriced custom endpoint, the explicit free/local opt-in,
	// and a normally priced profile. llm_profiles.name is UNIQUE and the test
	// database is shared, so the names carry the test id and the rows are
	// dropped again on cleanup.
	unpricedID, err := f.pg.SaveProfile(&db.LLMProfile{Name: "nim-unpriced-" + t.Name(), Format: "openai", Model: "nim/test-model"})
	if err != nil {
		t.Fatal(err)
	}
	freeID, err := f.pg.SaveProfile(&db.LLMProfile{Name: "local-ollama-" + t.Name(), Format: "ollama", Model: "llama3", AllowZeroCost: true})
	if err != nil {
		t.Fatal(err)
	}
	pricedID, err := f.pg.SaveProfile(&db.LLMProfile{Name: "priced-cloud-" + t.Name(), Format: "openai", Model: "cloud-1", PriceInputPerM: 1, PriceOutputPerM: 2})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{unpricedID, freeID, pricedID} {
		f.t.Cleanup(func() { _ = f.pg.DeleteProfile(id) })
	}
	f.unpricedProfileID, f.freeProfileID, f.pricedProfileID = unpricedID, freeID, pricedID
	return f
}

func TestUSDPricingResolutionFailsClosed(t *testing.T) {
	f := newPricingFixture(t)
	ctx := f.s.ctx

	// Unpriced profile: the zero-rate posture, ceiling metering, warn-worthy.
	tp := f.s.usdProfilePricing(ctx, f.unpricedProfileID)
	if tp.Priced() || tp.AllowZeroCost || !tp.UnpricedAtCeiling() {
		t.Fatalf("unpriced posture = %+v, want unpriced-at-ceiling", tp)
	}
	inP, outP := tp.RatesFor()
	if inP != budget.CeilingInputPerM || outP != budget.CeilingOutputPerM {
		t.Fatalf("unpriced rates = (%v, %v), want the ceiling", inP, outP)
	}

	// Explicit opt-in: $0.00 metering stays available.
	tp = f.s.usdProfilePricing(ctx, f.freeProfileID)
	if !tp.AllowZeroCost || tp.Priced() {
		t.Fatalf("opt-in posture = %+v, want AllowZeroCost without rates", tp)
	}
	if inP, outP := tp.RatesFor(); inP != 0 || outP != 0 {
		t.Fatalf("opt-in rates = (%v, %v), want (0, 0)", inP, outP)
	}

	// Priced profile: its own rates, unchanged.
	tp = f.s.usdProfilePricing(ctx, f.pricedProfileID)
	if inP, outP := tp.RatesFor(); inP != 1 || outP != 2 {
		t.Fatalf("priced rates = (%v, %v), want (1, 2)", inP, outP)
	}

	// An unresolvable profile (deleted row, DB-free deployment) is the zero
	// posture: fail closed at the ceiling, never free.
	tp = f.s.usdProfilePricing(ctx, 987654)
	if !tp.UnpricedAtCeiling() {
		t.Fatalf("unresolvable posture = %+v, want unpriced-at-ceiling", tp)
	}
}

func TestUnpricedProfileBooksCeilingCostAndTripsBreaker(t *testing.T) {
	f := newPricingFixture(t)
	cap := 2.0
	taskID := f.task(&cap)

	prov := f.s.usdGateWrap(taskID, f.unpricedProfileID, agent.Config{Format: "openai", Model: "nim/test-model"}, staticLLM{})
	ctx := f.s.ctx

	// One ceiling-priced turn = 100k*10/1e6 + 50k*30/1e6 = $2.50 >= the $2.00
	// cap: the FIRST turn books non-zero cost, the SECOND pre-turn check
	// refuses — a runaway unpriced task can no longer burn unlimited credit.
	_, _, _, err := prov.Complete(ctx, llm.CompletionRequest{})
	if err != nil {
		t.Fatalf("first turn must run and book ceiling cost: %v", err)
	}
	var booked float64
	if err := f.pg.QueryRow(`SELECT COALESCE(SUM(cost_usd),0) FROM usd_ledger WHERE task_id=$1 AND status='ok'`, taskID).Scan(&booked); err != nil {
		t.Fatal(err)
	}
	if want := CostUSDTurn(unpricedTurnUsage); booked < want-1e-9 {
		t.Fatalf("booked cost = %v, want the ceiling-priced %v", booked, want)
	}
	_, _, _, err = prov.Complete(ctx, llm.CompletionRequest{})
	if !errors.Is(err, budget.ErrBudgetExceeded) {
		t.Fatalf("second turn must be refused by the breaker, got %v", err)
	}
	if !f.s.engine.usdGateFor(taskID).Breaker().Breached() {
		t.Fatal("the breaker must be breached after the ceiling-priced booking crossed the cap")
	}
}

func TestAllowZeroCostProfileStillRuns(t *testing.T) {
	f := newPricingFixture(t)
	cap := 2.0
	taskID := f.task(&cap)

	prov := f.s.usdGateWrap(taskID, f.freeProfileID, agent.Config{Format: "ollama", Model: "llama3"}, staticLLM{})
	ctx := f.s.ctx
	for turn := 1; turn <= 3; turn++ {
		if _, _, _, err := prov.Complete(ctx, llm.CompletionRequest{}); err != nil {
			t.Fatalf("opt-in turn %d must run: %v", turn, err)
		}
	}
	var booked float64
	if err := f.pg.QueryRow(`SELECT COALESCE(SUM(cost_usd),0) FROM usd_ledger WHERE task_id=$1 AND status='ok'`, taskID).Scan(&booked); err != nil {
		t.Fatal(err)
	}
	if booked != 0 {
		t.Fatalf("opt-in profile must book $0.00 rows, got %v", booked)
	}
	if f.s.engine.usdGateFor(taskID).Breaker().Breached() {
		t.Fatal("the explicit free/local opt-in must never trip the breaker from its own spend")
	}
}

// CostUSDTurn prices the fixture's fixed usage at the ceiling rates.
func CostUSDTurn(u llm.Usage) float64 {
	return budget.CostUSD(int64(u.InputTokens), int64(u.OutputTokens), budget.CeilingInputPerM, budget.CeilingOutputPerM)
}
