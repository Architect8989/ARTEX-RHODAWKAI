package server

// task_llm_escalation_budget_test.go — the PR21 P0 breaker-bypass fix: a
// stall-escalated provider must pass the SAME USD hard-breaker gate as the
// binding/chain/global paths in taskLLMRuntime.currentFor. An escalated turn
// books its priced cost to usd_ledger, and a turn over the task's hard cap is
// refused with the breaker's *BudgetExceededError while the engine fires the
// AbortUSDBudgetBreached cancel — the exact trip path the other lanes use.
//
// Live-PG: skips cleanly without ARTEX_PG_DSN (the ledger is Postgres-backed).
// -race safe: the cancel observation runs over a buffered channel and the
// breaker's breachOnce serializes the OnBreach callback.

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/Rhodawk-AI/platform/agent"
	"github.com/Rhodawk-AI/platform/db"
	"github.com/Rhodawk-AI/platform/governance/budget"
)

// budgetLLMServer serves one openai-shaped completion carrying a fixed usage
// per call, so the priced escalation profile meters deterministically.
type budgetLLMServer struct {
	mu          sync.Mutex
	in, out     int64 // tokens per call
	callCount   int
	failPrivate bool // answer 500 (unbooked $0.00 error row, committed=no)
}

func (s *budgetLLMServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.callCount++
	in, out, fail := s.in, s.out, s.failPrivate
	s.mu.Unlock()
	if fail {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, `{"error":{"message":"budget-test forced failure"}}`)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"choices":[{"index":0,"message":{"role":"assistant","content":"done"},"finish_reason":"stop"}],"usage":{"prompt_tokens":%d,"completion_tokens":%d}}`, in, out)
}

func (s *budgetLLMServer) calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.callCount
}

// escalatedProvider builds a stallEscalation against the fixture's server and
// applies it, returning the USD-gated provider selection exactly the way
// taskLLMRuntime.currentFor does for a stall escalation.
func escalatedProvider(t *testing.T, f *budgetFixture, taskID string, profileID int64) taskLLMSelection {
	t.Helper()
	tsk, ok := f.s.m.Task(taskID)
	if !ok {
		t.Fatalf("fixture task %s not found in the manager", taskID)
	}
	esc := &stallEscalation{s: f.s, task: tsk, profileID: profileID}
	var sel taskLLMSelection
	if !esc.apply(&sel) {
		t.Fatal("stallEscalation.apply returned false for a usable escalation profile")
	}
	if sel.provider == nil {
		t.Fatal("apply produced no provider")
	}
	if sel.escalation != esc {
		t.Fatal("apply did not attach the escalation to the selection")
	}
	return sel
}

// newEscalationPricingFixture wires the priced profile ($1/M in, $2/M out)
// to a local fake openai endpoint metering 100k in + 50k out per call
// ($0.20 per committed escalated turn).
func newEscalationPricingFixture(t *testing.T) (*budgetFixture, int64, func() int) {
	t.Helper()
	f := newPricingFixture(t)
	backend := &budgetLLMServer{in: 100_000, out: 50_000}
	endpoint := httptest.NewServer(backend)
	t.Cleanup(endpoint.Close)
	p := &db.LLMProfile{
		Name:   "esc-priced-" + fmt.Sprint(time.Now().UnixNano()),
		Format: "openai", BaseURL: endpoint.URL + "/v1", Model: "m", APIKey: "test-key",
		PriceInputPerM: 1, PriceOutputPerM: 2,
	}
	id, err := f.pg.SaveProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteProfile(id) })
	// The bare &Server{} fixture has no provider cache; pre-seed the entry for
	// the escalation profile with a real provider built from the same cfg, so
	// stallEscalation.apply's providerForProfile resolves without the full
	// applyLLM machinery (same pattern as side_questions_test.go).
	cfg, ok := f.s.loadProfileConfig(id)
	if !ok {
		t.Fatal("escalation profile config unavailable")
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("build escalation provider: %v", err)
	}
	f.s.provByProfile = map[int64]*provEntry{id: {prov: prov, cfg: cfg}}
	return f, id, backend.calls
}

func usdLedgerTaskTotal(t *testing.T, f *budgetFixture, taskID string) float64 {
	t.Helper()
	var total float64
	if err := f.pg.QueryRow(`SELECT COALESCE(SUM(cost_usd),0) FROM usd_ledger WHERE task_id=$1`, taskID).Scan(&total); err != nil {
		t.Fatalf("sum usd_ledger: %v", err)
	}
	return total
}

func TestStallEscalatedTurnBooksUSDLedger(t *testing.T) {
	f, escID, _ := newEscalationPricingFixture(t)
	cap := 0.50
	taskID := f.task(&cap)

	sel := escalatedProvider(t, f, taskID, escID)

	// Under budget: the escalated turn must BOOK its priced cost, exactly
	// like a binding/chain/global turn does through usdGateWrap.
	if _, _, _, err := sel.provider.Complete(f.s.ctx, llm.CompletionRequest{MaxTokens: 1024}); err != nil {
		t.Fatalf("escalated turn under budget failed: %v", err)
	}
	got := usdLedgerTaskTotal(t, f, taskID)
	if diff := got - 0.20; diff < -1e-9 || diff > 1e-9 {
		t.Fatalf("usd_ledger total after one escalated turn = $%.4f, want $0.2000 (escalated turns must book to the ledger)", got)
	}
}

func TestStallEscalatedTurnAbortsOnBudgetBreach(t *testing.T) {
	f, escID, _ := newEscalationPricingFixture(t)
	cap := 0.50
	taskID := f.task(&cap)

	sel := escalatedProvider(t, f, taskID, escID)

	// Observe the engine's hard-drain cancel: the breaker trip must cancel the
	// task's exec context with agent.AbortUSDBudgetBreached — the same cause
	// the binding/chain/global lanes trip through. CheckBeforeTurn fires
	// OnBreach synchronously, so the cancel is queued before Complete returns.
	breachCause := make(chan error, 1)
	f.s.engine.execMu.Lock()
	f.s.engine.execCancel[taskID] = func(cause error) { breachCause <- cause }
	f.s.engine.execMu.Unlock()

	// Push the task over its $0.50 cap ($0.51 seeded), then try one more
	// escalated $0.20 turn: CheckBeforeTurn must refuse it BEFORE dispatch.
	f.seed(taskID, 0.51, "committed", 0)
	_, _, _, err := sel.provider.Complete(f.s.ctx, llm.CompletionRequest{MaxTokens: 1024})
	if err == nil {
		t.Fatal("escalated turn over the hard cap succeeded — the stall-escalation path bypasses the USD breaker")
	}
	var breach *budget.BudgetExceededError
	if !errors.As(err, &breach) {
		t.Fatalf("over-cap escalated turn error = %v, want *budget.BudgetExceededError", err)
	}

	// The pre-dispatch refusal books nothing: the ledger keeps exactly the
	// seeded $0.51 (the refused turn added $0.00).
	if got := usdLedgerTaskTotal(t, f, taskID); got > 0.51+1e-9 {
		t.Fatalf("usd_ledger total = $%.4f, want exactly the seeded $0.51 (refused turns book nothing)", got)
	}

	// OnBreach fired once through the engine: the in-flight exec context is
	// cancelled with AbortUSDBudgetBreached.
	select {
	case cause := <-breachCause:
		if !errors.Is(cause, agent.AbortUSDBudgetBreached) {
			t.Fatalf("breach cancel cause = %v, want agent.AbortUSDBudgetBreached", cause)
		}
	case <-f.s.ctx.Done():
		t.Fatal("test context ended before the breaker trip cancelled the exec")
	}
}

// TestStallEscalatedTurnConcurrentBooking pins the -race safety of the wrapped
// escalation path: several escalated turns complete concurrently and every
// accepted one books $0.20 through the same gate.
func TestStallEscalatedTurnConcurrentBooking(t *testing.T) {
	f, escID, _ := newEscalationPricingFixture(t)
	cap := 0.50
	taskID := f.task(&cap)

	sel := escalatedProvider(t, f, taskID, escID)

	errs := make(chan error, 4)
	for range 4 {
		go func() {
			_, _, _, err := sel.provider.Complete(f.s.ctx, llm.CompletionRequest{MaxTokens: 1024})
			errs <- err
		}()
	}
	booked := 0
	for range 4 {
		if err := <-errs; err == nil {
			booked++
		}
	}
	// Every accepted turn books $0.20; refusals (if the breaker tripped
	// mid-flight) book nothing — the total must match the accepted count.
	got := usdLedgerTaskTotal(t, f, taskID)
	if want := float64(booked) * 0.20; got < want-1e-9 || got > want+1e-9 {
		t.Fatalf("usd_ledger total = $%.4f after %d booked escalated turns, want $%.4f", got, booked, want)
	}
}
