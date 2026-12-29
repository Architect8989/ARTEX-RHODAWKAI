package server

// budget_api_test.go — the PR11 contract suite. Route registration and the
// ?days=/max_cost_usd validation layers run WITHOUT PostgreSQL (zero skips);
// the endpoint/SSE flows against the real ledger are live-PG tests that skip
// cleanly without ARTEX_PG_DSN and run green with it.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"iter"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/Rhodawk-AI/platform/db"
	"github.com/Rhodawk-AI/platform/governance/budget"
	"github.com/Rhodawk-AI/platform/server/perm"
)

// ---- non-PG: route registration + pure validation ----

func TestBudgetRoutesRegisteredAuthenticated(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	mux := s.apiRoutes()
	for _, pattern := range []string{"GET /api/tasks/{id}/budget", "GET /api/usd/summary"} {
		p, ok := mux.perms[pattern]
		if !ok {
			t.Fatalf("%s is not registered in apiRoutes", pattern)
		}
		if p != perm.Authenticated {
			t.Fatalf("%s permission = %v, want perm.Authenticated", pattern, p)
		}
	}
}

func TestParseUSDSummaryDays(t *testing.T) {
	// valid
	for raw, want := range map[string]int{"": 7, "7": 7, "1": 1, "90": 90, " 3 ": 3} {
		got, ok := parseUSDSummaryDays(raw)
		if !ok || got != want {
			t.Errorf("parseUSDSummaryDays(%q) = (%d, %v), want (%d, true)", raw, got, ok, want)
		}
	}
	// invalid → 400 by contract
	for _, raw := range []string{"0", "-1", "-3", "91", "abc", "7.5", "1e2", "--3"} {
		if got, ok := parseUSDSummaryDays(raw); ok {
			t.Errorf("parseUSDSummaryDays(%q) = (%d, true), want rejected", raw, got)
		}
	}
}

// ---- non-PG: limit precedence task > env > default ----

func TestResolveUSDLimitPrecedence(t *testing.T) {
	e := NewEngine(&Manager{})

	// 1. No task, no env → the $5.00 default.
	got := e.resolveUSDLimit("9999")
	if got.Source != budget.SourceDefault || got.USD != 5.0 {
		t.Fatalf("default limit = %+v, want 5.00/default", got)
	}

	// 2. Env beats the default.
	t.Setenv("PLATFORM_MAX_DAILY_COST_USD", "12.5")
	got = e.resolveUSDLimit("9999")
	if got.Source != budget.SourceEnv || got.USD != 12.5 {
		t.Fatalf("env limit = %+v, want 12.50/env", got)
	}

	// 3. The task's own cap beats the env.
	cap := 0.75
	m := &Manager{tasks: map[string]*Task{
		"77": {ID: "77", MaxCostUSD: &cap},
	}}
	e2 := NewEngine(m)
	got = e2.resolveUSDLimit("77")
	if got.Source != budget.SourceTask || got.USD != 0.75 {
		t.Fatalf("task limit = %+v, want 0.75/task", got)
	}
	// ...but not when the task is unknown.
	got = e2.resolveUSDLimit("9999")
	if got.Source != budget.SourceEnv {
		t.Fatalf("unknown task must fall through to env, got %+v", got)
	}
}

// ---- live-PG: endpoints + SSE events ----

type budgetFixture struct {
	t  *testing.T
	m  *Manager
	s  *Server
	pg *db.DB
	// profile ids for the P1/L2 pricing suite (0 until newPricingFixture sets
	// them; other suites ignore them).
	unpricedProfileID int64
	freeProfileID     int64
	pricedProfileID   int64
}

func newBudgetFixture(t *testing.T) *budgetFixture {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	// Start every fixture from an empty ledger: /api/usd/summary and the
	// budget endpoint aggregate the shared Postgres usd_ledger, so rows
	// left behind by an earlier fixture would poison the totals.
	if _, err := m.pg.Exec(`DELETE FROM usd_ledger`); err != nil {
		t.Fatalf("clean usd_ledger: %v", err)
	}
	s := &Server{m: m, engine: NewEngine(m), ctx: t.Context()}
	return &budgetFixture{t: t, m: m, s: s, pg: m.pg}
}

func (f *budgetFixture) task(maxCost *float64) string {
	f.t.Helper()
	task, err := f.m.CreateTaskWithOptions("budget fixture task", "goal", db.TaskCreateOptions{MaxCostUSD: maxCost})
	if err != nil {
		f.t.Fatal(err)
	}
	// PR21 CI: cascade-delete the row on cleanup — the server shards share one
	// Postgres database per job, and a leftover task row is restored into the
	// NEXT test's manager (whose List() must be empty).
	f.t.Cleanup(func() {
		if id, perr := strconv.ParseInt(task.ID, 10, 64); perr == nil {
			_, _ = f.pg.DeleteTaskCascade(id, true, true)
			_, _ = f.pg.Exec(`DELETE FROM usd_ledger WHERE task_id=$1`, task.ID)
		}
	})
	return task.ID
}

func (f *budgetFixture) seed(taskID string, cost float64, status string, age time.Duration) {
	f.t.Helper()
	if err := f.pg.InsertUSDLedger(context.Background(), db.USDLedgerEntry{
		TaskID: taskID, ProfileID: "9", Provider: "openai", Model: "fake-1",
		InputTokens: 1000, OutputTokens: 500, CostUSD: cost, Status: status,
	}); err != nil {
		f.t.Fatal(err)
	}
	if age > 0 {
		if _, err := f.pg.Exec(`UPDATE usd_ledger SET recorded_at = NOW() - ($2::double precision * INTERVAL '1 second')
WHERE task_id=$1 AND cost_usd=$3`, taskID, age.Seconds(), cost); err != nil {
			f.t.Fatal(err)
		}
	}
}

// do invokes a handler directly, outside the real ServeMux, so the {id} path
// wildcard must be filled in by hand (the same SetPathValue pattern as
// task_egress_test.go): without it r.PathValue("id") is "" and every task
// handler deterministically 404s no matter what the store contains.
func (f *budgetFixture) do(handler http.HandlerFunc, method, target string, pathID ...string) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequest(method, target, nil)
	if len(pathID) > 0 && pathID[0] != "" {
		req.SetPathValue("id", pathID[0])
	}
	rec := httptest.NewRecorder()
	handler(rec, withPrincipal(req, Principal{UserID: 7, Username: "budget-tester"}))
	return rec
}

func decodeBudget(t *testing.T, rec *httptest.ResponseRecorder) taskBudgetSnapshot {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("GET budget = %d: %s", rec.Code, rec.Body.String())
	}
	var snap taskBudgetSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatalf("budget body is not JSON: %v (%s)", err, rec.Body.String())
	}
	return snap
}

func TestTaskBudgetEndpointExactNumbers(t *testing.T) {
	f := newBudgetFixture(t)
	cap := 5.0
	taskID := f.task(&cap)

	// No ledger rows yet: everything is zero, within budget.
	snap := decodeBudget(f.t, f.do(f.s.taskBudget, "GET", "/api/tasks/"+taskID+"/budget", taskID))
	if snap.TaskID != taskID || snap.Spent24hUSD != 0 || snap.RunSpendUSD != 0 {
		t.Fatalf("fresh snapshot = %+v", snap)
	}
	if snap.LimitUSD != 5.0 || snap.LimitSource != "task" || snap.RemainingUSD != 5.0 || !snap.WithinBudget || snap.Breached {
		t.Fatalf("fresh snapshot limits = %+v", snap)
	}

	// Two committed turns in-window ($1.25 each) + one failed ($0.00) +
	// one ok row back-dated beyond 24h (excluded) → spent_24h = 2.50.
	f.seed(taskID, 1.25, "ok", 0)
	f.seed(taskID, 1.25, "ok", 0)
	f.seed(taskID, 0, "error", 0)
	f.seed(taskID, 3.00, "ok", 25*time.Hour)

	snap = decodeBudget(f.t, f.do(f.s.taskBudget, "GET", "/api/tasks/"+taskID+"/budget", taskID))
	if snap.Spent24hUSD < 2.5-1e-9 || snap.Spent24hUSD > 2.5+1e-9 {
		t.Fatalf("spent_24h = %v, want 2.50 (the 25h row must be excluded)", snap.Spent24hUSD)
	}
	if snap.TotalUSD < 2.5-1e-9 || snap.RemainingUSD < 2.5-1e-9 || snap.RemainingUSD > 2.5+1e-9 {
		t.Fatalf("totals = %+v", snap)
	}
	if !snap.WithinBudget || snap.Breached {
		t.Fatalf("2.50 of 5.00 must be within budget: %+v", snap)
	}

	// Book run spend into the gate: the next snapshot reflects it.
	gate := f.s.engine.usdGateFor(taskID)
	gate.Breaker().RecordTurn(1.00)
	snap = decodeBudget(f.t, f.do(f.s.taskBudget, "GET", "/api/tasks/"+taskID+"/budget", taskID))
	if snap.RunSpendUSD != 1.0 {
		t.Fatalf("run_spend = %v, want 1.00", snap.RunSpendUSD)
	}
	if snap.TotalUSD < 3.5-1e-9 {
		t.Fatalf("total = %v, want 3.50", snap.TotalUSD)
	}

	// Unknown task → 404.
	if rec := f.do(f.s.taskBudget, "GET", "/api/tasks/999999/budget", "999999"); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown task budget = %d, want 404", rec.Code)
	}
}

func TestTaskBudgetFlipsBreachedAfterBreach(t *testing.T) {
	f := newBudgetFixture(t)
	cap := 1.0
	taskID := f.task(&cap)
	f.seed(taskID, 1.50, "ok", 0) // spent_24h over the cap
	snap := decodeBudget(f.t, f.do(f.s.taskBudget, "GET", "/api/tasks/"+taskID+"/budget", taskID))
	if snap.WithinBudget || !snap.Breached {
		t.Fatalf("over-cap snapshot must be within_budget=false, breached=true: %+v", snap)
	}
	if snap.RemainingUSD != 0 {
		t.Fatalf("remaining must floor at 0, got %v", snap.RemainingUSD)
	}
}

func TestPatchMaxCostUSDContract(t *testing.T) {
	f := newBudgetFixture(t)
	taskID := f.task(nil)

	patch := func(body map[string]any) *httptest.ResponseRecorder {
		f.t.Helper()
		var buf bytes.Buffer
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			f.t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPatch, "/api/tasks/"+taskID, &buf)
		req.SetPathValue("id", taskID) // direct invocation: the mux normally fills {id}
		rec := httptest.NewRecorder()
		f.s.updateTaskMetadata(rec, withPrincipal(req, Principal{UserID: 7, Username: "budget-tester"}))
		return rec
	}

	// Invalid values are 400 (negative, zero, NaN, Inf).
	for _, bad := range []any{-1.0, 0} {
		if rec := patch(map[string]any{"max_cost_usd": bad}); rec.Code != http.StatusBadRequest {
			t.Fatalf("max_cost_usd=%v → %d, want 400 (%s)", bad, rec.Code, rec.Body.String())
		}
	}
	for _, raw := range []string{"NaN", "Infinity"} {
		var v float64
		if err := json.Unmarshal([]byte(raw), &v); err == nil {
			if rec := patch(map[string]any{"max_cost_usd": v}); rec.Code != http.StatusBadRequest {
				t.Fatalf("max_cost_usd=%s → %d, want 400", raw, rec.Code)
			}
		}
	}
	// A valid value persists and shows up in the DTO.
	rec := patch(map[string]any{"max_cost_usd": 3.5})
	if rec.Code != http.StatusOK {
		t.Fatalf("valid patch = %d: %s", rec.Code, rec.Body.String())
	}
	var dto TaskDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	if dto.MaxCostUSD == nil || *dto.MaxCostUSD != 3.5 {
		t.Fatalf("DTO max_cost_usd = %v, want 3.5", dto.MaxCostUSD)
	}
	// ...and the breaker's limit resolution picks it up immediately.
	got := f.s.engine.resolveUSDLimit(taskID)
	if got.Source != "task" || got.USD != 3.5 {
		t.Fatalf("limit after patch = %+v, want 3.50/task", got)
	}
}

func TestUSDSummaryEndpoint(t *testing.T) {
	f := newBudgetFixture(t)
	taskID := f.task(nil)
	f.seed(taskID, 0.40, "ok", 0)
	f.seed(taskID, 0, "error", 0)

	// Invalid windows are 400 without touching the ledger.
	for _, raw := range []string{"0", "-2", "91", "abc"} {
		if rec := f.do(f.s.usdSummary, "GET", "/api/usd/summary?days="+raw); rec.Code != http.StatusBadRequest {
			t.Fatalf("days=%s → %d, want 400", raw, rec.Code)
		}
	}
	rec := f.do(f.s.usdSummary, "GET", "/api/usd/summary?days=7")
	if rec.Code != http.StatusOK {
		t.Fatalf("summary = %d: %s", rec.Code, rec.Body.String())
	}
	var sum struct {
		Days       int     `json:"days"`
		TotalUSD   float64 `json:"total_usd"`
		TotalCalls int64   `json:"total_calls"`
		ErrorCalls int64   `json:"error_calls"`
		Daily      []struct {
			Date       string  `json:"date"`
			CostUSD    float64 `json:"cost_usd"`
			Calls      int64   `json:"calls"`
			ErrorCalls int64   `json:"error_calls"`
		} `json:"daily"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	if sum.Days != 7 || len(sum.Daily) != 7 {
		t.Fatalf("summary shape = %d days, %d rows", sum.Days, len(sum.Daily))
	}
	if sum.TotalUSD < 0.4-1e-9 || sum.TotalCalls != 2 || sum.ErrorCalls != 1 {
		t.Fatalf("summary totals = %v/%d/%d, want 0.40/2/1", sum.TotalUSD, sum.TotalCalls, sum.ErrorCalls)
	}
	if today := sum.Daily[len(sum.Daily)-1]; today.CostUSD < 0.4-1e-9 || today.Calls != 2 || today.ErrorCalls != 1 {
		t.Fatalf("today row = %+v", today)
	}
}

func TestSSEBudgetBreachEventAndTerminalTask(t *testing.T) {
	f := newBudgetFixture(t)
	cap := 1.0
	taskID := f.task(&cap)
	f.seed(taskID, 2.00, "ok", 0) // ledger spend already over the $1 cap

	ch, unsub := f.s.engine.Broadcaster().Subscribe(taskID)
	defer unsub()

	// The pre-turn gate refuses the next turn → the breach path fires exactly
	// once: hard-terminal (timeout, end_reason=budget) + budget_breach event.
	gate := f.s.engine.usdGateFor(taskID)
	err := gate.CheckBeforeTurn(f.s.ctx)
	if err == nil {
		t.Fatal("the gate must refuse a turn whose 24h spend is over the cap")
	}
	if !errors.Is(err, budget.ErrBudgetExceeded) {
		t.Fatalf("refusal must be a budget breach, got %v", err)
	}
	if !gate.Breaker().Breached() {
		t.Fatal("the breaker must be breached")
	}

	// SSE subscriber receives the budget_breach event with end_reason=budget.
	var got *db.Activity
	deadline := time.After(5 * time.Second)
	for got == nil {
		select {
		case a, ok := <-ch:
			if !ok {
				t.Fatal("SSE channel closed before the breach event arrived")
			}
			if a.Kind == "budget" {
				got = &a
			}
		case <-deadline:
			t.Fatal("timed out waiting for the budget_breach SSE event")
		}
	}
	var meta map[string]any
	if err := json.Unmarshal(got.Metadata, &meta); err != nil {
		t.Fatalf("breach metadata is not JSON: %v (%s)", err, got.Metadata)
	}
	if meta["event"] != "budget_breach" {
		t.Fatalf("event = %v, want budget_breach (%v)", meta["event"], meta)
	}
	if meta["end_reason"] != "budget" {
		t.Fatalf("end_reason = %v, want budget", meta["end_reason"])
	}
	if spent, _ := meta["spent_usd"].(float64); spent < 2.0-1e-9 {
		t.Fatalf("spent_usd = %v, want >= 2.00", meta["spent_usd"])
	}
	if limit, _ := meta["limit_usd"].(float64); limit != 1.0 {
		t.Fatalf("limit_usd = %v, want 1.00", meta["limit_usd"])
	}

	// The task is hard-terminal with end_reason=budget in the store.
	var status, endReason string
	if err := f.pg.QueryRow(`SELECT status, COALESCE(end_reason,'') FROM tasks WHERE id=$1`, taskNum(taskID)).Scan(&status, &endReason); err != nil {
		t.Fatal(err)
	}
	if status != "timeout" || endReason != "budget" {
		t.Fatalf("task = (%s, %s), want (timeout, budget)", status, endReason)
	}
	if live, ok := f.m.Task(taskID); ok {
		if st := f.s.resolvedTaskStatus(live); st != "timeout" {
			t.Fatalf("live task derived status = %s, want timeout", st)
		}
	}
}

// scriptedUsageLLM books turns through the gate's REAL provider path (the
// same afterTurn booking every task turn takes — which is what fires the SSE
// budget_warning at the 80% crossing): Complete returns the scripted usage
// verbatim, priced by the test's CallMeta.
type scriptedUsageLLM struct{ usage llm.Usage }

func (p *scriptedUsageLLM) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.UserText("ok"), "end_turn", p.usage, nil
}

func (p *scriptedUsageLLM) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {} // unused: the test books via Complete
}

func TestSSEBudgetWarningEvent(t *testing.T) {
	f := newBudgetFixture(t)
	cap := 1.0
	taskID := f.task(&cap)

	ch, unsub := f.s.engine.Broadcaster().Subscribe(taskID)
	defer unsub()

	// Two gated provider turns priced at $10/$10 per 1M tokens: the first
	// books $0.50 (50% of the cap — must NOT warn), the second $0.35,
	// crossing 80% of the $1.00 limit with a $0.85 total. Booking goes
	// through WrapProvider so the gate's afterTurn hook runs — a bare
	// Breaker.RecordTurn never reaches the SSE emission, by design.
	gate := f.s.engine.usdGateFor(taskID)
	fake := &scriptedUsageLLM{}
	prov := budget.WrapProvider(fake, gate, budget.CallMeta{
		TaskID:    taskID,
		ProfileID: "9",
		Provider:  "openai",
		Model:     "fake-1",
		Prices:    func(context.Context) (float64, float64) { return 10, 10 },
	})

	fake.usage = llm.Usage{InputTokens: 50000} // $0.50
	if _, _, _, err := prov.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
		t.Fatalf("50%% turn failed: %v", err)
	}
	// The event is emitted synchronously inside the booking, so once the
	// turn returns an empty channel proves 50% did not warn.
	select {
	case a := <-ch:
		t.Fatalf("50%% must not warn, got kind=%s summary=%q", a.Kind, a.Summary)
	default:
	}

	fake.usage = llm.Usage{InputTokens: 35000} // +$0.35 → 85% crossing
	if _, _, _, err := prov.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
		t.Fatalf("85%% turn failed: %v", err)
	}

	var got *db.Activity
	deadline := time.After(5 * time.Second)
	for got == nil {
		select {
		case a, ok := <-ch:
			if !ok {
				t.Fatal("SSE channel closed before the warning event arrived")
			}
			if a.Kind == "budget" {
				got = &a
			}
		case <-deadline:
			t.Fatal("timed out waiting for the budget_warning SSE event")
		}
	}
	var meta map[string]any
	if err := json.Unmarshal(got.Metadata, &meta); err != nil {
		t.Fatal(err)
	}
	if meta["event"] != "budget_warning" {
		t.Fatalf("event = %v, want budget_warning (%v)", meta["event"], meta)
	}
	if percent, _ := meta["percent"].(float64); percent < 0.8-1e-9 {
		t.Fatalf("percent = %v, want >= 0.8", meta["percent"])
	}
	if spent, _ := meta["spent_usd"].(float64); spent < 0.85-1e-9 {
		t.Fatalf("spent_usd = %v, want >= 0.85", meta["spent_usd"])
	}
	// The task stays live (a warning is not a breach).
	var one int
	if err := f.pg.QueryRow(`SELECT 1 FROM tasks WHERE id=$1 AND status NOT IN ('done','failed','timeout')`, taskNum(taskID)).Scan(&one); err != nil {
		t.Fatalf("warning must not settle the task: %v", err)
	}
}

func taskNum(id string) int64 {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0
	}
	return n
}
