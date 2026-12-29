package server

// budget_gate.go — the server wiring of the USD hard breaker (Stage 2, PR10).
//
// One budget.Gate per task (cached on the Engine like the token-budget
// ledgers) decorates every provider the task's agents resolve through
// taskLLMRuntime.currentFor, so each Stream/Complete turn is gated, priced
// and booked before the next one dispatches:
//
//      limit:     tasks.max_cost_usd (> 0) > PLATFORM_MAX_DAILY_COST_USD > $5.00
//      spent_24h: db.TaskUSDSpend24h (rolling window of the usd_ledger projection)
//      run_spend: this process's booked turns (reset when a settled run revives)
//      breach:    task hard-terminal (end_reason=budget via SetTaskStatusGuarded),
//                 one budget_breach activity on the task stream, exec ctx cancelled
//      warning:   one budget_warning activity at the 80% crossing
//
// Unpriced profiles are metered at the conservative ceiling rates (P1/L2,
// UNPRICED_MODEL_PROFILE): a custom/OpenAI-compatible profile without positive
// per-1M pricing books non-zero rows so a runaway task trips the USD breaker
// deterministically instead of burning unlimited credit at $0.00. Only a
// profile whose operator explicitly set allow_zero_cost (alias local_free) on
// the LLM profile keeps metering $0.00. The EUR usage-cost projection is
// untouched: it keeps its unpriced-means-unpriced convention.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"sync"

	"github.com/Autumn-27/norma/llm"

	"github.com/Rhodawk-AI/platform/agent"
	"github.com/Rhodawk-AI/platform/db"
	"github.com/Rhodawk-AI/platform/governance/budget"
)

// usdGateFor returns the task's USD gate, creating it on first use. The gate
// lives for one run: resetSettledRun and the deletion cleanup drop it so a
// revived task starts from an empty run spend (the 24h ledger persists).
func (e *Engine) usdGateFor(taskID string) *budget.Gate {
	if v, ok := e.usdBudgets.Load(taskID); ok {
		return v.(*budget.Gate)
	}
	var pg *db.DB
	if e.m != nil {
		pg = e.m.pg
	}
	gate := budget.NewGate(budget.GateConfig{
		Store: e.usdStore(),
		Breaker: budget.NewBreaker(budget.BreakerOptions{
			Limit: func() budget.Limit { return e.resolveUSDLimit(taskID) },
			Spent24h: func(ctx context.Context) (float64, error) {
				if pg == nil {
					return 0, nil
				}
				spent, err := pg.TaskUSDSpend24h(ctx, taskID)
				if err != nil {
					return 0, err
				}
				// WrapProvider.afterTurn books every wrapped turn into BOTH
				// the ledger window and the breaker's run spend, and the
				// breaker's balance is additive (window + run) — so this seam
				// must hand back only the window's non-run part or every turn
				// would count twice and breach the task at half its cap. The
				// subtraction clamps at zero (a gate row can age out of the
				// 24h window while the run counter still holds it).
				if booked := e.usdGateBooked(taskID); booked > 0 && spent > 0 {
					spent -= booked
					if spent < 0 {
						spent = 0
					}
				}
				return spent, nil
			},
			OnSpendError: func(err error) {
				log.Printf("[usd-budget] task %s: %v", taskID, err)
			},
		}),
		OnBreach: func(_ context.Context, breach *budget.BudgetExceededError) {
			e.onUSDBreach(taskID, breach)
		},
		OnWarning: func(_ context.Context, st budget.TurnState) {
			e.onUSDWarning(taskID, st)
		},
	})
	v, _ := e.usdBudgets.LoadOrStore(taskID, gate)
	return v.(*budget.Gate)
}

// resolveUSDLimit is the limit precedence of PR10: the task's own cap when it
// carries one, else the PLATFORM_MAX_DAILY_COST_USD platform default.
func (e *Engine) resolveUSDLimit(taskID string) budget.Limit {
	if e.m != nil {
		if t, ok := e.m.Task(taskID); ok {
			// PR21: read the cap from the lifecycle snapshot — the PATCH path
			// mirrors it under lifecycleMu.
			if cap := t.lifecycleSnapshot().MaxCostUSD; cap != nil && *cap > 0 {
				return budget.Limit{USD: *cap, Source: budget.SourceTask}
			}
		}
	}
	usd, source := budget.LimitFromEnv(os.Getenv)
	return budget.Limit{USD: usd, Source: source}
}

// usdLedgerStore adapts *db.DB to budget.Store (the ledger row types differ
// between the storage-agnostic governance package and the db projection).
type usdLedgerStore struct {
	pg     *db.DB
	engine *Engine // wired by usdStore; advances the run's booked counter on insert
}

func (s usdLedgerStore) InsertUSDLedger(ctx context.Context, e budget.Entry) error {
	err := s.pg.InsertUSDLedger(ctx, db.USDLedgerEntry{
		TaskID:       e.TaskID,
		ProfileID:    e.ProfileID,
		Provider:     e.Provider,
		Model:        e.Model,
		InputTokens:  e.InputTokens,
		OutputTokens: e.OutputTokens,
		CostUSD:      e.CostUSD,
		Status:       e.Status,
		ErrorMsg:     e.ErrorMsg,
	})
	// A committed booking is now visible in the 24h window AND about to be
	// recorded in the breaker's run spend (WrapProvider.afterTurn does both);
	// remember this gate's share so the Spent24h seam and the budget snapshot
	// can subtract it and count the turn exactly once.
	if err == nil && s.engine != nil && e.CostUSD > 0 {
		s.engine.addUSDGateBooking(e.TaskID, e.CostUSD)
	}
	return err
}

func (s usdLedgerStore) TaskUSDSpend24h(ctx context.Context, taskID string) (float64, error) {
	return s.pg.TaskUSDSpend24h(ctx, taskID)
}

// usdBookedCounter accumulates the USD one run's gate has already inserted
// into usd_ledger. Reads happen under the breaker's mutex (the Spent24h seam),
// writes from gate.book outside it — its own mutex keeps both race-free
// without ever locking the breaker from the booking side.
type usdBookedCounter struct {
	mu  sync.Mutex
	sum float64
}

func (c *usdBookedCounter) add(usd float64) {
	c.mu.Lock()
	c.sum += usd
	c.mu.Unlock()
}

func (c *usdBookedCounter) total() float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sum
}

// usdGateBooked returns the USD this task's current-run gate has already
// inserted into usd_ledger (0 without a counter — e.g. before the first wrap).
func (e *Engine) usdGateBooked(taskID string) float64 {
	if v, ok := e.usdGateBookings.Load(taskID); ok {
		return v.(*usdBookedCounter).total()
	}
	return 0
}

func (e *Engine) addUSDGateBooking(taskID string, usd float64) {
	v, _ := e.usdGateBookings.LoadOrStore(taskID, &usdBookedCounter{})
	v.(*usdBookedCounter).add(usd)
}

// usdStore returns the ledger-backed budget.Store (nil without PostgreSQL —
// the gate still enforces the limit on run spend alone).
func (e *Engine) usdStore() budget.Store {
	if e.m == nil || e.m.pg == nil {
		return nil
	}
	return usdLedgerStore{pg: e.m.pg, engine: e}
}

// usdGateWrap wraps a resolved task provider with the task's USD gate. It is
// called from taskLLMRuntime.currentFor, i.e. for EVERY planner/worker/main
// agent turn a task makes; priceProfileID names the profile whose per-1M USD
// prices meter the call (0 = the active/default profile), and cfg carries the
// provider identity for the ledger row.
func (s *Server) usdGateWrap(taskID string, priceProfileID int64, cfg agent.Config, inner llm.Provider) llm.Provider {
	if s == nil || s.engine == nil {
		return inner
	}
	gate := s.engine.usdGateFor(taskID)
	meta := budget.CallMeta{
		TaskID: taskID,
		Prices: func(ctx context.Context) (float64, float64) {
			tp := s.usdProfilePricing(ctx, priceProfileID)
			inPer1M, outPer1M := tp.RatesFor()
			if tp.UnpricedAtCeiling() {
				s.engine.warnUnpricedProfile(taskID, profileLabel(priceProfileID), cfg.Model, inPer1M, outPer1M)
			}
			return inPer1M, outPer1M
		},
		ProfileID: profileLabel(priceProfileID),
		Provider:  string(cfg.Format),
		Model:     cfg.Model,
	}
	return budget.WrapProvider(inner, gate, meta)
}

func profileLabel(id int64) string {
	if id <= 0 {
		return ""
	}
	return strconv.FormatInt(id, 10)
}

// warnUnpricedProfile logs the one-time UNPRICED_MODEL_PROFILE notice for a
// task+profile pair (mirrors engine_budget.go's unpriced cost-budget warning,
// but for the USD breaker's ceiling-rate metering).
func (e *Engine) warnUnpricedProfile(taskID, profileID, model string, inPer1M, outPer1M float64) {
	key := taskID + "\x00" + profileID
	if _, loaded := e.usdUnpricedWarned.LoadOrStore(key, struct{}{}); loaded {
		return
	}
	log.Printf("[usd-budget] task %s %s: LLM profile %s (model %q) has no positive per-1M pricing and no allow_zero_cost opt-in; metering turns at the conservative ceiling rates $%s/$%s per 1M input/output tokens so the USD breaker trips instead of booking $0.00",
		taskID, budget.UnpricedModelProfileReason, profileID, model,
		strconv.FormatFloat(inPer1M, 'f', -1, 64), strconv.FormatFloat(outPer1M, 'f', -1, 64))
}

// usdProfilePricing resolves the pricing posture of the profile a turn runs
// on (P1/L2). Unresolvable, unpriced and mispriced profiles resolve to the
// zero-value posture, which budget.TurnPricing.RatesFor meters at the
// conservative ceiling rates — fail closed, never free — unless the profile
// row carries the explicit allow_zero_cost operator opt-in.
func (s *Server) usdProfilePricing(ctx context.Context, profileID int64) budget.TurnPricing {
	if s.m == nil || s.m.pg == nil {
		return budget.TurnPricing{}
	}
	var (
		p   *db.LLMProfile
		err error
	)
	if profileID > 0 {
		p, err = s.m.pg.ProfileByID(profileID)
	} else {
		p, err = s.m.pg.ActiveProfile()
	}
	if err != nil || p == nil {
		return budget.TurnPricing{}
	}
	return budget.TurnPricing{
		InputPerM:     p.PriceInputPerM,
		OutputPerM:    p.PriceOutputPerM,
		AllowZeroCost: p.AllowZeroCost,
	}
}

// onUSDWarning fires the one-time budget_warning activity at the 80%
// crossing: kind "budget", metadata {"event": "budget_warning", ...}.
func (e *Engine) onUSDWarning(taskID string, st budget.TurnState) {
	log.Printf("[usd-budget] task %s warning: $%.4f of $%.2f (%s limit, %.0f%%)",
		taskID, st.TotalUSD, st.LimitUSD, st.Source, st.Percent*100)
	e.emitBudgetEvent(taskID, "budget_warning", st.TotalUSD, st.LimitUSD, map[string]any{
		"percent": st.Percent,
	}, "Task USD spend crossed 80% of its hard cap: next turns keep running until the cap, then the breaker stops the task")
}

// onUSDBreach settles the breach: mark the task hard-terminal FIRST (guarded,
// so the settle sequence cannot be re-written by the engine's own wrap-up),
// emit the budget_breach activity on the task stream, then cancel the
// in-flight planner/worker contexts. The breaker refuses further turns in any
// case, so no third LLM request can ever leave the process.
func (e *Engine) onUSDBreach(taskID string, breach *budget.BudgetExceededError) {
	log.Printf("[usd-budget] task %s HARD BREAKER: %v", taskID, breach)
	if e.m != nil {
		won, err := e.m.SetTaskStatusGuarded(taskID, "timeout", db.EndReasonBudget)
		switch {
		case err != nil:
			log.Printf("[usd-budget] task %s: failed to settle the terminal state: %v", taskID, err)
		case won:
			log.Printf("[usd-budget] task %s settled hard-terminal (timeout, end_reason=budget)", taskID)
		default:
			log.Printf("[usd-budget] task %s was already terminal when the breaker tripped", taskID)
		}
	}
	e.emitBudgetEvent(taskID, "budget_breach", breach.SpentUSD, breach.LimitUSD, map[string]any{
		"end_reason": db.EndReasonBudget,
	}, "USD hard breaker tripped: spent $"+strconv.FormatFloat(breach.SpentUSD, 'f', 4, 64)+
		" >= limit $"+strconv.FormatFloat(breach.LimitUSD, 'f', 2, 64)+
		" ("+breach.Source+" limit); the task stopped with end_reason=budget")
	e.cancelExec(taskID, agent.AbortUSDBudgetBreached)
}

// emitBudgetEvent persists AND fans out one budget activity on the task
// stream (kind "budget") through the engine's single emit point, so the SSE
// stream and the stored trace never diverge.
func (e *Engine) emitBudgetEvent(taskID, event string, spentUSD, limitUSD float64, extra map[string]any, summary string) {
	if e.m == nil {
		return
	}
	live, ok := e.m.Task(taskID)
	if !ok || live == nil || live.Store == nil {
		return
	}
	meta := map[string]any{
		"event":     event,
		"spent_usd": spentUSD,
		"limit_usd": limitUSD,
	}
	for k, v := range extra {
		meta[k] = v
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return
	}
	e.emitActivity(live, db.Activity{
		Worker:   "system",
		Kind:     "budget",
		Summary:  summary,
		Metadata: raw,
	})
}

// isUSDBudgetError reports whether err is the USD hard breaker's typed
// refusal (streamTaskLLM/completeTaskLLM short-circuit it: no retry, no
// profile failover escalation, no circuit-breaker health accounting).
func isUSDBudgetError(err error) bool {
	return errors.Is(err, budget.ErrBudgetExceeded)
}

// taskBudgetSnapshot is the GET /api/tasks/{id}/budget response body (PR11).
type taskBudgetSnapshot struct {
	TaskID       string  `json:"task_id"`
	Spent24hUSD  float64 `json:"spent_24h_usd"`
	RunSpendUSD  float64 `json:"run_spend_usd"`
	TotalUSD     float64 `json:"total_usd"`
	LimitUSD     float64 `json:"limit_usd"`
	RemainingUSD float64 `json:"remaining_usd"`
	WithinBudget bool    `json:"within_budget"`
	Breached     bool    `json:"breached"`
	LimitSource  string  `json:"limit_source"` // task | env | default
}

// budgetSnapshot computes the snapshot from the task's gate (run spend + live
// limit resolution) and the ledger's rolling 24-hour window.
func (e *Engine) budgetSnapshot(ctx context.Context, taskID string) (*taskBudgetSnapshot, error) {
	gate := e.usdGateFor(taskID)
	limit := e.resolveUSDLimit(taskID)
	spent24h, err := func() (float64, error) {
		if e.m == nil || e.m.pg == nil {
			return 0, nil
		}
		return e.m.pg.TaskUSDSpend24h(ctx, taskID)
	}()
	if err != nil {
		return nil, err
	}
	// Mirror the breaker's Spent24h seam: the run's own WrapProvider bookings
	// sit in BOTH the window and the run spend below; subtracting them keeps
	// spent_24h_usd + run_spend_usd == total_usd single-counted.
	if booked := e.usdGateBooked(taskID); booked > 0 && spent24h > 0 {
		spent24h -= booked
		if spent24h < 0 {
			spent24h = 0
		}
	}
	run := gate.Breaker().RunSpend()
	total := spent24h + run
	remaining := limit.USD - total
	if remaining < 0 {
		remaining = 0
	}
	return &taskBudgetSnapshot{
		TaskID:       taskID,
		Spent24hUSD:  spent24h,
		RunSpendUSD:  run,
		TotalUSD:     total,
		LimitUSD:     limit.USD,
		RemainingUSD: remaining,
		WithinBudget: total < limit.USD,
		Breached:     total >= limit.USD,
		LimitSource:  limit.Source,
	}, nil
}

// usdGateSnapshotFor exposes the snapshot computation for the API handler.
func (s *Server) usdGateSnapshotFor(ctx context.Context, taskID string) (*taskBudgetSnapshot, error) {
	if s == nil || s.engine == nil {
		return nil, fmt.Errorf("engine not wired")
	}
	return s.engine.budgetSnapshot(ctx, taskID)
}
