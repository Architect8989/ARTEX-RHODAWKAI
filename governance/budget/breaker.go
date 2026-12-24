package budget

// breaker.go — the per-task pre-turn hard USD breaker. Concurrency-safe: the
// mutex makes every check and every booking atomic, so parallel workers on
// the same task can never lose a spend update and the recorded balance only
// ever moves forward. Like Rhodawk's telemetry.py hard breaker, the gate
// checks the recorded balance BEFORE dispatching; the only spend it cannot
// see is turn cost still in flight (checked concurrently), which is bounded
// by the number of concurrently running turns.

import (
	"context"
	"fmt"
	"log"
	"math"
	"sync"
)

// WarnThreshold is the fraction of the limit at which the one-time
// budget_warning event fires (80% of the effective cap).
const WarnThreshold = 0.8

// TurnState is the breaker's state after one booking, carried to the caller's
// callbacks (SSE emission lives outside this package).
type TurnState struct {
	LimitUSD     float64
	Source       string // task | env | default
	Spent24hUSD  float64
	RunSpendUSD  float64
	TotalUSD     float64 // Spent24hUSD + RunSpendUSD
	Percent      float64 // TotalUSD / LimitUSD (0 when the limit is 0)
	WarningFired bool    // true exactly once per breaker, at the 80% crossing
}

// BreakerOptions configure one per-task breaker. Limit and Spent24h are
// seams: the server wires Limit to the task-row/env/default resolution and
// Spent24h to db.TaskUSDSpend24h; unit tests wire fakes.
type BreakerOptions struct {
	// Limit resolves the effective cap on every check (so a PATCH of
	// tasks.max_cost_usd takes effect on the next turn without a restart).
	// nil = the $5.00 default.
	Limit func() Limit
	// Spent24h reads the rolling 24-hour ledger sum; nil = 0 (DB-free paths).
	Spent24h func(ctx context.Context) (float64, error)
	// OnSpendError, when set, receives ledger read failures (they fail closed:
	// CheckBeforeTurn refuses the turn until spend is readable again).
	OnSpendError func(err error)
}

// Breaker is the per-task hard-cost state machine.
type Breaker struct {
	mu       sync.Mutex
	opts     BreakerOptions
	runSpend float64
	warned   bool
	breached bool
}

// NewBreaker builds a breaker. options may be zero-valued.
func NewBreaker(options BreakerOptions) *Breaker {
	return &Breaker{opts: options}
}

// limitLocked resolves the effective cap.
func (b *Breaker) limitLocked() Limit {
	if b.opts.Limit == nil {
		return Limit{USD: DefaultMaxDailyCostUSD, Source: SourceDefault}
	}
	l := b.opts.Limit()
	if l.USD <= 0 || math.IsNaN(l.USD) || math.IsInf(l.USD, 0) || l.Source == "" {
		return Limit{USD: DefaultMaxDailyCostUSD, Source: SourceDefault}
	}
	return l
}

// CheckBeforeTurn gates the next turn: it computes spent_24h + run_spend
// against the effective limit BEFORE the caller dispatches its Stream or
// Complete call. Returns *BudgetExceededError (matching ErrBudgetExceeded)
// on breach, a plain error when the 24h ledger is unreadable (fail closed on
// unknown spend), and nil when the turn may start.
func (b *Breaker) CheckBeforeTurn(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.breached {
		l := b.limitLocked()
		return &BudgetExceededError{
			SpentUSD: b.runSpend, LimitUSD: l.USD, Source: l.Source,
			RunSpend: b.runSpend, Spent24h: 0,
		}
	}
	l := b.limitLocked()
	spent24h, run, err := b.balanceLocked(ctx)
	if err != nil {
		if b.opts.OnSpendError != nil {
			b.opts.OnSpendError(err)
		}
		return fmt.Errorf("usd breaker: 24h spend unreadable, refusing the turn: %w", err)
	}
	total := spent24h + run
	if total >= l.USD {
		b.breached = true
		return &BudgetExceededError{
			SpentUSD: total, LimitUSD: l.USD, Source: l.Source,
			RunSpend: run, Spent24h: spent24h,
		}
	}
	return nil
}

// RecordTurn books one completed turn's cost into the run spend and returns
// the resulting state (with WarningFired set exactly once at the 80%
// crossing). A non-finite or negative cost books nothing.
func (b *Breaker) RecordTurn(cost float64) TurnState {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !math.IsNaN(cost) && !math.IsInf(cost, 0) && cost > 0 {
		b.runSpend += cost
	}
	l := b.limitLocked()
	spent24h, run, err := b.balanceLocked(context.Background())
	if err != nil {
		// Unreadable ledger mid-run: report the run side only; the next
		// CheckBeforeTurn will fail closed if it still cannot read.
		spent24h = 0
		if b.opts.OnSpendError != nil {
			b.opts.OnSpendError(err)
		}
	}
	st := TurnState{
		LimitUSD: l.USD, Source: l.Source,
		Spent24hUSD: spent24h, RunSpendUSD: run,
		TotalUSD: spent24h + run,
	}
	if l.USD > 0 {
		st.Percent = st.TotalUSD / l.USD
	}
	if !b.warned && l.USD > 0 && st.Percent >= WarnThreshold {
		b.warned = true
		st.WarningFired = true
	}
	return st
}

// Breached reports whether the breaker has refused a turn (sticky for the
// life of the breaker; a revived task gets a fresh breaker with its run).
func (b *Breaker) Breached() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.breached
}

// RunSpend returns the in-process booked spend of the current run.
func (b *Breaker) RunSpend() float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.runSpend
}

// Warned reports whether the 80% warning already fired.
func (b *Breaker) Warned() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.warned
}

// logSpendError is the default OnSpendError when none is wired.
func logSpendError(err error) {
	log.Printf("[usd-budget] %v", err)
}

// balanceLocked is shared plumbing: resolves the current 24h + run balance,
// or a non-breach error when the ledger is unreadable (fail closed on unknown
// spend, the same policy as the engine's token-budget ledger). The caller
// holds b.mu.
func (b *Breaker) balanceLocked(ctx context.Context) (spent24h, run float64, err error) {
	if b.opts.Spent24h != nil {
		spent24h, err = b.opts.Spent24h(ctx)
		if err != nil {
			return 0, b.runSpend, err
		}
	}
	if math.IsNaN(spent24h) || math.IsInf(spent24h, 0) || spent24h < 0 {
		spent24h = 0
	}
	return spent24h, b.runSpend, nil
}
