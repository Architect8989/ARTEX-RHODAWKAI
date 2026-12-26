package budget

// provider.go — WrapProvider: the llm.Provider decorator that makes the hard
// breaker unavoidable. Every Stream/Complete call the task makes goes through
// one Gate: CheckBeforeTurn runs BEFORE the inner provider is touched (a
// breach never dispatches the LLM HTTP request), the returned usage is priced
// with the task profile's per-1M rates and booked into usd_ledger, a FAILED
// call books $0.00 with status="error" and a redacted message (BUG-007), and
// a breach fires the caller's OnBreach hook exactly once (cancel + hard
// terminal + SSE). Token/turn budgets (agent/budget.go) are untouched: this
// decorator sits above them and only adds the USD dimension.

import (
	"context"
	"errors"
	"iter"
	"log"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// CallMeta identifies one call site of the wrapped provider for the ledger.
type CallMeta struct {
	// Prices resolves the active profile's per-1M USD rates for the call
	// (nil = unpriced: cost 0.00 is booked, the same convention as the EUR
	// projection — cost is computed only when a price is set).
	Prices func(ctx context.Context) (inPer1M, outPer1M float64)
	// TaskID/ProfileID/Provider/Model identify the ledger row.
	TaskID    string
	ProfileID string
	Provider  string
	Model     string
}

// GateConfig wires one task's gate. Store may be nil (DB-free paths): the
// breaker still tracks run spend and still enforces the limit, but nothing is
// persisted. OnBreach/OnWarning fire OUTSIDE the breaker mutex.
type GateConfig struct {
	Breaker *Breaker
	Store   Store // nil = run in memory only (still enforced)
	// OnBreach fires exactly once, when CheckBeforeTurn first refuses a turn.
	OnBreach func(ctx context.Context, err *BudgetExceededError)
	// OnWarning fires exactly once, when a booking crosses 80% of the limit.
	OnWarning func(ctx context.Context, st TurnState)
	// OnBookError receives persistence failures (best-effort ledger: log only).
	OnBookError func(err error)
}

// Gate owns a task's breaker, its ledger booking and its callbacks. Wrap
// attaches the per-call-site identity (prices, profile, model) because one
// task can run several providers (agent bindings, the profile chain, the
// global failover pool) inside the same breaker.
type Gate struct {
	breaker    *Breaker
	store      Store
	onBreach   func(ctx context.Context, err *BudgetExceededError)
	onWarning  func(ctx context.Context, st TurnState)
	onBookErr  func(err error)
	breachOnce sync.Once // OnBreach fires exactly once per gate (cancel+terminal+SSE is not repeatable)
}

// NewGate builds a gate. A nil breaker gets a default one.
func NewGate(cfg GateConfig) *Gate {
	b := cfg.Breaker
	if b == nil {
		b = NewBreaker(BreakerOptions{})
	}
	bookErr := cfg.OnBookError
	if bookErr == nil {
		bookErr = func(err error) { log.Printf("[usd-budget] ledger insert failed: %v", err) }
	}
	return &Gate{
		breaker: b, store: cfg.Store,
		onBreach: cfg.OnBreach, onWarning: cfg.OnWarning, onBookErr: bookErr,
	}
}

// Breaker exposes the gate's breaker (for the budget API's run_spend).
func (g *Gate) Breaker() *Breaker { return g.breaker }

// CheckBeforeTurn gates one turn and fires OnBreach exactly once on the
// first refusal (repeated refusals return the typed error without re-firing).
func (g *Gate) CheckBeforeTurn(ctx context.Context) error {
	err := g.breaker.CheckBeforeTurn(ctx)
	if err == nil {
		return nil
	}
	var breach *BudgetExceededError
	if errors.As(err, &breach) {
		g.breachOnce.Do(func() {
			if g.onBreach != nil {
				g.onBreach(ctx, breach)
			}
		})
	}
	return err
}

// Wrap decorates inner with the gate: gate → inner → price → book. meta
// identifies the call site (per-1M prices, profile, provider, model).
func (g *Gate) Wrap(inner llm.Provider, meta CallMeta) llm.Provider {
	return &gateProvider{gate: g, inner: inner, meta: meta}
}

// WrapProvider is the one-call integration helper: WrapProvider(inner, gate, meta).
func WrapProvider(inner llm.Provider, g *Gate, meta CallMeta) llm.Provider {
	if g == nil {
		return inner
	}
	return g.Wrap(inner, meta)
}

type gateProvider struct {
	gate  *Gate
	inner llm.Provider
	meta  CallMeta
}

// Stream gates the turn, forwards every event (accumulating usage with the
// same MergeEcho semantics as llmrec, so echoed input counts are not
// double-booked), and books once at the end: $0.00 + status="error" on a
// failed call (BUG-007), the priced cost on a committed one.
func (p *gateProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if err := p.gate.CheckBeforeTurn(ctx); err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		var acc llm.Usage
		var callErr error
		for ev, err := range p.inner.Stream(ctx, req) {
			if err != nil {
				callErr = err
				break
			}
			acc.MergeEcho(ev.Usage)
			if !yield(ev, nil) {
				// The consumer stopped mid-stream (pause, kill, budget round
				// end). Tokens already streamed were really consumed: book
				// what was seen, as a committed turn.
				p.afterTurn(ctx, acc, nil)
				return
			}
		}
		p.afterTurn(ctx, acc, callErr)
		if callErr != nil {
			yield(llm.StreamEvent{}, callErr)
		}
	}
}

// Complete gates the turn, then books the returned usage (or $0.00 error).
func (p *gateProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if err := p.gate.CheckBeforeTurn(ctx); err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	msg, stop, usage, err := p.inner.Complete(ctx, req)
	p.afterTurn(ctx, usage, err)
	if err != nil {
		return llm.Message{}, "", usage, err
	}
	return msg, stop, usage, nil
}

// afterTurn prices and books one finished turn and fires the warning side
// effect outside the breaker mutex.
func (p *gateProvider) afterTurn(ctx context.Context, usage llm.Usage, callErr error) {
	var cost float64
	status := StatusOK
	errMsg := ""
	switch {
	case callErr != nil:
		// BUG-007: a failed completion books $0.00 — never token cost on a
		// failed call — with a short redacted reason.
		status = StatusError
		errMsg = RedactError(callErr)
	default:
		var inP, outP float64
		if p.meta.Prices != nil {
			inP, outP = p.meta.Prices(ctx)
		}
		cost = CostUSD(int64(usage.InputTokens), int64(usage.OutputTokens), inP, outP)
	}
	p.gate.book(ctx, Entry{
		TaskID:       p.meta.TaskID,
		ProfileID:    p.meta.ProfileID,
		Provider:     p.meta.Provider,
		Model:        p.meta.Model,
		InputTokens:  int64(usage.InputTokens),
		OutputTokens: int64(usage.OutputTokens),
		CostUSD:      cost,
		Status:       status,
		ErrorMsg:     errMsg,
	})
	st := p.gate.breaker.RecordTurn(cost)
	if st.WarningFired && p.gate.onWarning != nil {
		p.gate.onWarning(ctx, st)
	}
}

// ledgerWriteTimeout bounds each detached ledger write (see Gate.book). A var
// so tests can shrink it instead of waiting the production 5 seconds.
var ledgerWriteTimeout = 5 * time.Second

func (g *Gate) book(ctx context.Context, e Entry) {
	if g.store == nil {
		return
	}
	// The ledger row must survive the turn that produced it. A turn that
	// aborts or pauses (consumer stops mid-stream, kill, budget round end,
	// BUG-007 $0.00 error bookings) cancels its context BEFORE afterTurn
	// runs, so inheriting ctx made InsertUSDLedger fail with "context
	// canceled" and the row was dropped ([usd-budget] ledger insert
	// failed). Detach from the parent's cancellation — values still flow
	// through — and bound the write with a short timeout so a wedged DB
	// cannot pin the turn goroutine.
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ledgerWriteTimeout)
	defer cancel()
	if err := g.store.InsertUSDLedger(writeCtx, e); err != nil && g.onBookErr != nil {
		g.onBookErr(err)
	}
}
