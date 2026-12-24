// Package budget implements Rhodawk's USD hard-breaker semantics (Stage 2,
// PR10) as the first package under the governance/ tree: every LLM turn is
// priced BEFORE it is dispatched, failed completions book $0.00 (BUG-007),
// and a breach settles the task hard-terminal with end_reason='budget'.
//
// The core is the Breaker: a per-task, mutex-guarded state machine whose
// CheckBeforeTurn gate computes spent_24h (the rolling 24-hour window of the
// usd_ledger projection) + run_spend (this process's already-booked turns)
// against the effective limit — tasks.max_cost_usd when set (> 0), else the
// PLATFORM_MAX_DAILY_COST_USD env value, else DefaultMaxDailyCostUSD — and
// refuses the turn with ErrBudgetExceeded before the provider's HTTP request
// ever leaves the process. WrapProvider turns that gate into an llm.Provider
// decorator so every Stream/Complete call is gated, metered and booked in one
// place, keeping agent/budget.go's token/turn budgets untouched.
package budget

import (
	"context"
	"errors"
	"math"
	"strconv"
	"strings"
)

// DefaultMaxDailyCostUSD is the platform-wide fallback cap when neither the
// task nor PLATFORM_MAX_DAILY_COST_USD sets a limit: five US dollars per task
// per rolling 24-hour window.
const DefaultMaxDailyCostUSD = 5.0

// EnvMaxDailyCostUSD names the platform default cap environment variable.
const EnvMaxDailyCostUSD = "PLATFORM_MAX_DAILY_COST_USD"

// Limit sources, reported verbatim by the budget API ("limit_source").
const (
	SourceTask    = "task"    // tasks.max_cost_usd (> 0) wins
	SourceEnv     = "env"     // PLATFORM_MAX_DAILY_COST_USD
	SourceDefault = "default" // DefaultMaxDailyCostUSD fallback
)

// Limit is the effective per-task USD cap and where it came from.
type Limit struct {
	USD    float64
	Source string
}

// Status values of a ledger entry.
const (
	StatusOK    = "ok"
	StatusError = "error"
)

// Entry is one metered LLM turn for the usd_ledger projection. It mirrors
// db.USDLedgerEntry; the server adapter converts between the two so this
// package stays storage-agnostic and unit-testable without PostgreSQL.
type Entry struct {
	TaskID       string  `json:"task_id"`
	ProfileID    string  `json:"profile_id"`
	Provider     string  `json:"provider"`
	Model        string  `json:"model"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	CostUSD      float64 `json:"cost_usd"`
	Status       string  `json:"status"`
	ErrorMsg     string  `json:"error_msg"`
}

// Store is the persistence the gate needs (implemented by *db.DB in the
// server wiring; faked in unit tests). InsertUSDLedger is best-effort by
// contract — a lost ledger row must never break the call it metered.
type Store interface {
	InsertUSDLedger(ctx context.Context, e Entry) error
	TaskUSDSpend24h(ctx context.Context, taskID string) (float64, error)
}

// LimitFromEnv parses PLATFORM_MAX_DAILY_COST_USD: a valid positive finite
// value becomes the platform cap ("env"); unset, empty, or invalid values
// (including zero/negative/NaN/Inf — a cap you cannot exceed is not a cap)
// fall back to DefaultMaxDailyCostUSD ("default"). getenv is a seam for tests;
// pass os.Getenv in production.
func LimitFromEnv(getenv func(string) string) (float64, string) {
	raw := strings.TrimSpace(getenv(EnvMaxDailyCostUSD))
	if raw == "" {
		return DefaultMaxDailyCostUSD, SourceDefault
	}
	if v, err := strconv.ParseFloat(raw, 64); err == nil && isValidPrice(v) {
		return v, SourceEnv
	}
	return DefaultMaxDailyCostUSD, SourceDefault
}

// CostUSD prices one turn with the task profile's per-1M-token rates:
// (inputTokens*inPricePer1M + outputTokens*outPricePer1M) / 1_000_000.0.
// Negative, NaN or Inf prices (and negative token counts) contribute nothing
// rather than producing a negative or unbounded cost — a mispriced profile
// degrades to $0.00, never to free credit.
func CostUSD(inputTokens, outputTokens int64, inPricePer1M, outPricePer1M float64) float64 {
	in := sanitizePrice(inPricePer1M)
	out := sanitizePrice(outPricePer1M)
	if in == 0 && out == 0 {
		return 0
	}
	tokens := func(n int64) float64 {
		if n < 0 {
			return 0
		}
		return float64(n)
	}
	cost := (tokens(inputTokens)*in + tokens(outputTokens)*out) / 1_000_000.0
	if math.IsNaN(cost) || math.IsInf(cost, 0) {
		return 0
	}
	return cost
}

// sanitizePrice guards a per-1M price: non-finite or negative rates are
// unusable and degrade to 0 (cost is computed only when a price is set, the
// same convention as the EUR profile-cost projection).
func sanitizePrice(p float64) float64 {
	if math.IsNaN(p) || math.IsInf(p, 0) || p < 0 {
		return 0
	}
	return p
}

func isValidPrice(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v > 0
}

// ErrBudgetExceeded is the typed breach sentinel: errors.Is(err,
// budget.ErrBudgetExceeded) is true exactly when the pre-turn hard breaker
// refused a turn (never for infrastructure failures, which surface as their
// own errors).
var ErrBudgetExceeded = errors.New("usd budget exceeded")

// BudgetExceededError carries the balance that refused the turn so the breach
// event and the API response can quote exact numbers.
type BudgetExceededError struct {
	SpentUSD float64 // spent_24h + run_spend at the moment of refusal
	LimitUSD float64
	Source   string // task | env | default
	RunSpend float64
	Spent24h float64
}

func (e *BudgetExceededError) Error() string {
	return "usd budget exceeded: spent $" + formatUSD(e.SpentUSD) +
		" >= limit $" + formatUSD(e.LimitUSD) +
		" (" + e.Source + " limit; 24h $" + formatUSD(e.Spent24h) +
		" + run $" + formatUSD(e.RunSpend) + ")"
}

// Is makes every *BudgetExceededError match errors.Is(err, ErrBudgetExceeded).
func (e *BudgetExceededError) Is(target error) bool { return target == ErrBudgetExceeded }

func formatUSD(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64)
}
