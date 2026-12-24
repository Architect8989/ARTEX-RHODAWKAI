package db

// usd_ledger.go — the USD cost ledger and per-task hard-cost cap (Stage 2, PR10).
//
// One row is booked per metered LLM turn by the governance/budget gate that
// wraps every task provider call: cost_usd is the priced input/output cost of
// the completion, and a FAILED call books cost_usd = 0 with status='error' and
// a short redacted error message (BUG-007: never book token cost on a failed
// completion, never leak secrets into the ledger). The pre-turn hard breaker
// sums the rolling 24-hour window (TaskUSDSpend24h) against the task's
// max_cost_usd or the PLATFORM_MAX_DAILY_COST_USD platform default before it
// ever dispatches the next request.
//
// Strictly additive (migration 0042): a new table + its indexes and one
// nullable tasks.max_cost_usd column; no existing table is mutated.

import (
	"context"
	"errors"
	"math"
	"time"
)

// USDLedgerEntry is one row of usd_ledger: a single metered LLM turn.
// recorded_at is always set by the database (NOW()).
type USDLedgerEntry struct {
	TaskID       string  `json:"task_id"`
	ProfileID    string  `json:"profile_id"`
	Provider     string  `json:"provider"`
	Model        string  `json:"model"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	CostUSD      float64 `json:"cost_usd"`
	// Status is "ok" for a committed completion and "error" for a failed one
	// (cost 0). Anything else is written verbatim but only the two values are
	// produced by the budget gate.
	Status string `json:"status"`
	// ErrorMsg is a short, redacted failure reason (never raw API errors that
	// could carry credentials; RedactError in governance/budget produces it).
	ErrorMsg string `json:"error_msg"`
}

// InsertUSDLedger appends one metered turn. Best-effort by contract: callers
// log and continue — a lost ledger row must never break the LLM call it
// metered (mirrors InsertLLMUsage).
//
// task_id/profile_id/provider/model are TEXT NOT NULL DEFAULT ” in migration
// 0042, so an empty Go string must be inserted as ” verbatim: NULLIF-wrapping
// the parameter turns ” into SQL NULL and trips the not-null constraint
// (SQLSTATE 23502) on every failed-turn row that has no profile/provider.
func (d *DB) InsertUSDLedger(ctx context.Context, e USDLedgerEntry) error {
	if d == nil {
		return nil
	}
	if e.Status == "" {
		e.Status = "ok"
	}
	_, err := d.ExecContext(ctx, `
INSERT INTO usd_ledger(task_id, profile_id, provider, model, input_tokens, output_tokens, cost_usd, status, error_msg)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		e.TaskID, e.ProfileID, e.Provider, e.Model,
		e.InputTokens, e.OutputTokens, e.CostUSD, e.Status, e.ErrorMsg)
	return err
}

// TaskUSDSpend24h returns the rolling 24-hour USD spend of one task: the sum
// of cost_usd over entries recorded in the last 24 hours (recorded_at >=
// NOW() - INTERVAL '24 hours'). This is the number the pre-turn breaker adds
// to the in-memory run spend before every Stream/Complete call.
func (d *DB) TaskUSDSpend24h(ctx context.Context, taskID string) (float64, error) {
	if d == nil || taskID == "" {
		return 0, nil
	}
	var spent float64
	err := d.QueryRowContext(ctx, `
SELECT COALESCE(SUM(cost_usd), 0)
FROM usd_ledger
WHERE task_id=$1 AND recorded_at >= NOW() - INTERVAL '24 hours'`, taskID).Scan(&spent)
	return spent, err
}

// USDDay is one per-day aggregate of the USD summary.
type USDDay struct {
	Date       string  `json:"date"` // YYYY-MM-DD (UTC)
	CostUSD    float64 `json:"cost_usd"`
	Calls      int64   `json:"calls"`
	ErrorCalls int64   `json:"error_calls"`
}

// USDSummary is the platform-wide USD spend summary for Screen 6.
type USDSummary struct {
	Days       int      `json:"days"`
	TotalUSD   float64  `json:"total_usd"`
	TotalCalls int64    `json:"total_calls"`
	ErrorCalls int64    `json:"error_calls"`
	Daily      []USDDay `json:"daily"`
}

// MinUSDSummaryDays / MaxUSDSummaryDays bound the ?days= window of
// GET /api/usd/summary (values outside are clamped by the handler).
const (
	MinUSDSummaryDays = 1
	MaxUSDSummaryDays = 90
)

// USDSummaryDaily aggregates per-day + total USD spend and call/error counts
// over the last days days (UTC day boundaries). Every day in the window is
// present — days without ledger rows come back as zeros — so the Screen 6
// chart never needs client-side gap filling.
func (d *DB) USDSummaryDaily(ctx context.Context, days int) (*USDSummary, error) {
	if d == nil {
		return nil, nil
	}
	if days < MinUSDSummaryDays {
		days = MinUSDSummaryDays
	}
	if days > MaxUSDSummaryDays {
		days = MaxUSDSummaryDays
	}
	rows, err := d.QueryContext(ctx, `
SELECT to_char(date_trunc('day', recorded_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day,
       COALESCE(SUM(cost_usd), 0),
       COUNT(*),
       COUNT(*) FILTER (WHERE status = 'error')
FROM usd_ledger
WHERE recorded_at >= (date_trunc('day', NOW() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')
                    - ($1::int - 1) * INTERVAL '1 day'
GROUP BY 1
ORDER BY 1`, days)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byDay := map[string]USDDay{}
	for rows.Next() {
		var day USDDay
		if err := rows.Scan(&day.Date, &day.CostUSD, &day.Calls, &day.ErrorCalls); err != nil {
			return nil, err
		}
		byDay[day.Date] = day
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := &USDSummary{Days: days, Daily: make([]USDDay, 0, days)}
	// Fill the full window (UTC) so zero-spend days are explicit.
	for offset := days - 1; offset >= 0; offset-- {
		date := UTCDayLabel(offset)
		day := byDay[date]
		day.Date = date
		out.Daily = append(out.Daily, day)
		out.TotalUSD += day.CostUSD
		out.TotalCalls += day.Calls
		out.ErrorCalls += day.ErrorCalls
	}
	return out, nil
}

// UTCDayLabel renders the UTC calendar day `offset` days before today as
// YYYY-MM-DD (offset 0 = today).
func UTCDayLabel(offset int) string {
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -offset)
	return day.Format("2006-01-02")
}

// ErrTaskMaxCostInvalid: a tasks.max_cost_usd candidate must be a positive
// finite number of US dollars; the HTTP layer maps this to 400.
var ErrTaskMaxCostInvalid = errors.New("max_cost_usd must be a positive, finite number of US dollars")

// clampMaxCostUSD validates a create/patch candidate at the store boundary.
func clampMaxCostUSD(v *float64) (*float64, error) {
	if v == nil {
		return nil, nil
	}
	if *v <= 0 || math.IsNaN(*v) || math.IsInf(*v, 0) {
		return nil, ErrTaskMaxCostInvalid
	}
	return v, nil
}
