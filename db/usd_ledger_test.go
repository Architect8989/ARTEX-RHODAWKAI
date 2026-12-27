package db

// usd_ledger_test.go — the PR10 storage suite (live-PG: skips cleanly without
// ARTEX_PG_DSN, runs green with it). Covers migration 0042 applying cleanly,
// the ledger insert + rolling 24-hour window, the per-day summary, and the
// tasks.max_cost_usd create/get/patch wiring.

import (
	"context"
	"errors"
	"math"
	"strconv"
	"testing"
)

func openUSDLedgerDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	// Every test starts from an empty ledger: the suite shares one Postgres
	// database, and the platform-wide USDSummaryDaily / /api/usd/summary
	// assertions would otherwise count rows booked by an earlier test.
	if _, err := d.Exec(`DELETE FROM usd_ledger`); err != nil {
		t.Fatalf("clean usd_ledger: %v", err)
	}
	return d
}

func TestMigration0042USDLedgerSchema(t *testing.T) {
	d := openUSDLedgerDB(t)
	// The table and both indexes exist after Open applied 0042.
	var count int
	if err := d.QueryRow(`SELECT COUNT(*) FROM pg_indexes
WHERE tablename='usd_ledger' AND indexname IN ('idx_usd_ledger_task_recorded','idx_usd_ledger_recorded')`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("found %d of the usd_ledger indexes, want 2", count)
	}
	var cols int
	if err := d.QueryRow(`SELECT COUNT(*) FROM information_schema.columns
WHERE table_name='tasks' AND column_name='max_cost_usd'`).Scan(&cols); err != nil {
		t.Fatal(err)
	}
	if cols != 1 {
		t.Fatal("tasks.max_cost_usd is missing after migration 0042")
	}
}

func TestInsertUSDLedgerAndTaskSpend24h(t *testing.T) {
	d := openUSDLedgerDB(t)
	ctx := context.Background()
	tk, err := d.CreateTask("usd ledger spend window", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Two entries inside the 24h window (one ok, one failed BUG-007 row) and
	// one entry back-dated 25 hours (excluded from the rolling window).
	if err := d.InsertUSDLedger(ctx, USDLedgerEntry{
		TaskID: usdTaskIDString(tk.ID), ProfileID: "7", Provider: "openai", Model: "gpt-fake",
		InputTokens: 1000, OutputTokens: 500, CostUSD: 1.25, Status: "ok",
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertUSDLedger(ctx, USDLedgerEntry{
		TaskID: usdTaskIDString(tk.ID), Model: "gpt-fake",
		CostUSD: 0, Status: "error", ErrorMsg: "upstream 500",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO usd_ledger(task_id, cost_usd, status, recorded_at)
VALUES ($1, 9.99, 'ok', NOW() - INTERVAL '25 hours')`, usdTaskIDString(tk.ID)); err != nil {
		t.Fatal(err)
	}

	spent, err := d.TaskUSDSpend24h(ctx, usdTaskIDString(tk.ID))
	if err != nil {
		t.Fatal(err)
	}
	// Only the 1.25 counts: the failed row books $0.00 (BUG-007) and the
	// 25-hour-old entry is outside the rolling window.
	if spent < 1.25-1e-9 || spent > 1.25+1e-9 {
		t.Fatalf("TaskUSDSpend24h = %v, want 1.25", spent)
	}

	// An unknown task has no spend.
	empty, err := d.TaskUSDSpend24h(ctx, "no-such-task")
	if err != nil || empty != 0 {
		t.Fatalf("unknown task spend = (%v, %v), want (0, nil)", empty, err)
	}
}

func TestUSDSummaryDaily(t *testing.T) {
	d := openUSDLedgerDB(t)
	ctx := context.Background()
	tk, err := d.CreateTask("usd summary daily", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	today := UTCDayLabel(0)
	if _, err := d.Exec(`INSERT INTO usd_ledger(task_id, model, cost_usd, status, recorded_at)
VALUES ($1, 'm', 0.40, 'ok', date_trunc('day', NOW() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' + INTERVAL '1 hour')`, usdTaskIDString(tk.ID)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO usd_ledger(task_id, cost_usd, status, error_msg, recorded_at)
VALUES ($1, 0, 'error', 'boom', date_trunc('day', NOW() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' + INTERVAL '2 hours')`, usdTaskIDString(tk.ID)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO usd_ledger(task_id, model, cost_usd, status, recorded_at)
VALUES ($1, 'm', 2.00, 'ok', (date_trunc('day', NOW() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC') - INTERVAL '1 day' + INTERVAL '3 hours')`, usdTaskIDString(tk.ID)); err != nil {
		t.Fatal(err)
	}

	sum, err := d.USDSummaryDaily(ctx, 7)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Days != 7 || len(sum.Daily) != 7 {
		t.Fatalf("summary shape = days %d, %d daily rows, want 7/7", sum.Days, len(sum.Daily))
	}
	// The window is oldest-first and ends today.
	if sum.Daily[6].Date != today {
		t.Fatalf("last day = %s, want today %s", sum.Daily[6].Date, today)
	}
	byDate := map[string]USDDay{}
	for _, day := range sum.Daily {
		byDate[day.Date] = day
	}
	yesterday := UTCDayLabel(1)
	if got := byDate[yesterday]; got.CostUSD < 2.0-1e-9 || got.Calls != 1 || got.ErrorCalls != 0 {
		t.Fatalf("yesterday = %+v, want cost 2.00, 1 call, 0 errors", got)
	}
	if got := byDate[today]; got.CostUSD < 0.40-1e-9 || got.Calls != 2 || got.ErrorCalls != 1 {
		t.Fatalf("today = %+v, want cost 0.40, 2 calls, 1 error", got)
	}
	if sum.TotalUSD < 2.40-1e-9 || sum.TotalUSD > 2.40+1e-9 {
		t.Fatalf("total = %v, want 2.40", sum.TotalUSD)
	}
	if sum.TotalCalls != 3 || sum.ErrorCalls != 1 {
		t.Fatalf("totals = %d calls / %d errors, want 3/1", sum.TotalCalls, sum.ErrorCalls)
	}
	// The window clamps at the store boundary too.
	if sum, err := d.USDSummaryDaily(ctx, 500); err != nil || sum.Days != MaxUSDSummaryDays {
		t.Fatalf("days=500 clamped to %d (err %v), want %d", sum.Days, err, MaxUSDSummaryDays)
	}
}

func TestTaskMaxCostUSDCRUD(t *testing.T) {
	d := openUSDLedgerDB(t)
	cap := 2.50
	tk, err := d.CreateTaskWithOptions("max cost crud", "goal", TaskCreateOptions{MaxCostUSD: &cap})
	if err != nil {
		t.Fatal(err)
	}
	got, err := d.GetTask(tk.ID)
	if err != nil || got == nil {
		t.Fatalf("GetTask: %+v %v", got, err)
	}
	if got.MaxCostUSD == nil || *got.MaxCostUSD != cap {
		t.Fatalf("created cap = %v, want 2.50", got.MaxCostUSD)
	}

	// PATCH: raise the cap; then reject an invalid one.
	newCap := 9.99
	updated, err := d.UpdateTask(tk.ID, TaskPatch{MaxCostUSD: &newCap})
	if err != nil || updated == nil {
		t.Fatalf("patch cap: %+v %v", updated, err)
	}
	if updated.MaxCostUSD == nil || *updated.MaxCostUSD != newCap {
		t.Fatalf("patched cap = %v, want 9.99", updated.MaxCostUSD)
	}
	bad := -1.0
	if _, err := d.UpdateTask(tk.ID, TaskPatch{MaxCostUSD: &bad}); !errors.Is(err, ErrTaskMaxCostInvalid) {
		t.Fatalf("negative cap must be ErrTaskMaxCostInvalid, got %v", err)
	}
	zero := 0.0
	if _, err := d.UpdateTask(tk.ID, TaskPatch{MaxCostUSD: &zero}); !errors.Is(err, ErrTaskMaxCostInvalid) {
		t.Fatalf("zero cap must be ErrTaskMaxCostInvalid, got %v", err)
	}
	nan := math.NaN()
	if _, err := d.UpdateTask(tk.ID, TaskPatch{MaxCostUSD: &nan}); !errors.Is(err, ErrTaskMaxCostInvalid) {
		t.Fatalf("NaN cap must be ErrTaskMaxCostInvalid, got %v", err)
	}
	inf := math.Inf(1)
	if _, err := d.UpdateTask(tk.ID, TaskPatch{MaxCostUSD: &inf}); !errors.Is(err, ErrTaskMaxCostInvalid) {
		t.Fatalf("Inf cap must be ErrTaskMaxCostInvalid, got %v", err)
	}
	// nil patch leaves the value untouched.
	after, err := d.UpdateTask(tk.ID, TaskPatch{Name: strPtr("renamed")})
	if err != nil || after == nil {
		t.Fatalf("nil-cap patch: %+v %v", after, err)
	}
	if after.MaxCostUSD == nil || *after.MaxCostUSD != newCap {
		t.Fatalf("nil patch must leave the cap at 9.99, got %v", after.MaxCostUSD)
	}

	// Creation rejects invalid caps as well.
	if _, err := d.CreateTaskWithOptions("bad cap", "goal", TaskCreateOptions{MaxCostUSD: &zero}); !errors.Is(err, ErrTaskMaxCostInvalid) {
		t.Fatalf("create with zero cap must be ErrTaskMaxCostInvalid, got %v", err)
	}
	// A task created without a cap leaves the column NULL.
	plain, err := d.CreateTask("no cap", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTask(plain.ID)
	if err != nil || got == nil {
		t.Fatalf("GetTask plain: %+v %v", got, err)
	}
	if got.MaxCostUSD != nil {
		t.Fatalf("unset cap must be nil, got %v", *got.MaxCostUSD)
	}
}

func usdTaskIDString(id int64) string {
	return strconv.FormatInt(id, 10)
}
