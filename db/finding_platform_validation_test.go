package db

// finding_platform_validation_test.go — the PR16 storage suite (live-PG: skips
// cleanly without ARTEX_PG_DSN, runs green with it). Covers migration 0043
// applying cleanly, the verdict write/read round trip (including the
// ErrFindingNotFound and never-validated paths), the report-ready truth table
// (ALL THREE of validated status, scope_enforced, evidence_linked are
// required), and the platform_validation projection on the finding read
// queries.

import (
	"encoding/json"
	"testing"
)

func openPlatformValidationDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func TestPlatformValidationMigration0043(t *testing.T) {
	d := openPlatformValidationDB(t)
	// Both columns exist after Open applied 0043, in the right shape.
	var cols int
	if err := d.QueryRow(`SELECT COUNT(*) FROM information_schema.columns
WHERE table_name='findings' AND column_name IN ('platform_validation','platform_validated_at')
AND is_nullable='YES'`).Scan(&cols); err != nil {
		t.Fatal(err)
	}
	if cols != 2 {
		t.Fatalf("found %d of the platform_validation columns, want 2", cols)
	}
	// The partial index exists (report gate reads newest verdicts first).
	var idx int
	if err := d.QueryRow(`SELECT COUNT(*) FROM pg_indexes
WHERE tablename='findings' AND indexname='idx_findings_platform_validated'`).Scan(&idx); err != nil {
		t.Fatal(err)
	}
	if idx != 1 {
		t.Fatal("idx_findings_platform_validated is missing after migration 0043")
	}
	// A fresh finding row keeps both columns NULL (never platform-validated).
	task, err := d.CreateTask("platform validation migration", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTaskCascade(task.ID, false, true) })
	id, err := d.AddFinding(task.ID, 0, "cors", "finding", "low", "summary", "evidence", "tester", nil)
	if err != nil {
		t.Fatal(err)
	}
	pv, err := d.GetFindingPlatformValidation(t.Context(), id)
	if err != nil || pv != nil {
		t.Fatalf("fresh finding verdict = (%v, %v), want (nil, nil)", pv, err)
	}
}

func TestPlatformValidationSetGetRoundTrip(t *testing.T) {
	d := openPlatformValidationDB(t)
	ctx := t.Context()
	task, err := d.CreateTask("platform validation round trip", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTaskCascade(task.ID, false, true) })
	id, err := d.AddFinding(task.ID, 0, "ssrf", "finding", "high", "summary", "evidence", "tester", nil)
	if err != nil {
		t.Fatal(err)
	}

	verdict := PlatformValidation{
		Status:               PlatformValidationValidated,
		GateVerdict:          "pass",
		TechnicallyConfirmed: true,
		ScopeEnforced:        true,
		EvidenceLinked:       true,
		VerifierTrace:        []map[string]any{{"method": "GET", "url": "http://target.example/", "status": float64(200)}},
		VulnClass:            "ssrf",
		EvidenceID:           "ev-pr16-test",
	}
	raw, err := json.Marshal(verdict)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingPlatformValidation(ctx, id, raw); err != nil {
		t.Fatalf("SetFindingPlatformValidation: %v", err)
	}

	got, err := d.GetFindingPlatformValidation(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Status != PlatformValidationValidated || !got.ScopeEnforced ||
		!got.EvidenceLinked || !got.TechnicallyConfirmed || got.EvidenceID != "ev-pr16-test" {
		t.Fatalf("round trip verdict = %+v (err %v)", got, err)
	}
	if len(got.VerifierTrace) != 1 || got.VerifierTrace[0]["url"] != "http://target.example/" {
		t.Fatalf("verifier_trace round trip = %+v", got.VerifierTrace)
	}

	// Unknown finding → ErrFindingNotFound, not a silent write.
	if err := d.SetFindingPlatformValidation(ctx, id+999999, raw); err != ErrFindingNotFound {
		t.Fatalf("unknown finding verdict write = %v, want ErrFindingNotFound", err)
	}

	// The verdict shows up on the finding read queries with the computed
	// report-ready bit.
	f, err := d.GetFinding(id)
	if err != nil || f == nil {
		t.Fatalf("GetFinding: %+v %v", f, err)
	}
	if f.PlatformValidation == nil || !f.ReportReady() {
		t.Fatalf("GetFinding verdict = %+v, ready = %v", f.PlatformValidation, f.ReportReady())
	}
	if f.PlatformValidatedAt == nil {
		t.Fatal("platform_validated_at was not stamped")
	}

	// A re-validation overwrites the verdict (latest wins).
	second := PlatformValidation{Status: PlatformValidationRejected, GateVerdict: "kill",
		RejectionReasons: []string{"CORS without Access-Control-Allow-Credentials:true — no credentialed exfil"}}
	raw2, _ := json.Marshal(second)
	if err := d.SetFindingPlatformValidation(ctx, id, raw2); err != nil {
		t.Fatal(err)
	}
	f, err = d.GetFinding(id)
	if err != nil {
		t.Fatal(err)
	}
	if f.PlatformValidation == nil || f.PlatformValidation.Status != PlatformValidationRejected || f.ReportReady() {
		t.Fatalf("re-validated verdict = %+v, ready = %v", f.PlatformValidation, f.ReportReady())
	}

	// Garbage is rejected fail closed, and the stored verdict is untouched.
	if err := d.SetFindingPlatformValidation(ctx, id, json.RawMessage(`{not json`)); err == nil {
		t.Fatal("unparsable verdict document must be refused")
	}
	if err := d.SetFindingPlatformValidation(ctx, id, json.RawMessage(`{"no_status":true}`)); err == nil {
		t.Fatal("status-less verdict document must be refused")
	}
	if err := d.SetFindingPlatformValidation(ctx, id, nil); err == nil {
		t.Fatal("empty verdict document must be refused")
	}
	got, err = d.GetFindingPlatformValidation(ctx, id)
	if err != nil || got == nil || got.Status != PlatformValidationRejected {
		t.Fatalf("verdict after refused writes = (%+v, %v)", got, err)
	}

	// The list queries project the verdict too (scanFindings path).
	list, err := d.ListFindingsFiltered(FindingFilter{TaskID: usdTaskIDString(task.ID)}, 50)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListFindingsFiltered: %d rows, err %v", len(list), err)
	}
	if list[0].PlatformValidation == nil || list[0].PlatformValidation.Status != PlatformValidationRejected {
		t.Fatalf("list verdict = %+v", list[0].PlatformValidation)
	}
}

func TestPlatformValidationIsReportReady(t *testing.T) {
	// The truth table: report-ready requires ALL THREE of
	// status == validated_finding, scope_enforced, evidence_linked.
	combos := []struct {
		pv   PlatformValidation
		want bool
	}{
		{PlatformValidation{Status: PlatformValidationValidated, ScopeEnforced: true, EvidenceLinked: true}, true},
		{PlatformValidation{Status: PlatformValidationValidated, ScopeEnforced: true, EvidenceLinked: false}, false},
		{PlatformValidation{Status: PlatformValidationValidated, ScopeEnforced: false, EvidenceLinked: true}, false},
		{PlatformValidation{Status: PlatformValidationValidated, ScopeEnforced: false, EvidenceLinked: false}, false},
		{PlatformValidation{Status: PlatformValidationRejected, ScopeEnforced: true, EvidenceLinked: true}, false},
		{PlatformValidation{Status: PlatformValidationNeedsEvidence, ScopeEnforced: true, EvidenceLinked: true}, false},
		{PlatformValidation{Status: PlatformValidationScannerHit, ScopeEnforced: true, EvidenceLinked: true}, false},
		{PlatformValidation{Status: "unexpected future state", ScopeEnforced: true, EvidenceLinked: true}, false},
	}
	for i, c := range combos {
		if got := c.pv.IsReportReady(); got != c.want {
			t.Errorf("combo %d (%s/scope=%v/ev=%v) ready = %v, want %v",
				i, c.pv.Status, c.pv.ScopeEnforced, c.pv.EvidenceLinked, got, c.want)
		}
	}
	// Nil verdicts are never ready — never-validated fails closed.
	var nilPv *PlatformValidation
	if nilPv.IsReportReady() {
		t.Fatal("nil verdict must not be report-ready")
	}
	// ...and a nil DBFinding verdict likewise.
	f := &DBFinding{}
	if f.ReportReady() {
		t.Fatal("finding without a verdict must not be report-ready")
	}
}
