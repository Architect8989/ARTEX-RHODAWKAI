package db

// scope_manifests_test.go — PR8 storage tests: migration 0041 applies cleanly,
// the scope_manifests CRUD works, and the tasks scope-authority columns bind,
// opt out and read back exactly as the HTTP layer recorded them.

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestScopeManifestsMigrationApplies opens a scratch database with the full
// embedded migration set and verifies migration 0041 produced the
// scope_manifests table (with its columns) plus the additive tasks columns.
func TestScopeManifestsMigrationApplies(t *testing.T) {
	dsn := scratchDSN(t, "scope_manifests")
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	for _, table := range []string{"scope_manifests"} {
		var exists bool
		if err := d.QueryRow(`SELECT to_regclass($1) IS NOT NULL`, table).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			t.Fatalf("table %s missing after migration", table)
		}
	}
	cols := map[string]bool{}
	rows, err := d.Query(`SELECT column_name FROM information_schema.columns WHERE table_name='scope_manifests'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		cols[name] = true
	}
	rows.Close()
	for _, want := range []string{"id", "program_handle", "platform", "auth_mode", "manifest_sha256", "path", "allow_count", "exclude_count", "drift_count", "compiled_at", "compiled_by"} {
		if !cols[want] {
			t.Errorf("scope_manifests column %s missing", want)
		}
	}
	taskCols := map[string]bool{}
	rows, err = d.Query(`SELECT column_name FROM information_schema.columns WHERE table_name='tasks' AND column_name LIKE 'scope_%'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		taskCols[name] = true
	}
	rows.Close()
	for _, want := range []string{"scope_manifest_id", "scope_opt_out_reason", "scope_opt_out_by", "scope_opt_out_at"} {
		if !taskCols[want] {
			t.Errorf("tasks column %s missing", want)
		}
	}
	// The FK binding exists: inserting a task with an unknown manifest id must fail.
	if _, err := d.CreateTaskWithOptions("scope-fk-check", "goal", TaskCreateOptions{
		ScopeAuthority: TaskScopeAuthority{ManifestID: "no-such-manifest"},
	}); err == nil {
		t.Fatal("binding an unknown scope manifest id must violate the foreign key")
	} else if !strings.Contains(err.Error(), "23503") && !strings.Contains(err.Error(), "foreign key") {
		t.Fatalf("unexpected FK error: %v", err)
	}
}

// TestScopeManifestsCRUD covers Create/Get/List ordering and the task binding.
func TestScopeManifestsCRUD(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()

	id1, err := d.CreateScopeManifest(ctx, ScopeManifest{
		ProgramHandle: "acme-corp", Platform: "hackerone", AuthMode: "keyless_public",
		ManifestSHA256: strings.Repeat("a", 64), Path: "compile-x/compiled_scope.json",
		AllowCount: 3, ExcludeCount: 1, DriftCount: 0, CompiledBy: "tester",
	})
	if err != nil {
		t.Fatalf("CreateScopeManifest: %v", err)
	}
	if len(id1) != 32 {
		t.Fatalf("manifest id = %q, want a 128-bit hex id", id1)
	}
	row, err := d.GetScopeManifest(id1)
	if err != nil || row == nil {
		t.Fatalf("GetScopeManifest: row=%+v err=%v", row, err)
	}
	if row.ProgramHandle != "acme-corp" || row.ManifestSHA256 != strings.Repeat("a", 64) ||
		row.Path != "compile-x/compiled_scope.json" || row.AllowCount != 3 || row.CompiledBy != "tester" {
		t.Fatalf("row mismatch: %+v", row)
	}
	if row.CompiledAt.IsZero() {
		t.Fatal("compiled_at must default to NOW()")
	}
	if missing, err := d.GetScopeManifest("no-such-id"); err != nil || missing != nil {
		t.Fatalf("unknown id must read nil,nil, got %+v,%v", missing, err)
	}
	if _, err := d.CreateScopeManifest(ctx, ScopeManifest{ProgramHandle: "x", AuthMode: "keyless_public", ManifestSHA256: strings.Repeat("b", 64)}); err == nil {
		t.Fatal("a row without a staged path must be refused")
	}

	// List is newest-first.
	time.Sleep(1100 * time.Millisecond)
	id2, err := d.CreateScopeManifest(ctx, ScopeManifest{
		ProgramHandle: "other-program", Platform: "manual", AuthMode: "cli_flags",
		ManifestSHA256: strings.Repeat("c", 64), Path: "compile-y/compiled_scope.json",
	})
	if err != nil {
		t.Fatalf("CreateScopeManifest 2: %v", err)
	}
	list, err := d.ListScopeManifests(ctx, 10)
	if err != nil {
		t.Fatalf("ListScopeManifests: %v", err)
	}
	if len(list) < 2 || list[0].ID != id2 || list[1].ID != id1 {
		t.Fatalf("list order = %v, want newest first", list)
	}

	// Task binding: create bound, opt out, and read both back.
	task, err := d.CreateTaskWithOptions("scope-bound-task", "goal", TaskCreateOptions{
		ScopeAuthority: TaskScopeAuthority{ManifestID: id1},
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions bound: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	got, err := d.GetTask(task.ID)
	if err != nil || got == nil {
		t.Fatalf("GetTask: %+v %v", got, err)
	}
	if got.ScopeManifestID != id1 || got.ScopeOptOut {
		t.Fatalf("binding = manifest %q opt-out %v, want bound to %q", got.ScopeManifestID, got.ScopeOptOut, id1)
	}

	optTask, err := d.CreateTaskWithOptions("scope-opt-out-task", "goal", TaskCreateOptions{
		ScopeAuthority: TaskScopeAuthority{OptOut: true, Reason: "local lab only", By: "alice"},
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions opt-out: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(optTask.ID) })
	got, err = d.GetTask(optTask.ID)
	if err != nil || got == nil {
		t.Fatalf("GetTask opt-out: %+v %v", got, err)
	}
	if !got.ScopeOptOut || got.ScopeOptOutReason != "local lab only" || got.ScopeOptOutBy != "alice" || got.ScopeOptOutAt == nil {
		t.Fatalf("opt-out not recorded: %+v", got)
	}
	if got.ScopeManifestID != "" {
		t.Fatalf("opt-out task must not carry a manifest binding: %q", got.ScopeManifestID)
	}

	// Authority invariants.
	if _, err := d.CreateTaskWithOptions("bad-opt-out", "goal", TaskCreateOptions{
		ScopeAuthority: TaskScopeAuthority{OptOut: true},
	}); err == nil {
		t.Fatal("opt-out without a reason must be refused")
	}
	if _, err := d.CreateTaskWithOptions("bad-conflict", "goal", TaskCreateOptions{
		ScopeAuthority: TaskScopeAuthority{ManifestID: id1, OptOut: true, Reason: "x"},
	}); err == nil {
		t.Fatal("binding + opt-out in one request must be refused")
	}

	// Patch wiring: rebind and record an opt-out through UpdateTask.
	patched, err := d.UpdateTask(task.ID, TaskPatch{
		ScopeOptOut: boolPtr(true), ScopeOptOutReason: strPtr("operator decision"), ChangedBy: "bob",
	})
	if err != nil {
		t.Fatalf("UpdateTask opt-out: %v", err)
	}
	if !patched.ScopeOptOut || patched.ScopeOptOutReason != "operator decision" || patched.ScopeOptOutBy != "bob" || patched.ScopeManifestID != "" {
		t.Fatalf("patched opt-out wrong: %+v", patched)
	}
	rebound, err := d.UpdateTask(task.ID, TaskPatch{ScopeManifestID: strPtr(id2), ChangedBy: "bob"})
	if err != nil {
		t.Fatalf("UpdateTask bind: %v", err)
	}
	if rebound.ScopeManifestID != id2 || rebound.ScopeOptOut || rebound.ScopeOptOutReason != "" {
		t.Fatalf("patched binding wrong: %+v", rebound)
	}
	if _, err := d.UpdateTask(task.ID, TaskPatch{ScopeOptOut: boolPtr(true)}); err == nil {
		t.Fatal("patched opt-out without a reason must be refused")
	}
	if _, err := d.UpdateTask(task.ID, TaskPatch{ScopeManifestID: strPtr(id2), ScopeOptOut: boolPtr(true), ScopeOptOutReason: strPtr("x")}); err == nil {
		t.Fatal("patched binding + opt-out must be refused")
	}
}

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }
