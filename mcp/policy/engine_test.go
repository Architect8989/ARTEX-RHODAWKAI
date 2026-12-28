package policy

// engine_test.go — the PR20 policy facade gate tests: classification is
// exhaustive, denials are structured, the gates are deterministic and
// idempotent, and the contract round-trips.

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
)

func TestClassificationCoversEveryListedTool(t *testing.T) {
	for _, tool := range ReadOnlyTools {
		if cat, ok := CategoryOf(tool); !ok || cat != CategoryReadOnly {
			t.Errorf("CategoryOf(%q) = %v,%v; want read_only", tool, cat, ok)
		}
	}
	for _, tool := range ScopeCompileTools {
		if cat, ok := CategoryOf(tool); !ok || cat != CategoryScopeCompile {
			t.Errorf("CategoryOf(%q) = %v,%v; want scope_compile", tool, cat, ok)
		}
	}
	for _, tool := range ActiveTools {
		if cat, ok := CategoryOf(tool); !ok || cat != CategoryActive {
			t.Errorf("CategoryOf(%q) = %v,%v; want active", tool, cat, ok)
		}
	}
	// The three tables must not overlap.
	seen := map[string]bool{}
	for _, list := range [][]string{ReadOnlyTools, ScopeCompileTools, ActiveTools} {
		for _, tool := range list {
			if seen[tool] {
				t.Errorf("tool %q appears in more than one classification table", tool)
			}
			seen[tool] = true
		}
	}
}

func TestReadOnlyToolsExecuteWithoutGates(t *testing.T) {
	e := &Engine{}
	for _, tool := range ReadOnlyTools {
		d := e.Evaluate(tool, map[string]any{})
		if !d.Allowed || d.Code != CodeAllowed {
			t.Errorf("read-only %q denied: %+v", tool, d)
		}
	}
}

func TestUnknownToolFailsClosed(t *testing.T) {
	e := &Engine{}
	for _, tool := range []string{"artex_rm_rf", "eval_everything", "", "ART_HEALTH"} {
		d := e.Evaluate(tool, map[string]any{"approve": true})
		if d.Allowed {
			t.Fatalf("unknown tool %q allowed: %+v", tool, d)
		}
		if d.Code != CodeUnknownTool {
			t.Errorf("unknown tool %q code = %q, want %q", tool, d.Code, CodeUnknownTool)
		}
	}
}

func TestCreateTaskScopeGate(t *testing.T) {
	e := &Engine{}
	base := map[string]any{"description": "target", "goal": "audit"}

	// No manifest, no opt-out -> SCOPE_REQUIRED.
	d := e.Evaluate("artex_create_task", base)
	if d.Allowed || d.Code != CodeScopeRequired {
		t.Fatalf("create_task without scope allowed: %+v", d)
	}

	// Blank manifest string is still missing.
	withBlank := cloneArgs(base)
	withBlank["scope_manifest_id"] = "   "
	if d := e.Evaluate("artex_create_task", withBlank); d.Allowed || d.Code != CodeScopeRequired {
		t.Fatalf("create_task with blank manifest allowed: %+v", d)
	}

	// Opt-out without a reason is denied.
	optOutNoReason := cloneArgs(base)
	optOutNoReason["scope_opt_out"] = true
	if d := e.Evaluate("artex_create_task", optOutNoReason); d.Allowed || d.Code != CodeScopeRequired {
		t.Fatalf("opt-out without reason allowed: %+v", d)
	}
	blankReason := cloneArgs(optOutNoReason)
	blankReason["scope_opt_out_reason"] = ""
	if d := e.Evaluate("artex_create_task", blankReason); d.Allowed || d.Code != CodeScopeRequired {
		t.Fatalf("opt-out with blank reason allowed: %+v", d)
	}

	// A manifest satisfies the scope gate but the approval gate still
	// applies.
	withManifest := cloneArgs(base)
	withManifest["scope_manifest_id"] = "sm-001"
	d = e.Evaluate("artex_create_task", withManifest)
	if d.Allowed || d.Code != CodeApprovalRequired {
		t.Fatalf("create_task with scope but no approve: %+v", d)
	}

	// Manifest + approve -> allowed.
	withApprove := cloneArgs(withManifest)
	withApprove["approve"] = true
	if d := e.Evaluate("artex_create_task", withApprove); !d.Allowed || d.Code != CodeAllowed {
		t.Fatalf("create_task with scope+approve denied: %+v", d)
	}

	// Reasoned opt-out + approve -> allowed.
	withOptOut := cloneArgs(optOutNoReason)
	withOptOut["scope_opt_out_reason"] = "passive recon only, no authenticated surfaces"
	withOptOut["approve"] = true
	if d := e.Evaluate("artex_create_task", withOptOut); !d.Allowed || d.Code != CodeAllowed {
		t.Fatalf("reasoned opt-out denied: %+v", d)
	}

	// Approval must be the JSON boolean true: strings and numbers are not
	// approvals.
	for _, bad := range []any{"true", 1, 1.0, nil, false} {
		forged := cloneArgs(withManifest)
		forged["approve"] = bad
		if d := e.Evaluate("artex_create_task", forged); d.Allowed || d.Code != CodeApprovalRequired {
			t.Fatalf("approve=%v (%T) accepted: %+v", bad, bad, d)
		}
	}
}

func TestFindingScopedToolsRequireBoundManifest(t *testing.T) {
	e := &Engine{}
	for _, tool := range []string{"artex_start_finding_retest", "rhodawk_validate_finding"} {
		args := map[string]any{"finding_id": "42", "approve": true}
		if d := e.Evaluate(tool, args); d.Allowed || d.Code != CodeScopeRequired {
			t.Fatalf("%s without scope_manifest_id allowed: %+v", tool, d)
		}
		args["scope_manifest_id"] = "sm-002"
		if d := e.Evaluate(tool, args); !d.Allowed || d.Code != CodeAllowed {
			t.Fatalf("%s with finding+manifest denied: %+v", tool, d)
		}
		// Numeric finding ids are accepted too.
		numeric := map[string]any{"finding_id": float64(42), "scope_manifest_id": "sm-002", "approve": true}
		if d := e.Evaluate(tool, numeric); !d.Allowed {
			t.Fatalf("%s with numeric finding_id denied: %+v", tool, d)
		}
		// Invalid bindings are scope denials.
		for _, bad := range []any{"", "  ", "abc", "0", "-3", "1.5", nil} {
			broken := map[string]any{"finding_id": bad, "scope_manifest_id": "sm-002", "approve": true}
			if d := e.Evaluate(tool, broken); d.Allowed || d.Code != CodeScopeRequired {
				t.Fatalf("%s with finding_id=%v (%T) allowed: %+v", tool, bad, bad, d)
			}
		}
		// And a manifest without the finding is still a denial.
		noFinding := map[string]any{"scope_manifest_id": "sm-002", "approve": true}
		if d := e.Evaluate(tool, noFinding); d.Allowed || d.Code != CodeScopeRequired {
			t.Fatalf("%s without finding_id allowed: %+v", tool, d)
		}
	}
}

func TestRunVerifyScopeGate(t *testing.T) {
	e := &Engine{}
	d := e.Evaluate("rhodawk_run_verify", map[string]any{"kind": "chaos", "approve": true})
	if d.Allowed || d.Code != CodeScopeRequired {
		t.Fatalf("run_verify without scope allowed: %+v", d)
	}
	d = e.Evaluate("rhodawk_run_verify", map[string]any{"kind": "chaos", "scope_manifest_id": "sm-003"})
	if d.Allowed || d.Code != CodeApprovalRequired {
		t.Fatalf("run_verify with scope but no approve: %+v", d)
	}
	d = e.Evaluate("rhodawk_run_verify", map[string]any{"kind": "chaos", "scope_manifest_id": "sm-003", "approve": true})
	if !d.Allowed || d.Code != CodeAllowed {
		t.Fatalf("run_verify with scope+approve denied: %+v", d)
	}
}

func TestScopeCompileRequiresApprovalNotManifest(t *testing.T) {
	e := &Engine{}
	d := e.Evaluate("rhodawk_scope_compile", map[string]any{"handle": "hackerone.com/acme"})
	if d.Allowed || d.Code != CodeApprovalRequired {
		t.Fatalf("scope_compile without approve allowed: %+v", d)
	}
	d = e.Evaluate("rhodawk_scope_compile", map[string]any{"handle": "hackerone.com/acme", "approve": true})
	if !d.Allowed || d.Code != CodeAllowed {
		t.Fatalf("scope_compile with approve denied: %+v", d)
	}
}

func TestEvaluateIsDeterministicAndIdempotent(t *testing.T) {
	e := &Engine{}
	cases := []struct {
		tool string
		args map[string]any
	}{
		{"artex_create_task", map[string]any{"goal": "g"}},
		{"artex_create_task", map[string]any{"goal": "g", "scope_manifest_id": "sm-1"}},
		{"artex_create_task", map[string]any{"goal": "g", "scope_manifest_id": "sm-1", "approve": true}},
		{"rhodawk_validate_finding", map[string]any{"finding_id": "9", "scope_manifest_id": "sm-1", "approve": true}},
		{"rhodawk_run_verify", map[string]any{"kind": "pi", "scope_manifest_id": "sm-1"}},
		{"rhodawk_scope_compile", map[string]any{}},
		{"artex_health", map[string]any{}},
		{"no_such_tool", map[string]any{}},
	}
	for _, tc := range cases {
		want := e.Evaluate(tc.tool, tc.args)
		for i := 0; i < 50; i++ {
			if got := e.Evaluate(tc.tool, tc.args); got != want {
				t.Fatalf("Evaluate(%q) unstable: %+v vs %+v", tc.tool, got, want)
			}
		}
	}
}

func TestDeniedDecisionsMarshalToContractJSON(t *testing.T) {
	e := &Engine{}
	d := e.Evaluate("artex_create_task", map[string]any{})
	raw, err := json.Marshal(map[string]string{"code": d.Code, "tool": d.Tool, "reason": d.Reason})
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]string
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back["code"] != CodeScopeRequired || back["tool"] != "artex_create_task" || back["reason"] == "" {
		t.Fatalf("denial JSON malformed: %s", raw)
	}
	// Allowed decisions carry no code in the wire denial shape (omitempty)
	// but the struct itself reports ALLOWED.
	if d := e.Evaluate("artex_health", nil); d.Code != CodeAllowed {
		t.Fatalf("allowed decision code = %q", d.Code)
	}
}

func TestContractForShape(t *testing.T) {
	c := ContractFor("")
	if c.Version != PolicyVersion {
		t.Errorf("ContractFor(\"\").Version = %q, want %q", c.Version, PolicyVersion)
	}
	if !c.ScopeRequired || !c.ApprovalRequired {
		t.Errorf("contract must assert scope_required and approval_required")
	}
	if !slices.IsSorted(c.ReadOnlyTools) {
		t.Errorf("read_only_tools not sorted")
	}
	if len(c.ReadOnlyTools) != len(ReadOnlyTools) {
		t.Errorf("read_only_tools = %d entries, want %d", len(c.ReadOnlyTools), len(ReadOnlyTools))
	}
	if len(c.GatedTools) != len(ScopeCompileTools)+len(ActiveTools) {
		t.Errorf("gated_tools = %d entries, want %d", len(c.GatedTools), len(ScopeCompileTools)+len(ActiveTools))
	}
	for _, g := range c.GatedTools {
		if !g.ApprovalRequired {
			t.Errorf("gated tool %q must require approval", g.Tool)
		}
		if g.ScopeRequired && g.Category != string(CategoryActive) {
			t.Errorf("scope-gated tool %q must be category active, got %q", g.Tool, g.Category)
		}
	}
	// ContractFor returns copies: mutating the result must not corrupt the
	// facade tables.
	c.ReadOnlyTools[0] = "corrupted"
	if ReadOnlyTools[0] == "corrupted" {
		t.Fatalf("ContractFor aliased the package-level table")
	}
}

func TestContractJSONRoundTrip(t *testing.T) {
	c := ContractFor("test-version")
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var back Contract
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c, back) {
		t.Fatalf("contract round-trip mismatch:\n want %+v\n got  %+v", c, back)
	}
}

func cloneArgs(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func TestUpstreamToolRegistration(t *testing.T) {
	e := &Engine{}
	for _, tool := range []string{"artex_list_companies", "artex_list_finding_retests", "artex_list_active_retests"} {
		if d := e.Evaluate(tool, map[string]any{}); !d.Allowed || d.Code != CodeAllowed {
			t.Errorf("read-only tool %s denied: %+v", tool, d)
		}
	}
	// artex_set_finding_status: approval-only gate, no scope gate.
	args := map[string]any{"finding_id": "9", "status": "fixed"}
	if d := e.Evaluate("artex_set_finding_status", args); d.Allowed || d.Code != CodeApprovalRequired {
		t.Errorf("set_finding_status without approve must be APPROVAL_REQUIRED: %+v", d)
	}
	withApprove := map[string]any{"finding_id": "9", "status": "fixed", "approve": true}
	if d := e.Evaluate("artex_set_finding_status", withApprove); !d.Allowed || d.Code != CodeAllowed {
		t.Errorf("set_finding_status with approve denied: %+v", d)
	}
}
