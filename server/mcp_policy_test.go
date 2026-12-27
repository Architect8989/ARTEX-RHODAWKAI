package server

// mcp_policy_test.go — PR20 API contract tests for GET /api/mcp/policy:
// registered with perm.Authenticated (TestEveryRouteHasPermission stays
// green), 401 without a session, 200 with one, and the served contract
// matches what the MCP server enforces in-process.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Rhodawk-AI/platform/mcp/policy"
	"github.com/Rhodawk-AI/platform/server/perm"
)

func TestMCPPolicyRouteRegisteredAuthenticated(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	mux := s.apiRoutes()
	p, ok := mux.perms["GET /api/mcp/policy"]
	if !ok {
		t.Fatalf("GET /api/mcp/policy is not registered in apiRoutes")
	}
	if p != perm.Authenticated {
		t.Fatalf("GET /api/mcp/policy permission = %v, want perm.Authenticated", p)
	}
}

func TestMCPPolicyEndpointAuthAndContract(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	h := s.Handler()

	// Unauthenticated: the endpoint must answer 401, not leak the policy.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/mcp/policy", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/mcp/policy without session = %d, want 401", rec.Code)
	}

	// Authenticated: 200 with the full policy contract.
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/mcp/policy", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/mcp/policy with session = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	var got policy.Contract
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("policy response is not a policy.Contract JSON: %v\n%s", err, rec.Body.String())
	}
	if got.Version != policy.PolicyVersion {
		t.Errorf("version = %q, want %q", got.Version, policy.PolicyVersion)
	}
	if !got.ScopeRequired || !got.ApprovalRequired {
		t.Errorf("contract must assert scope_required and approval_required")
	}
	if len(got.ReadOnlyTools) != len(policy.ReadOnlyTools) {
		t.Errorf("read_only_tools = %d entries, want %d", len(got.ReadOnlyTools), len(policy.ReadOnlyTools))
	}
	foundRO := map[string]bool{}
	for _, tool := range got.ReadOnlyTools {
		foundRO[tool] = true
	}
	for _, want := range []string{"artex_health", "artex_list_tasks", "artex_get_task", "artex_list_findings",
		"artex_get_task_coverage", "artex_get_task_frontier", "artex_get_task_egress", "artex_get_task_report",
		"rhodawk_list_scope_manifests", "rhodawk_verify_audit", "rhodawk_get_task_budget", "rhodawk_get_usd_summary",
		"rhodawk_list_verify_receipts", "rhodawk_mcp_policy_status"} {
		if !foundRO[want] {
			t.Errorf("read_only_tools missing %q", want)
		}
	}
	gated := map[string]policy.GateSpec{}
	for _, g := range got.GatedTools {
		gated[g.Tool] = g
	}
	for _, want := range []string{"artex_create_task", "artex_start_finding_retest", "rhodawk_validate_finding", "rhodawk_run_verify", "rhodawk_scope_compile"} {
		if _, ok := gated[want]; !ok {
			t.Errorf("gated_tools missing %q", want)
		}
	}
	if g := gated["artex_create_task"]; g.ScopeRequired != true || g.ApprovalRequired != true {
		t.Errorf("artex_create_task gates = %+v, want scope+approval", g)
	}
	if g := gated["rhodawk_scope_compile"]; g.ScopeRequired != false || g.ApprovalRequired != true {
		t.Errorf("rhodawk_scope_compile gates = %+v, want approval-only (it produces a manifest)", g)
	}
}

// The handler form (direct, like the routes use it) answers 200 with the
// canonical contract — proving the endpoint and the MCP facade stay in
// lockstep.
func TestMCPPolicyHandlerMatchesFacadeContract(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	rec := httptest.NewRecorder()
	s.mcpPolicy(rec, httptest.NewRequest(http.MethodGet, "/api/mcp/policy", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("mcpPolicy = %d, want 200", rec.Code)
	}
	want, _ := json.Marshal(policy.ContractFor(policy.PolicyVersion))
	var a, b map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(want, &b); err != nil {
		t.Fatal(err)
	}
	aj, _ := json.Marshal(a)
	bj, _ := json.Marshal(b)
	if string(aj) != string(bj) {
		t.Fatalf("served contract diverges from the facade:\n got  %s\n want %s", aj, bj)
	}
}
