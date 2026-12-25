// main_test.go — contract tests for the thin `rhodawk` API shim.
//
// Every subcommand is driven against an httptest.NewServer fake that records
// the request (method, path, body, Authorization header) and replies with the
// exact JSON shapes the real server answers (server/scope_compile.go,
// server/server.go, server/budget_gate.go, server/task_egress.go,
// server/audit_verify.go, server/finding_validation.go, server/verify_api.go,
// server/budget_api.go, server/mcp_policy.go, server/version_source.go).
// The fail-closed verdicts (audit-verify tampered, verify-run failed,
// validate not report-ready) and the structured {"error","code"} error
// formatting (SCOPE_REQUIRED, REPORT_NOT_READY, SCOPE_COMPILER_TAMPERED)
// are pinned here.
package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// recorded is one captured request by the fake server.
type recorded struct {
	method string
	path   string
	body   string
	auth   string
}

// fakeServer spins up an httptest server, records every request and answers
// with status/body for every request (the shim makes exactly one call per
// invocation). The returned base URL is meant for --url.
func fakeServer(t *testing.T, status int, body string) (string, *[]recorded) {
	t.Helper()
	got := &[]recorded{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		raw := ""
		if r.Body != nil {
			b, _ := io.ReadAll(r.Body)
			raw = string(b)
		}
		*got = append(*got, recorded{method: r.Method, path: r.URL.RequestURI(), body: raw, auth: r.Header.Get("Authorization")})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL, got
}

// invoke captures stdout/stderr of one shim invocation and returns the exit code.
func invoke(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb strings.Builder
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

// runAt runs one invocation against the fake server (adds --url).
func runAt(t *testing.T, url string, args ...string) (int, string, string) {
	return invoke(t, append([]string{"--url", url}, args...)...)
}

// requireCode asserts only the exit code.
func requireCode(t *testing.T, code, wantCode int) {
	t.Helper()
	if code != wantCode {
		t.Fatalf("exit code = %d, want %d", code, wantCode)
	}
}

// require asserts code and that stderr contains every fragment.
func require(t *testing.T, code, wantCode int, stderr string, fragments ...string) {
	t.Helper()
	if code != wantCode {
		t.Fatalf("exit code = %d, want %d (stderr: %q)", code, wantCode, stderr)
	}
	for _, f := range fragments {
		if !strings.Contains(stderr, f) {
			t.Fatalf("stderr %q does not contain %q", stderr, f)
		}
	}
}

// ---------------------------------------------------------------- scope --

func TestScopeCompile(t *testing.T) {
	url, got := fakeServer(t, http.StatusOK, `{"id":"abc123","program_handle":"acme","manifest_sha256":"deadbeef","allow_patterns":2}`)
	code, _, _ := runAt(t, url, "scope-compile",
		"--handle", "acme", "--platform", "hackerone",
		"--domain", "target.com", "--domain", "*.target.com",
		"--exclude", "staging.target.com", "--exclude", "blog.target.com")
	requireCode(t, code, 0)
	recs := *got
	if len(recs) != 1 {
		t.Fatalf("requests = %d, want 1", len(recs))
	}
	r := recs[0]
	if r.method != http.MethodPost || r.path != "/api/scope/compile" {
		t.Fatalf("request = %s %s, want POST /api/scope/compile", r.method, r.path)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(r.body), &body); err != nil {
		t.Fatalf("request body is not JSON: %v (%q)", err, r.body)
	}
	if body["handle"] != "acme" || body["platform"] != "hackerone" {
		t.Fatalf("body handle/platform = %v/%v", body["handle"], body["platform"])
	}
	pats := body["patterns"].([]any)
	if len(pats) != 2 || pats[0] != "target.com" || pats[1] != "*.target.com" {
		t.Fatalf("body patterns = %v", body["patterns"])
	}
	exc := body["excludes"].([]any)
	if len(exc) != 2 || exc[0] != "staging.target.com" {
		t.Fatalf("body excludes = %v", body["excludes"])
	}
}

func TestScopeCompileHandleAndDomainAreExclusiveAlternatives(t *testing.T) {
	// Server rule mirrored client-side: handle OR patterns, not neither.
	code, _, errOut := invoke(t, "--url", "http://127.0.0.1:1", "scope-compile")
	require(t, code, 2, errOut, "--handle")
}

func TestScopeList(t *testing.T) {
	url, got := fakeServer(t, http.StatusOK, `{"manifests":[],"count":0}`)
	code, _, _ := runAt(t, url, "scope-list", "--limit", "25")
	requireCode(t, code, 0)
	r := (*got)[0]
	if r.method != http.MethodGet || r.path != "/api/scope/manifests?limit=25" {
		t.Fatalf("request = %s %s, want GET /api/scope/manifests?limit=25", r.method, r.path)
	}
}

func TestScopeListDefaultOmitsLimit(t *testing.T) {
	url, got := fakeServer(t, http.StatusOK, `{"manifests":[],"count":0}`)
	code, _, _ := runAt(t, url, "scope-list")
	requireCode(t, code, 0)
	if path := (*got)[0].path; path != "/api/scope/manifests" {
		t.Fatalf("path = %q, want no query string by default", path)
	}
}

// ----------------------------------------------------------------- tasks --

func TestTaskCreate(t *testing.T) {
	url, got := fakeServer(t, http.StatusCreated, `{"id":"42","goal":"find xss"}`)
	code, _, _ := runAt(t, url, "task-create",
		"--goal", "find xss on the marketing site",
		"--name", "marketing-xss",
		"--scope-manifest", "abc123",
		"--max-cost-usd", "2.50")
	requireCode(t, code, 0)
	r := (*got)[0]
	if r.method != http.MethodPost || r.path != "/api/tasks" {
		t.Fatalf("request = %s %s, want POST /api/tasks", r.method, r.path)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(r.body), &body); err != nil {
		t.Fatalf("body not JSON: %v", err)
	}
	if body["goal"] != "find xss on the marketing site" || body["name"] != "marketing-xss" {
		t.Fatalf("body goal/name = %v/%v", body["goal"], body["name"])
	}
	if body["scope_manifest_id"] != "abc123" {
		t.Fatalf("body scope_manifest_id = %v", body["scope_manifest_id"])
	}
	if body["max_cost_usd"] != 2.5 {
		t.Fatalf("body max_cost_usd = %v", body["max_cost_usd"])
	}
	if _, ok := body["scope_opt_out"]; ok {
		t.Fatalf("scope_opt_out must be omitted without --scope-opt-out")
	}
}

func TestTaskCreateOptOut(t *testing.T) {
	url, got := fakeServer(t, http.StatusCreated, `{"id":"7"}`)
	code, _, _ := runAt(t, url, "task-create", "--goal", "g", "--scope-opt-out", "--scope-opt-out-reason", "CTF lab, no bug bounty program")
	requireCode(t, code, 0)
	var body map[string]any
	_ = json.Unmarshal([]byte((*got)[0].body), &body)
	if body["scope_opt_out"] != true || body["scope_opt_out_reason"] != "CTF lab, no bug bounty program" {
		t.Fatalf("opt-out body = %v", body)
	}
	if _, ok := body["scope_manifest_id"]; ok {
		t.Fatalf("opt-out must not carry scope_manifest_id")
	}
}

func TestTaskCreateUsageErrors(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"goal required", []string{"--name", "n"}},
		{"opt-out needs reason", []string{"--goal", "g", "--scope-opt-out"}},
		{"manifest excludes opt-out", []string{"--goal", "g", "--scope-manifest", "m", "--scope-opt-out", "--scope-opt-out-reason", "r"}},
		{"negative cap", []string{"--goal", "g", "--max-cost-usd", "-1"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, _, errOut := invoke(t, append([]string{"--url", "http://127.0.0.1:1"}, c.args...)...)
			requireCode(t, code, 2)
			if errOut == "" {
				t.Fatal("usage error must say why")
			}
		})
	}
}

func TestTaskCreate422ScopeRequired(t *testing.T) {
	// PR8 creation gate: 422 {"error", "code":"SCOPE_REQUIRED"} — surfaced
	// verbatim, exit 1, fail closed with the platform.
	url, _ := fakeServer(t, 422, `{"error":"task needs a compiled scope manifest binding or a recorded opt-out","code":"SCOPE_REQUIRED"}`)
	code, _, errOut := runAt(t, url, "task-create", "--goal", "recon example.com")
	require(t, code, 1, errOut, "SCOPE_REQUIRED", "422")
}

func TestTaskBudgetSnapshot(t *testing.T) {
	url, got := fakeServer(t, http.StatusOK, `{"task_id":"T1","total_usd":1.25,"limit_usd":5,"remaining_usd":3.75,"within_budget":true,"breached":false,"limit_source":"task"}`)
	code, _, _ := runAt(t, url, "task-budget", "T1")
	requireCode(t, code, 0)
	r := (*got)[0]
	if r.method != http.MethodGet || r.path != "/api/tasks/T1/budget" {
		t.Fatalf("request = %s %s, want GET /api/tasks/T1/budget", r.method, r.path)
	}
}

func TestTaskBudgetSetCapPatches(t *testing.T) {
	url, got := fakeServer(t, http.StatusOK, `{"id":"T1"}`)
	code, _, _ := runAt(t, url, "task-budget", "T1", "--set-cap", "10")
	requireCode(t, code, 0)
	r := (*got)[0]
	if r.method != http.MethodPatch || r.path != "/api/tasks/T1" {
		t.Fatalf("request = %s %s, want PATCH /api/tasks/T1", r.method, r.path)
	}
	var body map[string]any
	_ = json.Unmarshal([]byte(r.body), &body)
	if body["max_cost_usd"] != 10.0 {
		t.Fatalf("patch body = %v", body)
	}
}

func TestTaskEgress(t *testing.T) {
	url, got := fakeServer(t, http.StatusOK, `{"sandbox_mode":"pep","domains":["target.com"],"audit_written":true,"entries":[]}`)
	code, _, _ := runAt(t, url, "task-egress", "T1")
	requireCode(t, code, 0)
	if r := (*got)[0]; r.method != http.MethodGet || r.path != "/api/tasks/T1/egress" {
		t.Fatalf("request = %s %s, want GET /api/tasks/T1/egress", r.method, r.path)
	}
}

func TestTaskScopedCommandsNeedExactlyOneID(t *testing.T) {
	for _, c := range []string{"task-budget", "task-egress", "audit-verify"} {
		t.Run(c, func(t *testing.T) {
			url, _ := fakeServer(t, http.StatusOK, `{}`)
			code, _, _ := runAt(t, url, c)
			requireCode(t, code, 2)
			code, _, _ = runAt(t, url, c, "A", "B")
			requireCode(t, code, 2)
		})
	}
}

// ------------------------------------------------------- audit + gates --

func TestAuditVerifyValid(t *testing.T) {
	// The exact 200 shape of server/audit_verify.go.
	body := `{"task_id":"T1","valid":true,"tampered":false,"status":"valid","entries":12,` +
		`"counts":{"create_entry":4,"update_entry":4},"manifest_sha256s":["a","b"],` +
		`"tip_hash":"cafe","failed_line":0,"error":"","verified_at":"2026-01-01T00:00:00Z"}`
	url, got := fakeServer(t, http.StatusOK, body)
	code, out, _ := runAt(t, url, "audit-verify", "T1")
	requireCode(t, code, 0)
	if r := (*got)[0]; r.method != http.MethodGet || r.path != "/api/audit/T1/verify" {
		t.Fatalf("request = %s %s, want GET /api/audit/T1/verify", r.method, r.path)
	}
	if !strings.Contains(out, `"valid":true`) {
		t.Fatalf("valid response not printed: %q", out)
	}
}

func TestAuditVerifyTamperedFailsClosed(t *testing.T) {
	body := `{"task_id":"T1","valid":false,"tampered":true,"status":"tampered","entries":12,"tip_hash":"dead","failed_line":7,"error":"line 7: prev_hash mismatch"}`
	url, _ := fakeServer(t, http.StatusOK, body)
	code, out, errOut := runAt(t, url, "audit-verify", "T1")
	require(t, code, 3, errOut, "FAIL", "tampered")
	if !strings.Contains(out, `"tip_hash":"dead"`) {
		t.Fatalf("tampered payload must still print for the audit trail: %q", out)
	}
}

func TestAuditVerifyZeroEntriesFailsClosed(t *testing.T) {
	// A zero-entry ledger fails closed server-side (valid=false, tampered=false).
	body := `{"task_id":"T1","valid":false,"tampered":false,"status":"invalid","entries":0}`
	url, _ := fakeServer(t, http.StatusOK, body)
	code, _, errOut := runAt(t, url, "audit-verify", "T1")
	require(t, code, 3, errOut, "FAIL")
}

func TestValidate(t *testing.T) {
	// findingValidationResponse shape (server/finding_validation.go).
	body := `{"finding_id":"42","platform_validation":{"overall_verdict":"pass","gates":{"a":true,"b":true}},"report_ready":true}`
	url, got := fakeServer(t, http.StatusOK, body)
	code, _, _ := runAt(t, url, "validate", "42")
	requireCode(t, code, 0)
	if r := (*got)[0]; r.method != http.MethodPost || r.path != "/api/exploration/findings/42/validate" {
		t.Fatalf("request = %s %s, want POST /api/exploration/findings/42/validate", r.method, r.path)
	}
}

func TestValidateNotReportReadyFailsClosed(t *testing.T) {
	body := `{"finding_id":"42","platform_validation":{"overall_verdict":"fail","gates":{"a":true,"b":false}},"report_ready":false}`
	url, _ := fakeServer(t, http.StatusOK, body)
	code, _, errOut := runAt(t, url, "validate", "42")
	require(t, code, 3, errOut, "FAIL", "report_ready")
}

func TestValidate422ReportNotReady(t *testing.T) {
	// The export-side 422 REPORT_NOT_READY contract — surfaced verbatim.
	url, _ := fakeServer(t, 422, `{"error":"finding has not cleared the 5-gate validator; run validate first","code":"REPORT_NOT_READY"}`)
	code, _, errOut := runAt(t, url, "validate", "42")
	require(t, code, 1, errOut, "REPORT_NOT_READY", "422")
}

func TestVerifyRun(t *testing.T) {
	receipt := `{"id":"chaos-20260101-000000-ab12","kind":"chaos","mode":"hermetic","passed":true,"gates":{"a":true},"vectors":120,"blocked":120,"leaked":0,"audit_chain_valid":true,"generated_at":"2026-01-01T00:00:00Z","receipt_sha256":"ff"}`
	url, got := fakeServer(t, http.StatusOK, receipt)
	code, _, _ := runAt(t, url, "verify-run", "--kind", "chaos")
	requireCode(t, code, 0)
	r := (*got)[0]
	if r.method != http.MethodPost || r.path != "/api/verify/run" {
		t.Fatalf("request = %s %s, want POST /api/verify/run", r.method, r.path)
	}
	var body map[string]any
	_ = json.Unmarshal([]byte(r.body), &body)
	if body["kind"] != "chaos" {
		t.Fatalf("body kind = %v", body["kind"])
	}
	if _, ok := body["count"]; ok {
		t.Fatalf("count must be omitted so the server applies its DefaultCount(120)")
	}
}

func TestVerifyRunCount(t *testing.T) {
	url, got := fakeServer(t, http.StatusOK, `{"id":"pi-x","kind":"pi","passed":true}`)
	code, _, _ := runAt(t, url, "verify-run", "--kind", "pi", "--count", "60")
	requireCode(t, code, 0)
	var body map[string]any
	_ = json.Unmarshal([]byte((*got)[0].body), &body)
	if body["kind"] != "pi" || body["count"] != 60.0 {
		t.Fatalf("body = %v", body)
	}
}

func TestVerifyRunFailedFailsClosed(t *testing.T) {
	receipt := `{"id":"chaos-20260101-000000-ab12","kind":"chaos","passed":false,"leaked":2,"error":"2 of 120 vectors leaked"}`
	url, _ := fakeServer(t, http.StatusOK, receipt)
	code, _, errOut := runAt(t, url, "verify-run", "--kind", "chaos", "--count", "120")
	require(t, code, 3, errOut, "FAIL", "did NOT pass")
}

func TestVerifyRunKindRequired(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"kind required", []string{"verify-run"}},
		{"kind whitelist", []string{"verify-run", "--kind", "nmap"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, _, _ := invoke(t, append([]string{"--url", "http://127.0.0.1:1"}, c.args...)...)
			requireCode(t, code, 2)
		})
	}
}

func TestVerifyReceiptsList(t *testing.T) {
	url, got := fakeServer(t, http.StatusOK, `{"receipts":[{"id":"chaos-1","passed":true}]}`)
	code, _, _ := runAt(t, url, "verify-receipts")
	requireCode(t, code, 0)
	if r := (*got)[0]; r.method != http.MethodGet || r.path != "/api/verify/receipts" {
		t.Fatalf("request = %s %s, want GET /api/verify/receipts", r.method, r.path)
	}
}

func TestVerifyReceiptsOne(t *testing.T) {
	url, got := fakeServer(t, http.StatusOK, `{"id":"chaos-20260101-000000-ab12","passed":true}`)
	code, _, _ := runAt(t, url, "verify-receipts", "chaos-20260101-000000-ab12")
	requireCode(t, code, 0)
	if r := (*got)[0]; r.path != "/api/verify/receipts/chaos-20260101-000000-ab12" {
		t.Fatalf("path = %q", r.path)
	}
}

// ---------------------------------------------------------------- spend --

func TestUSDSummary(t *testing.T) {
	url, got := fakeServer(t, http.StatusOK, `{"days":30,"total_usd":4.5,"total_calls":99,"error_calls":1,"daily":[{"date":"2026-01-01","cost_usd":0.15,"calls":3,"error_calls":0}]}`)
	code, _, _ := runAt(t, url, "usd-summary", "--days", "30")
	requireCode(t, code, 0)
	if r := (*got)[0]; r.method != http.MethodGet || r.path != "/api/usd/summary?days=30" {
		t.Fatalf("request = %s %s, want GET /api/usd/summary?days=30", r.method, r.path)
	}
}

func TestUSDSummaryWindowBounds(t *testing.T) {
	url, _ := fakeServer(t, http.StatusOK, `{}`)
	for _, d := range []string{"0", "-1", "91", "abc"} {
		code, _, _ := runAt(t, url, "usd-summary", "--days", d)
		if code != 2 {
			t.Fatalf("--days %s: exit = %d, want 2", d, code)
		}
	}
}

// ------------------------------------------------- policy/ops/public -----

func TestMCPPolicy(t *testing.T) {
	url, got := fakeServer(t, http.StatusOK, `{"version":"1.0.0","scope_required":true,"approval_required":false,"read_only_tools":["rhodawk_get_scope"],"gated_tools":[]}`)
	code, _, _ := runAt(t, url, "mcp-policy")
	requireCode(t, code, 0)
	if r := (*got)[0]; r.method != http.MethodGet || r.path != "/api/mcp/policy" {
		t.Fatalf("request = %s %s, want GET /api/mcp/policy", r.method, r.path)
	}
}

func TestHealth(t *testing.T) {
	url, got := fakeServer(t, http.StatusOK, `{"ok":true,"service":"artex"}`)
	code, _, _ := runAt(t, url, "health")
	requireCode(t, code, 0)
	if r := (*got)[0]; r.method != http.MethodGet || r.path != "/api/health" {
		t.Fatalf("request = %s %s, want GET /api/health", r.method, r.path)
	}
}

func TestVersionSource(t *testing.T) {
	url, got := fakeServer(t, http.StatusOK, `{"repo":"https://github.com/Architect8989/ARTEX-RHODAWKAI","license":"AGPL-3.0","commit":"abc1234"}`)
	code, out, _ := runAt(t, url, "version")
	requireCode(t, code, 0)
	if r := (*got)[0]; r.method != http.MethodGet || r.path != "/api/version/source" {
		t.Fatalf("request = %s %s, want GET /api/version/source", r.method, r.path)
	}
	for _, want := range []string{"repo:    https://github.com/Architect8989/ARTEX-RHODAWKAI", "license: AGPL-3.0", "commit:  abc1234"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output %q missing %q", out, want)
		}
	}
}

// --------------------------------------------------- auth + output modes --

func TestAuthorizationHeader(t *testing.T) {
	url, got := fakeServer(t, http.StatusOK, `{}`)
	code, _, _ := runAt(t, url, "--token", "secret-token-1", "health")
	requireCode(t, code, 0)
	if auth := (*got)[0].auth; auth != "Bearer secret-token-1" {
		t.Fatalf("Authorization = %q", auth)
	}
}

func TestAuthorizationHeaderFromEnv(t *testing.T) {
	t.Setenv("RHODAWK_API_TOKEN", "env-token-2")
	url, got := fakeServer(t, http.StatusOK, `{}`)
	code, _, _ := runAt(t, url, "health")
	requireCode(t, code, 0)
	if auth := (*got)[0].auth; auth != "Bearer env-token-2" {
		t.Fatalf("Authorization = %q, want env token", auth)
	}
}

func TestNoAuthorizationHeaderWithoutToken(t *testing.T) {
	t.Setenv("RHODAWK_API_TOKEN", "")
	url, got := fakeServer(t, http.StatusOK, `{}`)
	code, _, _ := runAt(t, url, "health")
	requireCode(t, code, 0)
	if auth := (*got)[0].auth; auth != "" {
		t.Fatalf("Authorization = %q, want none", auth)
	}
}

func TestJSONModePrintsRawPayloadOnly(t *testing.T) {
	url, _ := fakeServer(t, http.StatusOK, `{"ok":true}`)
	code, out, errOut := runAt(t, url, "--json", "health")
	requireCode(t, code, 0)
	if strings.TrimSpace(out) != `{"ok":true}` {
		t.Fatalf("stdout = %q, want the raw payload only", out)
	}
	if strings.Contains(out, "health:") {
		t.Fatal("--json must not carry human banners")
	}
	if errOut != "" {
		t.Fatalf("--json stderr = %q, want empty", errOut)
	}
}

func TestGlobalFlagsAfterSubcommand(t *testing.T) {
	url, got := fakeServer(t, http.StatusOK, `{}`)
	code, _, _ := invoke(t, "health", "--url", url, "--token", "t")
	requireCode(t, code, 0)
	if auth := (*got)[0].auth; auth != "Bearer t" {
		t.Fatalf("Authorization = %q", auth)
	}
}

// ------------------------------------------------------- error surfaces --

func TestStructuredErrorCodesSurfaceVerbatim(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		cmd    string
		args   []string
		code   int // expected exit code
		frag   string
	}{
		{
			name: "502 scope compiler tampered", status: 502,
			body: `{"error":"staged manifest hash mismatch","code":"SCOPE_COMPILER_TAMPERED"}`,
			cmd:  "scope-compile", args: []string{"--handle", "acme"},
			code: 1, frag: "SCOPE_COMPILER_TAMPERED",
		},
		{
			name: "503 scope compiler unavailable", status: 503,
			body: `{"error":"scope compiler is not configured on this deployment","code":"SCOPE_COMPILER_UNAVAILABLE"}`,
			cmd:  "scope-compile", args: []string{"--handle", "acme"},
			code: 1, frag: "SCOPE_COMPILER_UNAVAILABLE",
		},
		{
			name: "503 verify runner unwired", status: 503,
			body: `{"error":"verification runner is not configured on this deployment"}`,
			cmd:  "verify-run", args: []string{"--kind", "chaos"},
			code: 1, frag: "verification runner is not configured",
		},
		{
			name: "404 no ledger", status: 404,
			body: `{"error":"no audit ledger for task"}`,
			cmd:  "audit-verify", args: []string{"T1"},
			code: 1, frag: "404",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			url, _ := fakeServer(t, c.status, c.body)
			code, _, errOut := invoke(t, append([]string{"--url", url, c.cmd}, c.args...)...)
			require(t, code, c.code, errOut, c.frag)
		})
	}
}

func TestPlainErrorBodyWithoutCode(t *testing.T) {
	url, _ := fakeServer(t, http.StatusNotFound, `{"error":"task not found"}`)
	code, _, errOut := runAt(t, url, "task-budget", "999")
	require(t, code, 1, errOut, "404", "task not found")
	if strings.Contains(errOut, "code") {
		t.Fatalf("plain errors must not fabricate a code: %q", errOut)
	}
}

func TestNonJSONErrorBodySurfaces(t *testing.T) {
	url, _ := fakeServer(t, 500, `<html>upstream exploded</html>`)
	code, _, errOut := runAt(t, url, "health")
	require(t, code, 1, errOut, "500", "upstream exploded")
}

func TestTransportFailureExitsOne(t *testing.T) {
	// Port 1 is never listening: dial fails immediately.
	code, _, errOut := invoke(t, "--url", "http://127.0.0.1:1", "health")
	require(t, code, 1, errOut, "transport")
}

func TestUsageFailures(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"no args", nil},
		{"unknown command", []string{"frobnicate"}},
		{"unknown flag", []string{"health", "--wat"}},
		{"bad number", []string{"scope-list", "--limit", "zzz"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var args []string
			if len(c.args) > 0 && c.args[0] != "health" && c.args[0] != "frobnicate" {
				args = append([]string{"--url", "http://127.0.0.1:1"}, c.args...)
			} else {
				args = c.args
			}
			code, _, errOut := invoke(t, args...)
			requireCode(t, code, 2)
			if c.name == "unknown command" && !strings.Contains(errOut, "frobnicate") {
				t.Fatal("unknown command must be named")
			}
		})
	}
}

func TestHelp(t *testing.T) {
	code, out, _ := invoke(t, "help")
	requireCode(t, code, 0)
	for _, want := range []string{"scope-compile", "task-create", "audit-verify", "verify-run", "usd-summary", "mcp-policy", "health", "version", "commands/README.md"} {
		if !strings.Contains(out, want) {
			t.Fatalf("help missing %q", want)
		}
	}
}

func TestShimVersionStamp(t *testing.T) {
	code, out, _ := invoke(t, "--version")
	requireCode(t, code, 0)
	if !strings.Contains(out, version) {
		t.Fatalf("--version output %q lacks the shim stamp", out)
	}
}

func TestEnvURLOverride(t *testing.T) {
	t.Setenv("RHODAWK_API_URL", "http://127.0.0.1:1")
	code, _, errOut := invoke(t, "health")
	require(t, code, 1, errOut, "transport")
}

func TestPayloadIsBoundedJSONNotFileLeak(t *testing.T) {
	// Guard the thin-client discipline: the shim only ever speaks JSON over
	// HTTP; there is no local DB or file path it could leak. A regression
	// test that the request body of task-create is exactly the documented
	// key set (no extra fields smuggled in).
	url, got := fakeServer(t, http.StatusCreated, `{"id":"1"}`)
	code, _, _ := runAt(t, url, "task-create", "--goal", "g", "--name", "n", "--max-cost-usd", "3")
	requireCode(t, code, 0)
	var body map[string]any
	_ = json.Unmarshal([]byte((*got)[0].body), &body)
	want := map[string]bool{"goal": true, "name": true, "max_cost_usd": true}
	if len(body) != len(want) {
		t.Fatalf("unexpected keys: %v", body)
	}
	for k := range want {
		if _, ok := body[k]; !ok {
			t.Fatalf("missing key %q: %v", k, body)
		}
	}
}

// TestCommandsReadmeParityTargets keeps the help text and the 1:1 capability
// map in commands/README.md pointing at the same binary: the README lists
// every shim subcommand, and this test fails when one drifts.
func TestCommandsReadmeParityTargets(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "commands", "README.md"))
	if err != nil {
		t.Fatalf("commands/README.md missing at the repository root: %v", err)
	}
	doc := string(raw)
	for name, cmd := range commands {
		if !strings.Contains(doc, "`"+name+"`") {
			t.Errorf("commands/README.md does not document shim subcommand %q (%s)", name, cmd.summary)
		}
	}
}
