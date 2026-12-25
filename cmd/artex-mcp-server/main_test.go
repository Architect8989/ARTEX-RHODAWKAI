package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestNewAPIClientValidation(t *testing.T) {
	for _, bad := range []string{
		"",
		"   ",
		"file:///etc/passwd",
		"ftp://example.com",
		"http://user:pass@127.0.0.1:8787",
		"not-a-url",
	} {
		if _, err := newAPIClient(bad, "tok"); err == nil {
			t.Errorf("newAPIClient(%q) succeeded, want error", bad)
		}
	}
	c, err := newAPIClient("http://127.0.0.1:8787/", "secret-token")
	if err != nil {
		t.Fatalf("valid URL rejected: %v", err)
	}
	if c.baseURL != "http://127.0.0.1:8787" {
		t.Fatalf("baseURL = %q, want trimmed", c.baseURL)
	}
}

func TestAPIClientRefusesRedirectsAndRedactsToken(t *testing.T) {
	const secret = "artex-jwt-super-secret-value"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/redirect":
			http.Redirect(w, r, "http://evil.invalid/steal", http.StatusFound)
		case "/api/fail":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("echoed " + secret + " postgres://u:pw@db/artex"))
		}
	}))
	defer ts.Close()

	c, err := newAPIClient(ts.URL, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.do(context.Background(), http.MethodGet, "/api/redirect", nil); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected redirect refusal, got %v", err)
	}
	_, err = c.do(context.Background(), http.MethodGet, "/api/fail", nil)
	if err == nil {
		t.Fatal("expected HTTP 500 error")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), ":pw@") {
		t.Fatalf("sensitive secret leaked in error: %v", err)
	}
}

func TestMCPStdioServeFullProtocolAndTools(t *testing.T) {
	const token = "bearer-test-token-123"
	var seenAuth []string
	var seenPaths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = append(seenAuth, r.Header.Get("Authorization"))
		seenPaths = append(seenPaths, r.Method+" "+r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/health":
			_, _ = w.Write([]byte(`{"ok":true,"version":"1.0"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks":
			_, _ = w.Write([]byte(`{"tasks":[{"id":"12","status":"running"}],"active":"12"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("bad create body: %v", err)
			}
			if body["task_mode"] != "coverage" || body["coverage_profile"] != "web_api" {
				t.Errorf("unexpected create payload: %#v", body)
			}
			if body["scope_manifest_id"] != "sm-canary-001" {
				t.Errorf("create payload must forward scope_manifest_id, got: %#v", body)
			}
			_, _ = w.Write([]byte(`{"id":"13","status":"queued","task_mode":"coverage"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/12/coverage/frontier":
			_, _ = w.Write([]byte(`{"task_mode":"coverage","open_count":2,"total_count":5}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/exploration/findings":
			_, _ = w.Write([]byte(`{"findings":[{"id":9,"severity":"high"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/exploration/findings/9/retests":
			_, _ = w.Write([]byte(`{"retest":{"id":4,"status":"running"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	defer ts.Close()

	client, err := newAPIClient(ts.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	srv := newMCPServer(client)

	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"artex_health","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"artex_create_task","arguments":{"description":"target https://app.test","goal":"audit api","task_mode":"coverage","coverage_profile":"web_api","scope_manifest_id":"sm-canary-001","approve":true}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"artex_get_task_frontier","arguments":{"task_id":"12","limit":25}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"artex_list_findings","arguments":{"task_id":"12"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"artex_start_finding_retest","arguments":{"finding_id":"9","scope_manifest_id":"sm-canary-001","notes":"verify fix","approve":true}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"artex_get_task","arguments":{"task_id":"../etc/passwd"}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"unknown/method"}`,
		`{not-valid-json`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.serve(context.Background(), strings.NewReader(requests), &out); err != nil {
		t.Fatalf("serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// 12 input lines minus 1 notification = 11 responses.
	if len(lines) != 11 {
		t.Fatalf("got %d responses, want 11:\n%s", len(lines), out.String())
	}

	// Verify initialize.
	if !strings.Contains(lines[0], `"protocolVersion":"2024-11-05"`) {
		t.Errorf("bad initialize response: %s", lines[0])
	}
	// Verify tools/list exposes read/operator + governance tools and never
	// exposes approval bypass.
	if !strings.Contains(lines[2], `"artex_get_task_frontier"`) || strings.Contains(lines[2], `"decide_approval"`) {
		t.Errorf("unexpected tools/list: %s", lines[2])
	}
	if !strings.Contains(lines[2], `"rhodawk_scope_compile"`) || !strings.Contains(lines[2], `"rhodawk_mcp_policy_status"`) {
		t.Errorf("tools/list must expose the PR20 governance tools: %s", lines[2])
	}
	// Verify path traversal task_id was rejected with isError:true and never hit HTTP server.
	if !strings.Contains(lines[8], `"isError":true`) || !strings.Contains(lines[8], "positive integer") {
		t.Errorf("expected invalid task_id error, got %s", lines[8])
	}
	// Verify unknown method (-32601) and parse error (-32700).
	if !strings.Contains(lines[9], `-32601`) {
		t.Errorf("expected -32601, got %s", lines[9])
	}
	if !strings.Contains(lines[10], `-32700`) {
		t.Errorf("expected -32700, got %s", lines[10])
	}

	for _, auth := range seenAuth {
		if auth != "Bearer "+token {
			t.Errorf("unexpected Authorization header: %q", auth)
		}
	}
	wantPaths := []string{
		"GET /api/health",
		"POST /api/tasks",
		"GET /api/tasks/12/coverage/frontier?limit=25",
		"GET /api/exploration/findings?task=12",
		"POST /api/exploration/findings/9/retests",
	}
	if strings.Join(seenPaths, "|") != strings.Join(wantPaths, "|") {
		t.Fatalf("seen paths = %#v, want %#v", seenPaths, wantPaths)
	}
}

// callToolOnce invokes one tools/call through handleRequest and returns the
// result map plus the (unredacted-once) text content.
func callToolOnce(t *testing.T, srv *mcpServer, name, argsJSON string) (map[string]any, string) {
	t.Helper()
	params := fmt.Sprintf(`{"name":%q,"arguments":%s}`, name, argsJSON)
	resp := srv.handleRequest(context.Background(), rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Method:  "tools/call",
		Params:  json.RawMessage(params),
	})
	if resp == nil {
		t.Fatal("tools/call produced no response")
	}
	if resp.Error != nil {
		t.Fatalf("tools/call rpc error: %v", resp.Error)
	}
	m, ok := resp.Result.(map[string]any)
	if !ok {
		t.Fatalf("result is not a map: %#v", resp.Result)
	}
	content, ok := m["content"].([]map[string]any)
	if !ok || len(content) == 0 {
		t.Fatalf("result has no text content: %#v", m)
	}
	text, _ := content[0]["text"].(string)
	return m, text
}

// countingBackend is a mock ARTEX API that records every request path so
// tests can assert ZERO backend calls on policy denials.
type countingBackend struct {
	srv   *httptest.Server
	calls atomic.Int32
	paths atomic.Value // []string
}

func newCountingBackend(handler func(w http.ResponseWriter, r *http.Request) bool) *countingBackend {
	b := &countingBackend{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		b.calls.Add(1)
		paths, _ := b.paths.Load().([]string)
		b.paths.Store(append(paths, r.Method+" "+r.URL.RequestURI()))
		if handler != nil && handler(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	b.srv = httptest.NewServer(mux)
	return b
}

func TestMCPPolicyDenialsNeverTouchHTTP(t *testing.T) {
	backend := newCountingBackend(nil)
	defer backend.srv.Close()
	client, err := newAPIClient(backend.srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	srv := newMCPServer(client)

	// 1. artex_create_task without scope_manifest_id -> SCOPE_REQUIRED and
	//    ZERO HTTP calls to the backend.
	res, text := callToolOnce(t, srv, "artex_create_task",
		`{"description":"target","goal":"audit"}`)
	if res["isError"] != true {
		t.Fatalf("create_task without scope must be isError, got: %#v", res)
	}
	if !strings.Contains(text, `"code":"SCOPE_REQUIRED"`) || !strings.Contains(text, `"tool":"artex_create_task"`) {
		t.Fatalf("denial text must be the structured JSON document, got: %s", text)
	}
	if backend.calls.Load() != 0 {
		t.Fatalf("SCOPE_REQUIRED denial leaked %d HTTP calls to the backend", backend.calls.Load())
	}

	// 2. artex_create_task with scope_manifest_id but no approve ->
	//    APPROVAL_REQUIRED and still ZERO HTTP calls.
	res, text = callToolOnce(t, srv, "artex_create_task",
		`{"description":"target","goal":"audit","scope_manifest_id":"sm-1"}`)
	if res["isError"] != true {
		t.Fatalf("create_task without approve must be isError, got: %#v", res)
	}
	if !strings.Contains(text, `"code":"APPROVAL_REQUIRED"`) {
		t.Fatalf("expected APPROVAL_REQUIRED, got: %s", text)
	}
	if backend.calls.Load() != 0 {
		t.Fatalf("APPROVAL_REQUIRED denial leaked %d HTTP calls to the backend", backend.calls.Load())
	}

	// 2b. String "true" and numeric 1 are NOT approvals.
	for _, forged := range []string{`{"description":"t","goal":"g","scope_manifest_id":"sm-1","approve":"true"}`, `{"description":"t","goal":"g","scope_manifest_id":"sm-1","approve":1}`} {
		res, text = callToolOnce(t, srv, "artex_create_task", forged)
		if res["isError"] != true || !strings.Contains(text, `"code":"APPROVAL_REQUIRED"`) {
			t.Fatalf("forged approve accepted: %s", text)
		}
	}
	if backend.calls.Load() != 0 {
		t.Fatalf("forged approvals leaked %d HTTP calls", backend.calls.Load())
	}

	// 2c. Opt-out without a reason is a scope denial.
	res, text = callToolOnce(t, srv, "artex_create_task",
		`{"description":"t","goal":"g","scope_opt_out":true,"approve":true}`)
	if res["isError"] != true || !strings.Contains(text, `"code":"SCOPE_REQUIRED"`) {
		t.Fatalf("opt-out without reason must be SCOPE_REQUIRED, got: %s", text)
	}
	if backend.calls.Load() != 0 {
		t.Fatalf("opt-out denial leaked %d HTTP calls", backend.calls.Load())
	}

	// 3. Unknown tools fail closed with UNKNOWN_TOOL and zero calls.
	res, text = callToolOnce(t, srv, "artex_drop_database", `{"approve":true}`)
	if res["isError"] != true || !strings.Contains(text, `"code":"UNKNOWN_TOOL"`) {
		t.Fatalf("unknown tool must fail closed, got: %s", text)
	}
	if backend.calls.Load() != 0 {
		t.Fatalf("UNKNOWN_TOOL denial leaked %d HTTP calls", backend.calls.Load())
	}

	// 4. artex_start_finding_retest without scope_manifest_id -> denied.
	res, _ = callToolOnce(t, srv, "artex_start_finding_retest", `{"finding_id":"9","approve":true}`)
	if res["isError"] != true {
		t.Fatalf("retest without scope must be denied: %#v", res)
	}
	if backend.calls.Load() != 0 {
		t.Fatalf("retest scope denial leaked %d HTTP calls", backend.calls.Load())
	}

	// 5. The allowed path: scope_manifest_id + approve -> executes and hits
	//    the backend exactly once (200).
	res, text = callToolOnce(t, srv, "artex_create_task",
		`{"description":"target","goal":"audit","scope_manifest_id":"sm-1","approve":true}`)
	if res["isError"] == true {
		t.Fatalf("allowed create_task returned isError: %s", text)
	}
	if backend.calls.Load() != 1 {
		t.Fatalf("allowed call made %d backend calls, want 1", backend.calls.Load())
	}
	paths, _ := backend.paths.Load().([]string)
	if len(paths) != 1 || paths[0] != "POST /api/tasks" {
		t.Fatalf("allowed call hit %v, want [POST /api/tasks]", paths)
	}
}

func TestMCPPolicyOptOutWithReasonAllowed(t *testing.T) {
	backend := newCountingBackend(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/api/tasks" && r.Method == http.MethodPost {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["scope_opt_out"] != true || body["scope_opt_out_reason"] == "" {
				t.Errorf("backend must receive the reasoned opt-out, got: %#v", body)
			}
			w.Write([]byte(`{"id":"20","status":"queued"}`))
			return true
		}
		return false
	})
	defer backend.srv.Close()
	client, err := newAPIClient(backend.srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	srv := newMCPServer(client)
	res, text := callToolOnce(t, srv, "artex_create_task",
		`{"description":"passive recon only","goal":"map surface","scope_opt_out":true,"scope_opt_out_reason":"passive recon only, no authenticated surfaces","approve":true}`)
	if res["isError"] == true {
		t.Fatalf("reasoned opt-out denied: %s", text)
	}
	if backend.calls.Load() != 1 {
		t.Fatalf("opt-out path made %d backend calls, want 1", backend.calls.Load())
	}
}

func TestMCPReadOnlyToolsNoApproveAndSecretsRedacted(t *testing.T) {
	const (
		jwtSecret  = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POkKy"
		ghSecret   = "ghp_0123456789abcdefghijklmn"
		bearSecret = "Bearer sk-canary0000000000000000XYZ"
	)
	leaky := `{"ok":true,"version":"1.0","debug_token":"` + jwtSecret + `","note":"auth ` + bearSecret + ` for ci","gh":"` + ghSecret + `"}`
	backend := newCountingBackend(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/api/health" {
			w.Write([]byte(leaky))
			return true
		}
		return false
	})
	defer backend.srv.Close()
	client, err := newAPIClient(backend.srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	srv := newMCPServer(client)

	// A read-only tool executes WITHOUT any approve argument...
	res, text := callToolOnce(t, srv, "artex_health", `{}`)
	if res["isError"] == true {
		t.Fatalf("read-only health denied: %#v", res)
	}
	// ...and its output is scrubbed through governance/redaction.
	for _, marker := range []string{"[REDACTED:jwt]", "[REDACTED:github_token]", "[REDACTED:api_key]"} {
		if !strings.Contains(text, marker) {
			t.Fatalf("output missing %s: %s", marker, text)
		}
	}
	for _, raw := range []string{jwtSecret, ghSecret, bearSecret} {
		if strings.Contains(text, raw) {
			t.Fatalf("raw secret leaked to MCP client: %s", text)
		}
	}
	if !strings.Contains(text, `"ok":true`) {
		t.Fatalf("benign content must be preserved, got: %s", text)
	}
}

func TestMCPGovernanceToolsDispatch(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	var compileBody map[string]any
	var verifyBody map[string]any
	backend := newCountingBackend(func(w http.ResponseWriter, r *http.Request) bool {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/scope/compile":
			_ = json.NewDecoder(r.Body).Decode(&compileBody)
		case r.Method == http.MethodPost && r.URL.Path == "/api/verify/run":
			_ = json.NewDecoder(r.Body).Decode(&verifyBody)
		}
		return false
	})
	defer backend.srv.Close()
	client, err := newAPIClient(backend.srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	srv := newMCPServer(client)

	calls := []struct{ name, args string }{
		{"rhodawk_scope_compile", `{"handle":"hackerone.com/acme","platform":"hackerone","approve":true}`},
		{"rhodawk_list_scope_manifests", `{}`},
		{"rhodawk_verify_audit", `{"task_id":"5"}`},
		{"rhodawk_get_task_budget", `{"task_id":"5"}`},
		{"rhodawk_get_usd_summary", `{}`},
		{"rhodawk_validate_finding", `{"finding_id":"9","scope_manifest_id":"sm-1","approve":true}`},
		{"rhodawk_run_verify", `{"kind":"chaos","count":10,"scope_manifest_id":"sm-1","approve":true}`},
		{"rhodawk_list_verify_receipts", `{}`},
		{"rhodawk_mcp_policy_status", `{}`},
	}
	for _, c := range calls {
		res, text := callToolOnce(t, srv, c.name, c.args)
		if res["isError"] == true {
			t.Fatalf("%s denied unexpectedly: %s", c.name, text)
		}
	}
	want := []string{
		"POST /api/scope/compile",
		"GET /api/scope/manifests",
		"GET /api/audit/5/verify",
		"GET /api/tasks/5/budget",
		"GET /api/usd/summary",
		"POST /api/exploration/findings/9/validate",
		"POST /api/verify/run",
		"GET /api/verify/receipts",
		"GET /api/mcp/policy",
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(seen, "|") != strings.Join(want, "|") {
		t.Fatalf("dispatch mismatch:\n got  %v\n want %v", seen, want)
	}
	// Policy-only arguments are consumed by the facade, never forwarded.
	if _, ok := compileBody["approve"]; ok {
		t.Errorf("scope_compile body must not carry the policy approve argument: %#v", compileBody)
	}
	if compileBody["handle"] != "hackerone.com/acme" {
		t.Errorf("scope_compile body lost its handle: %#v", compileBody)
	}
	if verifyBody["kind"] != "chaos" || verifyBody["count"] != float64(10) {
		t.Errorf("run_verify body malformed: %#v", verifyBody)
	}
	if _, ok := verifyBody["scope_manifest_id"]; ok {
		t.Errorf("run_verify body must not carry the policy scope argument: %#v", verifyBody)
	}
}

func TestMCPUnknownToolWithNilArgsFailsClosed(t *testing.T) {
	backend := newCountingBackend(nil)
	defer backend.srv.Close()
	client, err := newAPIClient(backend.srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	srv := newMCPServer(client)
	// No arguments at all: the denial must still be structured.
	resp := srv.handleRequest(context.Background(), rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("2"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"rogue_tool"}`),
	})
	if resp == nil || resp.Error != nil {
		t.Fatalf("bad response: %#v", resp)
	}
	m := resp.Result.(map[string]any)
	text := m["content"].([]map[string]any)[0]["text"].(string)
	if m["isError"] != true || !strings.Contains(text, `"code":"UNKNOWN_TOOL"`) {
		t.Fatalf("nil-args unknown tool must fail closed, got: %s", text)
	}
	if backend.calls.Load() != 0 {
		t.Fatalf("leaked %d HTTP calls", backend.calls.Load())
	}
}
