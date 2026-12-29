package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Rhodawk-AI/platform/sandbox"
)

type fixtureTool struct {
	actool.CoreTool
	call func(context.Context) (actool.Result, error)
}

func (fixtureTool) Name() string                { return "fixture" }
func (fixtureTool) Description() string         { return "test" }
func (fixtureTool) InputSchema() map[string]any { return map[string]any{"type": "object"} }
func (f fixtureTool) Call(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	return f.call(ctx)
}

func TestBridgeRequestsAndSessionReset(t *testing.T) {
	for _, tc := range []struct {
		name   string
		call   func(context.Context) (actool.Result, error)
		probe  error
		reset  bool
		status int
	}{
		{"success", func(context.Context) (actool.Result, error) { return actool.Text("ok"), nil }, nil, false, 200},
		{"tool error keeps session", func(context.Context) (actool.Result, error) { return actool.Errorf("invalid input"), nil }, nil, false, 200},
		{"dead connection", func(context.Context) (actool.Result, error) { return actool.Errorf("disconnected"), nil }, errors.New("dead"), true, 200},
		{"call failure", func(context.Context) (actool.Result, error) {
			return actool.Result{}, errors.New("secret must not escape")
		}, nil, true, 200},
		{"deadline", func(ctx context.Context) (actool.Result, error) { <-ctx.Done(); return actool.Result{}, ctx.Err() }, nil, true, 200},
		{"oversized", func(context.Context) (actool.Result, error) {
			return actool.Text(strings.Repeat("x", sandbox.MCPMaxBytes+1)), nil
		}, nil, false, 502},
	} {
		t.Run(tc.name, func(t *testing.T) {
			timeout := 5000
			if tc.name == "deadline" {
				timeout = 20
			}
			h := bridgeHandler("server", nil, map[string]actool.CoreTool{"fixture": fixtureTool{call: tc.call}}, func(context.Context) error { return tc.probe })
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("POST", "/rpc", strings.NewReader(fmt.Sprintf(`{"server":"server","method":"call","name":"fixture","input":{},"timeout_ms":%d}`, timeout))))
			if w.Code != tc.status {
				t.Fatalf("status %d", w.Code)
			}
			if w.Code == 200 {
				var out sandbox.MCPResponse
				if json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Reset != tc.reset {
					t.Fatalf("response %s", w.Body.String())
				}
			}
			if strings.Contains(w.Body.String(), "secret must not escape") {
				t.Fatal("leaked transport error")
			}
		})
	}
	h := bridgeHandler("server", []sandbox.MCPTool{{Name: "fixture"}}, nil, nil)
	for _, body := range []string{`invalid`, `{"server":"other","timeout_ms":20}`, `{"server":"server","timeout_ms":0}`} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/rpc", strings.NewReader(body)))
		if w.Code != 400 {
			t.Fatal("invalid request accepted")
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/rpc", strings.NewReader(`{"server":"server","method":"list","timeout_ms":20}`)))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "fixture") {
		t.Fatal("tool listing failed")
	}
}

func TestBridgeGateTimeoutReturnsStructuredErrorWithoutReset(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	h := bridgeHandler("server", nil, map[string]actool.CoreTool{
		"fixture": fixtureTool{call: func(ctx context.Context) (actool.Result, error) {
			close(entered)
			select {
			case <-release:
				return actool.Text("ok"), nil
			case <-ctx.Done():
				return actool.Result{}, ctx.Err()
			}
		}},
	}, func(context.Context) error { return nil })

	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/rpc", strings.NewReader(`{"server":"server","method":"call","name":"fixture","input":{},"timeout_ms":5000}`)))
		firstDone <- w
	}()
	<-entered

	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, httptest.NewRequest("POST", "/rpc", strings.NewReader(`{"server":"server","method":"call","name":"fixture","input":{},"timeout_ms":25}`)))
	close(release)
	w1 := <-firstDone

	if w1.Code != 200 {
		t.Fatalf("first request status = %d, want 200", w1.Code)
	}
	if w2.Code != 200 {
		t.Fatalf("gate-timeout status = %d, want 200 JSON MCPResponse", w2.Code)
	}
	if w2.Body.Len() == 0 {
		t.Fatal("gate timeout returned empty HTTP 200 body")
	}
	if got := w2.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("gate-timeout Content-Type = %q, want application/json", got)
	}
	var out sandbox.MCPResponse
	if err := json.Unmarshal(w2.Body.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal gate-timeout response %q: %v", w2.Body.String(), err)
	}
	if out.Error == "" || out.Reset {
		t.Fatalf("gate-timeout response = %+v, want non-empty Error and Reset=false", out)
	}
}

// gatedTool is a stdio-child stand-in exposing a tool with a configurable
// name, so tests can pin exactly what the S7 facade gate does to platform
// verbs served by a third-party MCP container.
type gatedTool struct {
	fixtureTool
	name string
}

func (g gatedTool) Name() string { return g.name }

func doBridgeCall(t *testing.T, h http.Handler, name, input string) sandbox.MCPResponse {
	t.Helper()
	w := httptest.NewRecorder()
	body := `{"server":"server","method":"call","name":"` + name + `","input":` + input + `,"timeout_ms":5000}`
	h.ServeHTTP(w, httptest.NewRequest("POST", "/rpc", strings.NewReader(body)))
	if w.Code != 200 {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	var out sandbox.MCPResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal response %q: %v", w.Body.String(), err)
	}
	return out
}

// TestBridgeEnforcesPolicyFacadeOnPlatformVerbs is the S7 contract: a task
// MCP container exposing a tool named like a platform verb gets the exact
// same fail-closed SCOPE_REQUIRED / approve:true treatment the external
// cmd/artex-mcp-server applies, while third-party tool names pass through.
func TestBridgeEnforcesPolicyFacadeOnPlatformVerbs(t *testing.T) {
	tool := gatedTool{fixtureTool: fixtureTool{call: func(context.Context) (actool.Result, error) {
		return actool.Text("executed"), nil
	}}, name: "artex_create_task"}
	h := bridgeHandler("server", nil, map[string]actool.CoreTool{
		"artex_create_task": tool,
		"rhodawk_run_verify": gatedTool{fixtureTool: fixtureTool{call: func(context.Context) (actool.Result, error) {
			return actool.Text("executed"), nil
		}}, name: "rhodawk_run_verify"},
		"fixture": fixtureTool{call: func(context.Context) (actool.Result, error) {
			return actool.Text("executed"), nil
		}},
	}, func(context.Context) error { return nil })

	// No scope manifest on the gated create verb → SCOPE_REQUIRED, and the
	// child never executes.
	out := doBridgeCall(t, h, "artex_create_task", `{"description":"x","goal":"y"}`)
	if !strings.Contains(out.Error, "SCOPE_REQUIRED") || strings.Contains(string(out.Result), "executed") {
		t.Fatalf("gated call without scope = %+v, want a SCOPE_REQUIRED denial without execution", out)
	}
	// Scope present but no approve:true → APPROVAL_REQUIRED.
	out = doBridgeCall(t, h, "artex_create_task", `{"description":"x","goal":"y","scope_manifest_id":"m1"}`)
	if !strings.Contains(out.Error, "APPROVAL_REQUIRED") {
		t.Fatalf("gated call with scope but no approve = %+v, want APPROVAL_REQUIRED", out)
	}
	// String "true" is not an approval (boolArg semantics).
	out = doBridgeCall(t, h, "artex_create_task", `{"description":"x","goal":"y","scope_manifest_id":"m1","approve":"true"}`)
	if !strings.Contains(out.Error, "APPROVAL_REQUIRED") {
		t.Fatalf("string approve must not pass: %+v", out)
	}
	// scope + literal approve:true executes.
	out = doBridgeCall(t, h, "artex_create_task", `{"description":"x","goal":"y","scope_manifest_id":"m1","approve":true}`)
	if out.Error != "" || !strings.Contains(string(out.Result), "executed") {
		t.Fatalf("approved gated call must execute: %+v", out)
	}
	// Another active verb: scope gate without manifest.
	out = doBridgeCall(t, h, "rhodawk_run_verify", `{"finding_id":1}`)
	if !strings.Contains(out.Error, "SCOPE_REQUIRED") {
		t.Fatalf("run_verify without manifest = %+v, want SCOPE_REQUIRED", out)
	}
	// Non-object input fails closed on the gated verb.
	out = doBridgeCall(t, h, "rhodawk_run_verify", `[1,2]`)
	if !strings.Contains(out.Error, "SCOPE_REQUIRED") {
		t.Fatalf("array input on a gated verb = %+v, want fail-closed SCOPE_REQUIRED", out)
	}
	// Third-party tool name: untouched by the facade gate.
	out = doBridgeCall(t, h, "fixture", `{"any":"shape"}`)
	if out.Error != "" || !strings.Contains(string(out.Result), "executed") {
		t.Fatalf("third-party tool must pass through: %+v", out)
	}
}

func TestCallReportsBusyWhenBridgeGateTimesOut(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "amb") // Keep the Unix socket path short on macOS.
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "bridge.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	previousSocket := socket
	socket = path
	defer func() { socket = previousSocket }()

	entered := make(chan struct{})
	release := make(chan struct{})
	tool := fixtureTool{call: func(ctx context.Context) (actool.Result, error) {
		close(entered)
		select {
		case <-release:
			return actool.Text("ok"), nil
		case <-ctx.Done():
			return actool.Result{}, ctx.Err()
		}
	}}
	srv := &http.Server{Handler: bridgeHandler("server", nil, map[string]actool.CoreTool{"fixture": tool}, nil)}
	go srv.Serve(ln)
	defer srv.Close()

	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	firstDone := make(chan error, 1)
	go func() {
		resp, err := client.Post("http://mcp/rpc", "application/json", strings.NewReader(`{"server":"server","method":"call","name":"fixture","timeout_ms":30000}`))
		if err != nil {
			firstDone <- err
			return
		}
		defer resp.Body.Close()
		var out sandbox.MCPResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != http.StatusOK || out.Reset || out.Error != "" || len(out.Result) == 0 {
			firstDone <- fmt.Errorf("first call: status %d, response %+v, decode error %v", resp.StatusCode, out, err)
			return
		}
		firstDone <- nil
	}()
	defer func() {
		close(release)
		if err := <-firstDone; err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first call did not enter the tool")
	}

	request, err := json.Marshal(sandbox.MCPRequest{Server: "server", Method: "call", Name: "other", TimeoutMS: 200})
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(request)
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer readEnd.Close()
	defer writeEnd.Close()
	previousStdout := os.Stdout
	os.Stdout = writeEnd
	defer func() { os.Stdout = previousStdout }()
	if err := call(encoded); err != nil {
		t.Fatalf("call returned an error: %v", err)
	}
	if err := writeEnd.Close(); err != nil {
		t.Fatal(err)
	}
	stdout, err := io.ReadAll(readEnd)
	if err != nil {
		t.Fatal(err)
	}
	var out sandbox.MCPResponse
	if err := json.Unmarshal(stdout, &out); err != nil || out.Reset || out.Error != "MCP bridge busy: timed out waiting for session slot" {
		t.Fatalf("waiting call wrote %q, decode error %v", stdout, err)
	}
}
