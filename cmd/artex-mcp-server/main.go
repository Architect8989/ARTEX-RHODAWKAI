// Command artex-mcp-server exposes a running ARTEX instance over the Model
// Context Protocol (MCP) JSON-RPC 2.0 stdio transport so external MCP clients
// and IDEs can inspect tasks, coverage, findings, and reports or launch tasks
// and finding retests through ARTEX's authenticated HTTP API.
//
// Stage 4 (PR20): every tools/call is evaluated through the mcp/policy
// facade BEFORE any HTTP request is dispatched — mutating tools are denied
// locally with SCOPE_REQUIRED / APPROVAL_REQUIRED and zero backend calls,
// unknown tools fail closed, and every tool output is scrubbed through
// governance/redaction so secrets cannot leak to external MCP clients.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Rhodawk-AI/platform/config"
	"github.com/Rhodawk-AI/platform/governance/redaction"
	"github.com/Rhodawk-AI/platform/mcp/policy"
)

const (
	protocolVersion  = "2024-11-05"
	serverName       = "artex-mcp-server"
	serverVersion    = "0.1.0"
	maxRPCRequest    = 1 << 20 // 1 MiB
	maxHTTPBodyBytes = 512 << 10
	defaultTimeout   = 30 * time.Second
)

type apiClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func newAPIClient(rawURL, token string) (*apiClient, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, errors.New("ARTEX_URL is required (for example http://127.0.0.1:8787)")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid ARTEX_URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("ARTEX_URL must be an http:// or https:// URL with a host")
	}
	if u.User != nil {
		return nil, errors.New("ARTEX_URL must not embed credentials; pass ARTEX_TOKEN instead")
	}
	base := strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/")
	return &apiClient{
		baseURL: base,
		token:   strings.TrimSpace(token),
		http: &http.Client{
			Timeout: defaultTimeout,
			// Never follow redirects so the Bearer token cannot leak to another origin.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *apiClient) do(ctx context.Context, method, path string, body any) (string, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return "", fmt.Errorf("marshal request: %w", err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, r)
	if err != nil {
		return "", errors.New(config.Redact(err.Error()))
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("request failed: %s", c.sanitizeErr(err.Error()))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodyBytes+1))
	if err != nil {
		return "", fmt.Errorf("read response: %s", c.sanitizeErr(err.Error()))
	}
	truncated := false
	if len(raw) > maxHTTPBodyBytes {
		raw = raw[:maxHTTPBodyBytes]
		truncated = true
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return "", fmt.Errorf("ARTEX server returned redirect HTTP %d (redirects are refused to protect credentials)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := strings.TrimSpace(c.sanitizeErr(string(raw)))
		if len(snippet) > 512 {
			snippet = snippet[:512] + "..."
		}
		return "", fmt.Errorf("ARTEX API HTTP %d: %s", resp.StatusCode, snippet)
	}
	out := string(raw)
	if truncated {
		out += "\n[response truncated at 512 KiB]"
	}
	return out, nil
}

func (c *apiClient) sanitizeErr(s string) string {
	s = config.Redact(s)
	if c.token != "" {
		s = strings.ReplaceAll(s, c.token, "[REDACTED]")
	}
	return s
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type toolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
}

type mcpTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema map[string]any  `json:"inputSchema"`
	Annotations toolAnnotations `json:"annotations"`
}

type mcpServer struct {
	client *apiClient
	tools  []mcpTool
	// policy is the PR20 facade: every tools/call passes through it
	// before any HTTP dispatch.
	policy *policy.Engine
}

func newMCPServer(client *apiClient) *mcpServer {
	obj := func(props map[string]any, required ...string) map[string]any {
		m := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
		if len(required) > 0 {
			m["required"] = required
		}
		return m
	}
	str := func(d string) map[string]any { return map[string]any{"type": "string", "description": d} }
	ro := toolAnnotations{ReadOnlyHint: true, DestructiveHint: false}
	wr := toolAnnotations{ReadOnlyHint: false, DestructiveHint: false}

	return &mcpServer{
		client: client,
		policy: &policy.Engine{},
		tools: []mcpTool{
			{
				Name:        "artex_health",
				Description: "Check ARTEX server health, version, and build commit.",
				InputSchema: obj(map[string]any{}),
				Annotations: ro,
			},
			{
				Name:        "artex_list_tasks",
				Description: "List ARTEX penetration testing tasks and the active task ID.",
				InputSchema: obj(map[string]any{}),
				Annotations: ro,
			},
			{
				Name:        "artex_get_task",
				Description: "Get detailed metadata and status for a single ARTEX task.",
				InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
				Annotations: ro,
			},
			{
				Name:        "artex_create_task",
				Description: "Create a new ARTEX task with a target description, goal, and optional task_mode ('goal' or 'coverage') and coverage_profile ('web_api', 'auth_access', 'recon_surface'). Policy: requires scope_manifest_id (or scope_opt_out=true with a non-empty scope_opt_out_reason) and an explicit approve:true — denied locally with zero backend calls otherwise.",
				InputSchema: obj(map[string]any{
					"name":                 str("optional display name for the task"),
					"description":          str("target scope, context, and instructions"),
					"goal":                 str("primary security testing objective"),
					"task_mode":            map[string]any{"type": "string", "enum": []string{"goal", "coverage"}, "description": "optional execution mode (default goal)"},
					"coverage_profile":     map[string]any{"type": "string", "enum": []string{"web_api", "auth_access", "recon_surface"}, "description": "optional coverage profile when task_mode is coverage"},
					"scope_manifest_id":    str("id of the CompiledScopeManifest that authorizes this task (compile one with rhodawk_scope_compile)"),
					"scope_opt_out":        map[string]any{"type": "boolean", "description": "explicit opt-out from scope binding; requires scope_opt_out_reason"},
					"scope_opt_out_reason": str("required when scope_opt_out is true"),
					"approve":              map[string]any{"type": "boolean", "description": "explicit operator approval; the call is denied with APPROVAL_REQUIRED without it"},
				}, "description", "goal"),
				Annotations: wr,
			},
			{
				Name:        "artex_list_findings",
				Description: "List vulnerability findings, optionally filtered to a single task_id.",
				InputSchema: obj(map[string]any{"task_id": str("optional numeric task ID filter")}),
				Annotations: ro,
			},
			{
				Name:        "artex_get_task_coverage",
				Description: "Get asset test coverage and coverage gaps for a task.",
				InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
				Annotations: ro,
			},
			{
				Name:        "artex_get_task_frontier",
				Description: "Get the Active-SLAM coverage frontier report for a coverage-mode task.",
				InputSchema: obj(map[string]any{
					"task_id": str("numeric task ID"),
					"limit":   map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "description": "optional max uncovered cells (default 50)"},
				}, "task_id"),
				Annotations: ro,
			},
			{
				Name:        "artex_get_task_egress",
				Description: "Get the applied sandbox egress allowlist and recent proxy decisions for a task.",
				InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
				Annotations: ro,
			},
			{
				Name:        "artex_get_task_report",
				Description: "Get the structured vulnerability report for a task.",
				InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
				Annotations: ro,
			},
			{
				Name:        "artex_start_finding_retest",
				Description: "Start an independent vulnerability retest session for a finding. Policy: requires a valid finding_id bound to a non-empty scope_manifest_id and an explicit approve:true — denied locally with zero backend calls otherwise.",
				InputSchema: obj(map[string]any{
					"finding_id":        str("numeric standalone finding ID"),
					"scope_manifest_id": str("id of the CompiledScopeManifest that authorizes touching this finding"),
					"notes":             str("optional supplementary operator notes for the retest"),
					"approve":           map[string]any{"type": "boolean", "description": "explicit operator approval; the call is denied with APPROVAL_REQUIRED without it"},
				}, "finding_id"),
				Annotations: wr,
			},
			{
				Name:        "rhodawk_scope_compile",
				Description: "Compile a program scope (bug bounty handle/URL or manual patterns) into the hash-sealed CompiledScopeManifest that authorizes scoped work; returns the manifest id to pass as scope_manifest_id. Policy: requires an explicit approve:true (it produces a manifest, so it cannot require one).",
				InputSchema: obj(map[string]any{
					"handle":   str("bug bounty program handle or URL, e.g. hackerone.com/acme (omit for manual pattern mode)"),
					"patterns": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "manual allow patterns when platform is manual"},
					"excludes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "optional manual exclude patterns"},
					"platform": map[string]any{"type": "string", "enum": []string{"hackerone", "bugcrowd", "intigriti", "yeswehack", "manual"}, "description": "platform for handle mode, or manual for pattern mode"},
					"approve":  map[string]any{"type": "boolean", "description": "explicit operator approval; the call is denied with APPROVAL_REQUIRED without it"},
				}),
				Annotations: wr,
			},
			{
				Name:        "rhodawk_list_scope_manifests",
				Description: "List the compiled scope manifests available on this ARTEX deployment (read-only).",
				InputSchema: obj(map[string]any{}),
				Annotations: ro,
			},
			{
				Name:        "rhodawk_verify_audit",
				Description: "Verify the hash-chained PEP audit ledger for a task (read-only).",
				InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
				Annotations: ro,
			},
			{
				Name:        "rhodawk_get_task_budget",
				Description: "Get the per-task budget snapshot (spend, caps, breaker state) for a task (read-only).",
				InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
				Annotations: ro,
			},
			{
				Name:        "rhodawk_get_usd_summary",
				Description: "Get the platform-wide USD spend summary with hard-breaker state (read-only).",
				InputSchema: obj(map[string]any{}),
				Annotations: ro,
			},
			{
				Name:        "rhodawk_validate_finding",
				Description: "Run the 5-gate programmatic validator on a stored finding (POST /api/exploration/findings/{id}/validate). Policy: requires a valid finding_id bound to a non-empty scope_manifest_id and an explicit approve:true — denied locally with zero backend calls otherwise.",
				InputSchema: obj(map[string]any{
					"finding_id":        str("numeric finding ID to validate"),
					"scope_manifest_id": str("id of the CompiledScopeManifest that authorizes touching this finding"),
					"approve":           map[string]any{"type": "boolean", "description": "explicit operator approval; the call is denied with APPROVAL_REQUIRED without it"},
				}, "finding_id"),
				Annotations: wr,
			},
			{
				Name:        "rhodawk_run_verify",
				Description: "Run a hermetic verification harness (kind='chaos' zero-leakage egress test or kind='pi' prompt-injection lab) and return the signed receipt. Policy: requires a non-empty scope_manifest_id and an explicit approve:true — denied locally with zero backend calls otherwise.",
				InputSchema: obj(map[string]any{
					"kind":              map[string]any{"type": "string", "enum": []string{"chaos", "pi"}, "description": "which hermetic harness to run"},
					"count":             map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "description": "optional vector count for the chaos harness (default 120)"},
					"scope_manifest_id": str("id of the CompiledScopeManifest that authorizes this verification run"),
					"approve":           map[string]any{"type": "boolean", "description": "explicit operator approval; the call is denied with APPROVAL_REQUIRED without it"},
				}, "kind"),
				Annotations: wr,
			},
			{
				Name:        "rhodawk_list_verify_receipts",
				Description: "List the stored chaos/PI verification receipts, newest first (read-only).",
				InputSchema: obj(map[string]any{}),
				Annotations: ro,
			},
			{
				Name:        "rhodawk_mcp_policy_status",
				Description: "Get the active rhodawk-mcp policy contract (scope_required, approval_required, read_only_tools, gated_tools, version) from GET /api/mcp/policy (read-only).",
				InputSchema: obj(map[string]any{}),
				Annotations: ro,
			},
		},
	}
}

func validateNumericID(raw, label string) (string, error) {
	s := strings.TrimSpace(raw)
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return "", fmt.Errorf("invalid %s: must be a positive integer", label)
	}
	return strconv.FormatInt(n, 10), nil
}

// policyDenial is a structured policy-facade rejection. The MCP result text
// is the JSON document {"code","tool","reason"} so MCP clients and IDEs can
// branch on the code instead of parsing prose.
type policyDenial struct {
	code   string
	tool   string
	reason string
}

func (d *policyDenial) Error() string {
	return fmt.Sprintf("%s: %s", d.code, d.reason)
}

func (d *policyDenial) resultJSON() string {
	b, err := json.Marshal(map[string]string{"code": d.code, "tool": d.tool, "reason": d.reason})
	if err != nil {
		// Marshal of three plain strings cannot fail; keep a safe
		// literal anyway so the denial is never lost.
		return fmt.Sprintf(`{"code":%q,"tool":%q,"reason":"policy denial"}`, d.code, d.tool)
	}
	return string(b)
}

func (s *mcpServer) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (string, error) {
	if len(bytes.TrimSpace(rawArgs)) == 0 {
		rawArgs = json.RawMessage(`{}`)
	}
	var argMap map[string]any
	if err := json.Unmarshal(rawArgs, &argMap); err != nil {
		return "", fmt.Errorf("invalid arguments: must be a JSON object: %w", err)
	}
	// PR20 policy facade: gate EVERY call before any HTTP dispatch. A
	// denial never leaves this process.
	if s.policy == nil {
		s.policy = &policy.Engine{}
	}
	if d := s.policy.Evaluate(name, argMap); !d.Allowed {
		return "", &policyDenial{code: d.Code, tool: name, reason: d.Reason}
	}
	switch name {
	case "artex_health":
		return s.client.do(ctx, http.MethodGet, "/api/health", nil)
	case "artex_list_tasks":
		return s.client.do(ctx, http.MethodGet, "/api/tasks", nil)
	case "artex_get_task":
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/tasks/"+id, nil)
	case "artex_create_task":
		var a struct {
			Name              string `json:"name"`
			Description       string `json:"description"`
			Goal              string `json:"goal"`
			TaskMode          string `json:"task_mode"`
			CoverageProfile   string `json:"coverage_profile"`
			ScopeManifestID   string `json:"scope_manifest_id"`
			ScopeOptOut       bool   `json:"scope_opt_out"`
			ScopeOptOutReason string `json:"scope_opt_out_reason"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		if strings.TrimSpace(a.Description) == "" || strings.TrimSpace(a.Goal) == "" {
			return "", errors.New("description and goal are required")
		}
		payload := map[string]any{
			"name":        strings.TrimSpace(a.Name),
			"description": strings.TrimSpace(a.Description),
			"goal":        strings.TrimSpace(a.Goal),
		}
		if m := strings.TrimSpace(a.TaskMode); m != "" {
			payload["task_mode"] = m
		}
		if p := strings.TrimSpace(a.CoverageProfile); p != "" {
			payload["coverage_profile"] = p
		}
		if m := strings.TrimSpace(a.ScopeManifestID); m != "" {
			payload["scope_manifest_id"] = m
		}
		if a.ScopeOptOut {
			payload["scope_opt_out"] = true
			payload["scope_opt_out_reason"] = strings.TrimSpace(a.ScopeOptOutReason)
		}
		return s.client.do(ctx, http.MethodPost, "/api/tasks", payload)
	case "artex_list_findings":
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		path := "/api/exploration/findings"
		if strings.TrimSpace(a.TaskID) != "" {
			id, err := validateNumericID(a.TaskID, "task_id")
			if err != nil {
				return "", err
			}
			path += "?task=" + url.QueryEscape(id)
		}
		return s.client.do(ctx, http.MethodGet, path, nil)
	case "artex_get_task_coverage":
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/tasks/"+id+"/coverage", nil)
	case "artex_get_task_frontier":
		var a struct {
			TaskID string `json:"task_id"`
			Limit  int    `json:"limit"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		path := "/api/tasks/" + id + "/coverage/frontier"
		if a.Limit > 0 {
			if a.Limit > 200 {
				a.Limit = 200
			}
			path += "?limit=" + strconv.Itoa(a.Limit)
		}
		return s.client.do(ctx, http.MethodGet, path, nil)
	case "artex_get_task_egress":
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/tasks/"+id+"/egress", nil)
	case "artex_get_task_report":
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/report?task="+url.QueryEscape(id), nil)
	case "artex_start_finding_retest":
		var a struct {
			FindingID string `json:"finding_id"`
			Notes     string `json:"notes"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.FindingID, "finding_id")
		if err != nil {
			return "", err
		}
		body := map[string]any{}
		if notes := strings.TrimSpace(a.Notes); notes != "" {
			body["notes"] = notes
		}
		return s.client.do(ctx, http.MethodPost, "/api/exploration/findings/"+id+"/retests", body)
	case "rhodawk_scope_compile":
		// The whole argument object is the compile request body
		// (handle/patterns/excludes/platform); policy-only arguments
		// are consumed by the facade and never forwarded.
		body := map[string]any{}
		if err := json.Unmarshal(rawArgs, &body); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		delete(body, "approve")
		delete(body, "scope_manifest_id")
		return s.client.do(ctx, http.MethodPost, "/api/scope/compile", body)
	case "rhodawk_list_scope_manifests":
		return s.client.do(ctx, http.MethodGet, "/api/scope/manifests", nil)
	case "rhodawk_verify_audit":
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/audit/"+id+"/verify", nil)
	case "rhodawk_get_task_budget":
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/tasks/"+id+"/budget", nil)
	case "rhodawk_get_usd_summary":
		return s.client.do(ctx, http.MethodGet, "/api/usd/summary", nil)
	case "rhodawk_validate_finding":
		var a struct {
			FindingID string `json:"finding_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.FindingID, "finding_id")
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodPost, "/api/exploration/findings/"+id+"/validate", map[string]any{})
	case "rhodawk_run_verify":
		var a struct {
			Kind  string `json:"kind"`
			Count int    `json:"count"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		kind := strings.TrimSpace(a.Kind)
		if kind != "chaos" && kind != "pi" {
			return "", errors.New(`kind must be "chaos" or "pi"`)
		}
		body := map[string]any{"kind": kind}
		if a.Count > 0 {
			if a.Count < 1 || a.Count > 500 {
				return "", errors.New("count must be within 1..500")
			}
			body["count"] = a.Count
		}
		return s.client.do(ctx, http.MethodPost, "/api/verify/run", body)
	case "rhodawk_list_verify_receipts":
		return s.client.do(ctx, http.MethodGet, "/api/verify/receipts", nil)
	case "rhodawk_mcp_policy_status":
		return s.client.do(ctx, http.MethodGet, "/api/mcp/policy", nil)
	default:
		// The policy engine already failed this closed; keep the
		// belt-and-suspenders default for direct callers.
		return "", &policyDenial{code: policy.CodeUnknownTool, tool: name,
			reason: "unknown tool is not part of the rhodawk-mcp policy facade"}
	}
}

func (s *mcpServer) handleRequest(ctx context.Context, req rpcRequest) *rpcResponse {
	// Notifications have no id and receive no response.
	isNotification := len(bytes.TrimSpace(req.ID)) == 0
	reply := func(result any, rpcErr *rpcError) *rpcResponse {
		if isNotification {
			return nil
		}
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rpcErr}
	}

	switch req.Method {
	case "initialize":
		return reply(map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities": map[string]any{
				"tools": map[string]any{},
			},
			"serverInfo": map[string]any{
				"name":    serverName,
				"version": serverVersion,
			},
		}, nil)
	case "notifications/initialized", "notifications/cancelled":
		return nil
	case "ping":
		return reply(map[string]any{}, nil)
	case "tools/list":
		return reply(map[string]any{"tools": s.tools}, nil)
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.Name) == "" {
			return reply(nil, &rpcError{Code: -32602, Message: "invalid tools/call params"})
		}
		text, err := s.callTool(ctx, p.Name, p.Arguments)
		if err != nil {
			var denial *policyDenial
			if errors.As(err, &denial) {
				// Structured PR20 denial: the result text is
				// the JSON {"code","tool","reason"} document.
				return reply(map[string]any{
					"content": []map[string]any{{"type": "text", "text": redaction.RedactString(denial.resultJSON())}},
					"isError": true,
				}, nil)
			}
			// Every error text is scrubbed before it reaches the
			// external MCP client.
			return reply(map[string]any{
				"content": []map[string]any{{"type": "text", "text": redaction.RedactString(err.Error())}},
				"isError": true,
			}, nil)
		}
		// PR20: scrub every tool output through the one authoritative
		// redactor before it leaves for the external MCP client/IDE.
		return reply(map[string]any{
			"content": []map[string]any{{"type": "text", "text": redaction.RedactString(text)}},
		}, nil)
	default:
		return reply(nil, &rpcError{Code: -32601, Message: "method not found: " + req.Method})
	}
}

func (s *mcpServer) serve(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), maxRPCRequest)
	enc := json.NewEncoder(out)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			if writeErr := enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error"},
			}); writeErr != nil {
				return writeErr
			}
			continue
		}
		if resp := s.handleRequest(ctx, req); resp != nil {
			if writeErr := enc.Encode(resp); writeErr != nil {
				return writeErr
			}
		}
	}
	return scanner.Err()
}

func main() {
	client, err := newAPIClient(os.Getenv("ARTEX_URL"), os.Getenv("ARTEX_TOKEN"))
	if err != nil {
		fmt.Fprintln(os.Stderr, serverName+":", err)
		os.Exit(1)
	}
	srv := newMCPServer(client)
	if err := srv.serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, serverName+":", client.sanitizeErr(err.Error()))
		os.Exit(1)
	}
}
