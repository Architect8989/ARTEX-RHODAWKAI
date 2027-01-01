// Package policy implements the rhodawk-mcp policy facade (Stage 4, PR20):
// the SCOPE_REQUIRED + APPROVAL_REQUIRED gate that every MCP tools/call
// passes through BEFORE any HTTP request is dispatched to the ARTEX backend.
//
// Rhodawk's MCP policy semantics, ported cleanly to Go:
//
//	read-only tools        -> execute freely (no scope, no approval)
//	rhodawk_scope_compile  -> requires explicit "approve": true (it PRODUCES
//	                          a scope manifest, so it cannot require one)
//	active/mutating tools  -> scope gate FIRST, then approval gate
//	unknown tool names     -> fail closed (UNKNOWN_TOOL)
//
// The gates are evaluated in-process against the tool call arguments alone:
// a denied call produces a structured decision and the backend receives ZERO
// HTTP requests. This is the same fail-closed discipline as the PR7
// scope-compiler and PR16 finding-validator wiring, applied at the MCP
// boundary where external IDEs and agents meet the platform.
package policy

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Category classifies an MCP tool for the policy facade.
type Category string

const (
	// CategoryReadOnly tools only read platform state; they never mutate
	// anything and never need a scope manifest or operator approval.
	CategoryReadOnly Category = "read_only"
	// CategoryScopeCompile tools produce a scope manifest; they need
	// explicit approval but cannot require a pre-existing manifest.
	CategoryScopeCompile Category = "scope_compile"
	// CategoryActive tools mutate platform state (tasks, retests,
	// validations, verification runs); they need scope authority AND
	// explicit approval.
	CategoryActive Category = "active"
)

// Decision codes returned in Decision.Code and in the MCP isError JSON.
const (
	CodeAllowed          = "ALLOWED"
	CodeScopeRequired    = "SCOPE_REQUIRED"
	CodeApprovalRequired = "APPROVAL_REQUIRED"
	CodeUnknownTool      = "UNKNOWN_TOOL"
)

// PolicyVersion is the version of the policy contract served by
// ContractFor (GET /api/mcp/policy) and rhodawk_mcp_policy_status.
const PolicyVersion = "1.2.0"

// ReadOnlyTools are the tools that execute without any gate. Sorted.
// artex_get_finding / artex_get_finding_poc_bundle join upstream 435500e8:
// both are strictly read-only GETs, so they enter the facade as read-only.
var ReadOnlyTools = []string{
	"artex_get_finding",
	"artex_get_finding_poc_bundle",
	"artex_get_task",
	"artex_get_task_coverage",
	"artex_get_task_egress",
	"artex_get_task_frontier",
	"artex_get_task_report",
	"artex_health",
	"artex_list_active_retests",
	"artex_list_companies",
	"artex_list_finding_retests",
	"artex_list_findings",
	"artex_list_tasks",
	"rhodawk_get_task_budget",
	"rhodawk_get_usd_summary",
	"rhodawk_list_scope_manifests",
	"rhodawk_list_verify_receipts",
	"rhodawk_mcp_policy_status",
	"rhodawk_verify_audit",
}

// ScopeCompileTools produce a scope manifest: approval gate only. Sorted.
var ScopeCompileTools = []string{
	"rhodawk_scope_compile",
}

// ActiveTools mutate platform state: scope gate, then approval gate. Sorted.
var ActiveTools = []string{
	"artex_create_task",
	"artex_set_finding_status",
	"artex_start_finding_retest",
	"rhodawk_run_verify",
	"rhodawk_validate_finding",
}

var toolCategories = func() map[string]Category {
	m := make(map[string]Category, len(ReadOnlyTools)+len(ScopeCompileTools)+len(ActiveTools))
	for _, t := range ReadOnlyTools {
		m[t] = CategoryReadOnly
	}
	for _, t := range ScopeCompileTools {
		m[t] = CategoryScopeCompile
	}
	for _, t := range ActiveTools {
		m[t] = CategoryActive
	}
	return m
}()

// CategoryOf reports the policy category of tool (ok=false for unknown
// tools — the facade fails closed on them).
func CategoryOf(tool string) (Category, bool) {
	c, ok := toolCategories[tool]
	return c, ok
}

// Decision is the structured policy verdict for one tools/call. Denied
// decisions are surfaced to the MCP client as the isError JSON document
// {"code","tool","reason"}.
type Decision struct {
	Allowed bool   `json:"allowed"`
	Code    string `json:"code,omitempty"`
	Tool    string `json:"tool"`
	Reason  string `json:"reason,omitempty"`
}

// Engine evaluates every tools/call against the facade policy. It is
// stateless and pure: identical (tool, args) always produce an identical
// Decision, and evaluation never touches the network.
type Engine struct{}

// Evaluate classifies tool and applies the gates in order:
//
//	unknown tool              -> UNKNOWN_TOOL (fail closed)
//	read-only                 -> allowed
//	scope compile             -> approval gate only
//	active                    -> scope gate, then approval gate
func (e *Engine) Evaluate(tool string, args map[string]any) Decision {
	cat, known := CategoryOf(tool)
	if !known {
		return Decision{
			Allowed: false,
			Code:    CodeUnknownTool,
			Tool:    tool,
			Reason:  fmt.Sprintf("unknown tool %q is not part of the rhodawk-mcp policy facade; the gate fails closed and zero HTTP requests were sent to the backend", tool),
		}
	}
	if cat == CategoryReadOnly {
		return Decision{
			Allowed: true,
			Code:    CodeAllowed,
			Tool:    tool,
			Reason:  "read-only tool; no scope or approval gate applies",
		}
	}
	if cat == CategoryActive {
		if dec, blocked := evaluateScope(tool, args); blocked {
			return dec
		}
	}
	if !explicitApproval(args) {
		return Decision{
			Allowed: false,
			Code:    CodeApprovalRequired,
			Tool:    tool,
			Reason:  fmt.Sprintf("%s mutates platform state or compiles binding authority; it requires an explicit \"approve\": true argument, and zero HTTP requests were sent to the backend", tool),
		}
	}
	return Decision{
		Allowed: true,
		Code:    CodeAllowed,
		Tool:    tool,
		Reason:  "scope and approval gates satisfied",
	}
}

// evaluateScope applies the SCOPE_REQUIRED gate for one active tool. A
// blocked result carries the structured denial; the caller must not
// dispatch anything to the backend.
func evaluateScope(tool string, args map[string]any) (Decision, bool) {
	switch tool {
	case "artex_set_finding_status":
		// Triage of an existing finding: no scope manifest applies (the
		// finding is already in the platform); the approval gate below is
		// the governance seam.
		return Decision{}, false
	case "artex_create_task":
		// A task must be born under scope authority: either bound to a
		// compiled manifest, or an explicit, reasoned opt-out.
		if nonEmptyString(args["scope_manifest_id"]) {
			return Decision{}, false
		}
		if boolArg(args["scope_opt_out"]) && nonEmptyString(args["scope_opt_out_reason"]) {
			return Decision{}, false
		}
		return Decision{
			Allowed: false,
			Code:    CodeScopeRequired,
			Tool:    tool,
			Reason:  "artex_create_task requires a non-empty scope_manifest_id, or scope_opt_out=true together with a non-empty scope_opt_out_reason; the call was denied locally and zero HTTP requests were sent to the backend",
		}, true
	case "artex_start_finding_retest", "rhodawk_validate_finding":
		// Finding-scoped tools must bind a valid finding AND carry the
		// scope manifest that authorizes touching it.
		if nonEmptyString(args["scope_manifest_id"]) && validPositiveID(args["finding_id"]) {
			return Decision{}, false
		}
		return Decision{
			Allowed: false,
			Code:    CodeScopeRequired,
			Tool:    tool,
			Reason:  tool + " requires a valid finding_id bound to a non-empty scope_manifest_id; the call was denied locally and zero HTTP requests were sent to the backend",
		}, true
	default:
		// rhodawk_run_verify and any future active tool: the run must be
		// performed under a scope manifest.
		if nonEmptyString(args["scope_manifest_id"]) {
			return Decision{}, false
		}
		return Decision{
			Allowed: false,
			Code:    CodeScopeRequired,
			Tool:    tool,
			Reason:  tool + " requires a non-empty scope_manifest_id; the call was denied locally and zero HTTP requests were sent to the backend",
		}, true
	}
}

// explicitApproval mirrors Rhodawk's APPROVAL_REQUIRED semantics: the
// argument must be the JSON boolean true. The string "true", the number 1,
// or a non-null truthy value do NOT count.
func explicitApproval(args map[string]any) bool {
	return boolArg(args["approve"])
}

// GateSpec describes one gated tool in the policy contract.
type GateSpec struct {
	Tool             string `json:"tool"`
	Category         string `json:"category"`
	ScopeRequired    bool   `json:"scope_required"`
	ApprovalRequired bool   `json:"approval_required"`
	Notes            string `json:"notes,omitempty"`
}

// Contract is the active rhodawk-mcp policy document — served by
// GET /api/mcp/policy (Screen 6, PR18) and reported by the
// rhodawk_mcp_policy_status MCP tool.
type Contract struct {
	Version          string     `json:"version"`
	ScopeRequired    bool       `json:"scope_required"`
	ApprovalRequired bool       `json:"approval_required"`
	ReadOnlyTools    []string   `json:"read_only_tools"`
	GatedTools       []GateSpec `json:"gated_tools"`
}

// ContractFor returns the policy contract at the given version stamp. The
// slices are copies, so callers cannot mutate the facade tables.
func ContractFor(version string) Contract {
	if strings.TrimSpace(version) == "" {
		version = PolicyVersion
	}
	ro := make([]string, len(ReadOnlyTools))
	copy(ro, ReadOnlyTools)
	gated := []GateSpec{
		{
			Tool:             "rhodawk_scope_compile",
			Category:         string(CategoryScopeCompile),
			ScopeRequired:    false,
			ApprovalRequired: true,
			Notes:            "produces a scope_manifest_id; requires approve:true but cannot require a pre-existing manifest",
		},
		{
			Tool:             "artex_create_task",
			Category:         string(CategoryActive),
			ScopeRequired:    true,
			ApprovalRequired: true,
			Notes:            "requires scope_manifest_id, or scope_opt_out=true with a non-empty scope_opt_out_reason, plus approve:true",
		},
		{
			Tool:             "artex_set_finding_status",
			Category:         string(CategoryActive),
			ScopeRequired:    false,
			ApprovalRequired: true,
			Notes:            "triage of an existing standalone finding; no scope manifest applies, approve:true required",
		},
		{
			Tool:             "artex_start_finding_retest",
			Category:         string(CategoryActive),
			ScopeRequired:    true,
			ApprovalRequired: true,
			Notes:            "requires a valid finding_id bound to a non-empty scope_manifest_id, plus approve:true",
		},
		{
			Tool:             "rhodawk_validate_finding",
			Category:         string(CategoryActive),
			ScopeRequired:    true,
			ApprovalRequired: true,
			Notes:            "requires a valid finding_id bound to a non-empty scope_manifest_id, plus approve:true",
		},
		{
			Tool:             "rhodawk_run_verify",
			Category:         string(CategoryActive),
			ScopeRequired:    true,
			ApprovalRequired: true,
			Notes:            "requires a non-empty scope_manifest_id, plus approve:true; the scope argument authorizes the run and is not forwarded to the harness",
		},
	}
	return Contract{
		Version:          version,
		ScopeRequired:    true,
		ApprovalRequired: true,
		ReadOnlyTools:    ro,
		GatedTools:       gated,
	}
}

// nonEmptyString reports whether v is a string with non-blank content.
func nonEmptyString(v any) bool {
	s, ok := v.(string)
	return ok && strings.TrimSpace(s) != ""
}

// boolArg reports whether v is the JSON boolean true.
func boolArg(v any) bool {
	b, ok := v.(bool)
	return ok && b
}

// validPositiveID reports whether v decodes to a positive integer. MCP
// JSON arguments carry numbers as float64; string ids and json.Number are
// accepted for caller convenience.
func validPositiveID(v any) bool {
	switch t := v.(type) {
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(t), 10, 64)
		return err == nil && n > 0
	case float64:
		return t > 0 && t == math.Trunc(t) && t <= math.MaxInt64
	case int:
		return t > 0
	case int64:
		return t > 0
	default:
		return false
	}
}
