package server

// mcp_policy.go — GET /api/mcp/policy (Stage 4, PR20): the active
// rhodawk-mcp policy facade contract.
//
// The endpoint serves the same static contract the MCP server enforces
// in-process (mcp/policy.Engine): scope_required, approval_required, the
// read-only tool table and the gated-tool table with their gate semantics.
// Screen 6 (PR18) and external MCP clients read it to discover what the
// facade enforces BEFORE the first tools/call is sent:
//
//	GET /api/mcp/policy  (perm.Authenticated, registered in apiRoutes)
//
// The contract is pure configuration — no database, no subprocess, no
// deployment-specific state — so the handler has no fail-closed wiring
// branches: it always answers 200 with the active policy.

import (
	"net/http"

	"github.com/Rhodawk-AI/platform/mcp/policy"
)

// mcpPolicy handles GET /api/mcp/policy: the rhodawk-mcp policy contract
// for Screen 6 (PR18) and MCP clients.
func (s *Server) mcpPolicy(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, policy.ContractFor(policy.PolicyVersion))
}
