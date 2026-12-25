// main.go — the thin `rhodawk` API compatibility shim (§4 of
// 03_SURGICAL_MERGE_BLUEPRINT.md, PR23).
//
// The legacy rhodawk-bounty-hunter CLI owned its own scope compiler, proxy,
// telemetry ledger and validators. ARTEX-RHODAWKAI moves every one of those
// capabilities behind the running server's /api/* surface (sealed scope
// authority, 3-plane PEP, USD ledger, verification receipts, MCP policy
// facade), and this binary is the compatibility shim that keeps scripted and
// CI workflows working against them.
//
// It is a THIN client and nothing else:
//   - zero external dependencies (stdlib only), so `go build ./cmd/rhodawk`
//     never drags the server's dependency graph into a CI runner;
//   - no local database access, no duplicated governance logic: every
//     command is one HTTP call to the live server, so what the operator
//     sees is exactly what the Web UI sees;
//   - strict exit codes so `set -e` scripts fail closed with the server.
//
// Exit codes:
//
//	0  success
//	1  transport failure or HTTP >= 400 (the structured {"error","code"}
//	   body is surfaced cleanly, e.g. SCOPE_REQUIRED, REPORT_NOT_READY,
//	   SCOPE_COMPILER_TAMPERED)
//	2  usage error (unknown command, missing/invalid flags)
//	3  fail-closed verdict: audit-verify tampered/invalid, validate
//	   report_ready=false, verify-run passed=false — the request itself
//	   succeeded (HTTP 200) but the platform's answer is a refusal.
package main

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// version is the shim's own stamp (not the server's: GET /api/version/source
// reports the server's).
const version = "1.0.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes one invocation and returns the process exit code. stdout and
// stderr are parameters so tests can capture every byte a command prints.
func run(args []string, stdout, stderr io.Writer) int {
	// Peel leading global flags (--url/--token/--json) so
	// `rhodawk --url http://host:8080 health` works like
	// `rhodawk health --url http://host:8080`. The same flags remain
	// registered on every subcommand's FlagSet: a later occurrence wins.
	base := &config{}
	for len(args) > 0 {
		switch args[0] {
		case "--url":
			if len(args) < 2 || strings.HasPrefix(args[1], "--") {
				fmt.Fprintln(stderr, "rhodawk: --url needs a value (the server base URL)")
				return 2
			}
			base.url = args[1]
			args = args[2:]
		case "--token":
			if len(args) < 2 {
				fmt.Fprintln(stderr, "rhodawk: --token needs a value")
				return 2
			}
			base.token = args[1]
			args = args[2:]
		case "--json":
			base.json = true
			args = args[1:]
		default:
			goto dispatch
		}
	}
dispatch:
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	name, rest := args[0], args[1:]
	switch name {
	case "help", "--help", "-h":
		usage(stdout)
		return 0
	case "--version", "-v":
		// The shim's own stamp. `rhodawk version` (a subcommand) is the
		// AGPL §13 disclosure of the SERVER it fronts.
		fmt.Fprintf(stdout, "rhodawk (API shim) %s\n", version)
		return 0
	}
	cmd, ok := commands[name]
	if !ok {
		fmt.Fprintf(stderr, "rhodawk: unknown command %q\n\n", name)
		usage(stderr)
		return 2
	}
	return cmd.run(base, rest, stdout, stderr)
}

// usage prints the command list (the 1:1 capability map lives in
// commands/README.md at the repository root).
func usage(w io.Writer) {
	fmt.Fprint(w, `rhodawk — thin API shim over the ARTEX-RHODAWKAI server (github.com/Rhodawk-AI/platform)

Every command calls the live /api/* surface: no local DB, no local governance.
Global flags (before or after the subcommand):
  --url <u>      base URL of the server     (env RHODAWK_API_URL, default http://127.0.0.1:8080)
  --token <t>    bearer token for the API   (env RHODAWK_API_TOKEN; sent only when non-empty)
  --json         print the raw JSON response for scripting

Commands:
  scope-compile [--handle H] [--platform P] [--domain PAT]... [--exclude PAT]...
                POST /api/scope/compile — hash-sealed compiled scope manifest
  scope-list [--limit N]
                GET /api/scope/manifests — newest-first manifest listing
  task-create --goal TEXT [--name N] [--scope-manifest ID]
              [--scope-opt-out --scope-opt-out-reason R] [--max-cost-usd N]
                POST /api/tasks — create a governed task
  task-budget TASK [--set-cap USD]
                GET /api/tasks/ID/budget, or PATCH /api/tasks/ID {"max_cost_usd"} with --set-cap
  task-egress TASK
                GET /api/tasks/ID/egress — allowlist + PEP egress decisions
  audit-verify TASK
                GET /api/audit/TASK/verify — SHA-256 audit chain (exit 3 when tampered)
  validate FINDING
                POST /api/exploration/findings/ID/validate — 5-gate validator (exit 3 when not report-ready)
  verify-run --kind chaos|pi [--count N]
                POST /api/verify/run — containment harness receipt (exit 3 when passed=false)
  verify-receipts [RECEIPT_ID]
                GET /api/verify/receipts or /api/verify/receipts/ID
  usd-summary [--days 1..90]
                GET /api/usd/summary — platform USD spend window
  mcp-policy    GET /api/mcp/policy — MCP governance policy facade
  health        GET /api/health — server + isolation status
  version       GET /api/version/source — AGPL §13 repo, license, commit

Exit codes: 0 ok · 1 HTTP>=400/transport · 2 usage · 3 fail-closed verdict
Capability map (legacy CLI -> screen -> API -> shim): commands/README.md
`)
}
