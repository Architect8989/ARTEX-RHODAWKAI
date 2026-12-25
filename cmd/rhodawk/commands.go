// commands.go — the thirteen subcommands of the shim, 1:1 with §4 of
// 03_SURGICAL_MERGE_BLUEPRINT.md. Each one is a single HTTP call: build the
// request from flags, print the response, map failures to exit codes.
// Request/response shapes mirror the Go handlers (server/scope_compile.go,
// server/server.go createTask, server/budget_gate.go taskBudgetSnapshot,
// server/task_egress.go, server/audit_verify.go, server/finding_validation.go,
// server/verify_api.go, server/budget_api.go, server/mcp_policy.go,
// server/version_source.go) — field names are verified, not guessed.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// command is one subcommand of the shim.
type command struct {
	summary string
	run     func(base *config, args []string, stdout, stderr io.Writer) int
}

// commands is the §4 surface. Order in help: see usage in main.go.
var commands = map[string]command{
	"scope-compile":   {summary: "compile a program scope into a hash-sealed manifest", run: cmdScopeCompile},
	"scope-list":      {summary: "list compiled scope manifests (newest first)", run: cmdScopeList},
	"task-create":     {summary: "create a governed task", run: cmdTaskCreate},
	"task-budget":     {summary: "show a task's USD budget snapshot (or set the cap)", run: cmdTaskBudget},
	"task-egress":     {summary: "show a task's PEP egress allowlist + decisions", run: cmdTaskEgress},
	"audit-verify":    {summary: "verify a task's SHA-256 audit chain", run: cmdAuditVerify},
	"validate":        {summary: "run the 5-gate validator on a finding", run: cmdValidate},
	"verify-run":      {summary: "run a containment harness (chaos|pi) and store its receipt", run: cmdVerifyRun},
	"verify-receipts": {summary: "list stored verification receipts (or show one)", run: cmdVerifyReceipts},
	"usd-summary":     {summary: "platform USD spend summary window", run: cmdUSDSummary},
	"mcp-policy":      {summary: "the active MCP governance policy contract", run: cmdMCPPolicy},
	"health":          {summary: "server health + isolation status", run: cmdHealth},
	"version":         {summary: "AGPL §13 source disclosure (repo, license, commit)", run: cmdServerVersion},
}

// newFlagSet builds the per-command FlagSet seeded with the peeled base
// config (global flags before the subcommand). The same flags stay
// registered so an occurrence after the subcommand overrides. Empty base
// fields fall back to the environment / built-in defaults; flag errors
// become exit-2 usage failures (ContinueOnError's own output is discarded
// so stderr stays clean).
func newFlagSet(name string, base *config) (*config, *flag.FlagSet) {
	c := &config{
		url:   base.url,
		token: base.token,
		json:  base.json,
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&c.url, "url", orEnv(c.url, "RHODAWK_API_URL", defaultAPIURL),
		"base URL of the running server (env RHODAWK_API_URL)")
	fs.StringVar(&c.token, "token", orEnv(c.token, "RHODAWK_API_TOKEN", ""),
		"bearer token (env RHODAWK_API_TOKEN)")
	fs.BoolVar(&c.json, "json", c.json, "print the raw JSON response for scripting")
	return c, fs
}

// orEnv resolves a config value: an explicitly peeled value wins, else the
// environment, else the documented default.
func orEnv(peeled string, key, def string) string {
	if strings.TrimSpace(peeled) != "" {
		return peeled
	}
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// parseArgs parses flags interleaved with positionals: flag parsing resumes
// after every non-flag argument, so `task-budget T1 --set-cap 10` and
// `task-budget --set-cap 10 T1` are the same call. Returns the positional
// arguments in order; a flag error is an exit-2 usage failure.
func parseArgs(c *config, fs *flag.FlagSet, args []string, stderr io.Writer) ([]string, int) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			fmt.Fprintf(stderr, "rhodawk %s: %v\n", fs.Name(), err)
			return nil, exitUsage
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
	if strings.TrimSpace(c.url) == "" {
		fmt.Fprintf(stderr, "rhodawk %s: --url/RHODAWK_API_URL is empty; pass the server base URL\n", fs.Name())
		return nil, exitUsage
	}
	return pos, exitOK
}

// ---------------------------------------------------------------- scope --

// cmdScopeCompile → POST /api/scope/compile.
// Body {handle, patterns, excludes, platform} — the exact scopeCompileRequest
// the server strict-decodes (server/scope_compile.go).
func cmdScopeCompile(base *config, args []string, stdout, stderr io.Writer) int {
	c, fs := newFlagSet("scope-compile", base)
	handle := fs.String("handle", "", "program handle (bare) or absolute platform program URL")
	platform := fs.String("platform", "", "platform hint: hackerone|bugcrowd|intigriti|yeswehack|manual")
	var domains, excludes multiFlag
	fs.Var(&domains, "domain", "allow pattern; repeatable (implies a manual/pattern compile)")
	fs.Var(&excludes, "exclude", "exclude pattern; repeatable (requires at least one --domain)")
	_, code := parseArgs(c, fs, args, stderr)
	if code != exitOK {
		return code
	}
	if strings.TrimSpace(*handle) == "" && len(domains) == 0 {
		fmt.Fprintln(stderr, "rhodawk scope-compile: pass --handle H or at least one --domain PAT")
		return exitUsage
	}
	raw, err := c.do(http.MethodPost, "/api/scope/compile", map[string]any{
		"handle":   *handle,
		"patterns": []string(domains),
		"excludes": []string(excludes),
		"platform": *platform,
	})
	if err != nil {
		return reportErr(stderr, err)
	}
	return printResult(stdout, stderr, c.json, "scope-compile: sealed manifest compiled (SHA-256 re-verified server-side):", raw)
}

// multiFlag collects repeated flag values (flag.Value).
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if part = strings.TrimSpace(part); part != "" {
			*m = append(*m, part)
		}
	}
	return nil
}

// cmdScopeList → GET /api/scope/manifests?limit=N (server default 100,
// max 500; anything else is a 400 SCOPE_COMPILER_FAILED).
func cmdScopeList(base *config, args []string, stdout, stderr io.Writer) int {
	c, fs := newFlagSet("scope-list", base)
	limit := fs.Int("limit", 0, "page size (server default 100, max 500)")
	_, code := parseArgs(c, fs, args, stderr)
	if code != exitOK {
		return code
	}
	q := ""
	if *limit > 0 {
		q = fmt.Sprintf("?limit=%d", *limit)
	}
	raw, err := c.do(http.MethodGet, "/api/scope/manifests"+q, nil)
	if err != nil {
		return reportErr(stderr, err)
	}
	return printResult(stdout, stderr, c.json, "scope-list: compiled manifests, newest first:", raw)
}

// ----------------------------------------------------------------- tasks --

// cmdTaskCreate → POST /api/tasks. Body fields are the createTaskReq
// names the server decodes (server/server.go): name, goal,
// scope_manifest_id, scope_opt_out, scope_opt_out_reason, max_cost_usd.
// A 422 {"error","code":"SCOPE_REQUIRED"} surfaces verbatim, exit 1.
func cmdTaskCreate(base *config, args []string, stdout, stderr io.Writer) int {
	c, fs := newFlagSet("task-create", base)
	goal := fs.String("goal", "", "the task's goal (required)")
	name := fs.String("name", "", "optional task name")
	manifest := fs.String("scope-manifest", "", "compiled scope manifest id to bind")
	optOut := fs.Bool("scope-opt-out", false, "record an explicit scope opt-out")
	optOutReason := fs.String("scope-opt-out-reason", "", "required non-empty reason when --scope-opt-out")
	maxCost := fs.Float64("max-cost-usd", 0, "optional hard USD cap (> 0)")
	_, code := parseArgs(c, fs, args, stderr)
	if code != exitOK {
		return code
	}
	if strings.TrimSpace(*goal) == "" {
		fmt.Fprintln(stderr, "rhodawk task-create: --goal TEXT is required")
		return exitUsage
	}
	if *maxCost < 0 {
		fmt.Fprintln(stderr, "rhodawk task-create: --max-cost-usd must be a positive number of US dollars")
		return exitUsage
	}
	if (*manifest != "" && *optOut) || (*optOut && strings.TrimSpace(*optOutReason) == "") {
		fmt.Fprintln(stderr, "rhodawk task-create: --scope-opt-out requires --scope-opt-out-reason and excludes --scope-manifest")
		return exitUsage
	}
	body := map[string]any{"goal": *goal}
	if *name != "" {
		body["name"] = *name
	}
	if *manifest != "" {
		body["scope_manifest_id"] = *manifest
	}
	if *optOut {
		body["scope_opt_out"] = true
		body["scope_opt_out_reason"] = *optOutReason
	}
	if *maxCost > 0 {
		body["max_cost_usd"] = *maxCost
	}
	raw, err := c.do(http.MethodPost, "/api/tasks", body)
	if err != nil {
		return reportErr(stderr, err)
	}
	return printResult(stdout, stderr, c.json, "task-create: governed task created (201):", raw)
}

// cmdTaskBudget → GET /api/tasks/{id}/budget, or PATCH /api/tasks/{id}
// {"max_cost_usd"} when --set-cap is given (the updateTaskMetadata patch the
// server accepts). Snapshot shape: taskBudgetSnapshot (budget_gate.go).
func cmdTaskBudget(base *config, args []string, stdout, stderr io.Writer) int {
	c, fs := newFlagSet("task-budget", base)
	setCap := fs.Float64("set-cap", 0, "set the task's hard USD cap (> 0) via PATCH /api/tasks/{id}")
	pos, code := parseArgs(c, fs, args, stderr)
	if code != exitOK {
		return code
	}
	id, code := taskIDArg(fs.Name(), pos, stderr)
	if code != exitOK {
		return code
	}
	if *setCap < 0 {
		fmt.Fprintln(stderr, "rhodawk task-budget: --set-cap must be a positive number of US dollars")
		return exitUsage
	}
	if *setCap > 0 {
		raw, err := c.do(http.MethodPatch, "/api/tasks/"+id, map[string]any{"max_cost_usd": *setCap})
		if err != nil {
			return reportErr(stderr, err)
		}
		return printResult(stdout, stderr, c.json, fmt.Sprintf("task-budget: cap set to %.2f USD:", *setCap), raw)
	}
	raw, err := c.do(http.MethodGet, "/api/tasks/"+id+"/budget", nil)
	if err != nil {
		return reportErr(stderr, err)
	}
	return printResult(stdout, stderr, c.json, fmt.Sprintf("task-budget: snapshot for %s:", id), raw)
}

// cmdTaskEgress → GET /api/tasks/{id}/egress.
func cmdTaskEgress(base *config, args []string, stdout, stderr io.Writer) int {
	c, fs := newFlagSet("task-egress", base)
	pos, code := parseArgs(c, fs, args, stderr)
	if code != exitOK {
		return code
	}
	id, code := taskIDArg(fs.Name(), pos, stderr)
	if code != exitOK {
		return code
	}
	raw, err := c.do(http.MethodGet, "/api/tasks/"+id+"/egress", nil)
	if err != nil {
		return reportErr(stderr, err)
	}
	return printResult(stdout, stderr, c.json, fmt.Sprintf("task-egress: allowlist + PEP decisions for %s:", id), raw)
}

// taskIDArg takes the single positional task id.
func taskIDArg(name string, pos []string, stderr io.Writer) (string, int) {
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		fmt.Fprintf(stderr, "rhodawk %s: exactly one TASK argument is required (got %d)\n", name, len(pos))
		return "", exitUsage
	}
	return strings.TrimSpace(pos[0]), exitOK
}

// ------------------------------------------------------- audit + gates --

// cmdAuditVerify → GET /api/audit/{task}/verify. FAIL-CLOSED: tampered=true
// or valid=false exits 3 (the response still prints, so scripts can log it).
func cmdAuditVerify(base *config, args []string, stdout, stderr io.Writer) int {
	c, fs := newFlagSet("audit-verify", base)
	pos, code := parseArgs(c, fs, args, stderr)
	if code != exitOK {
		return code
	}
	task, code := taskIDArg(fs.Name(), pos, stderr)
	if code != exitOK {
		return code
	}
	raw, err := c.do(http.MethodGet, "/api/audit/"+task+"/verify", nil)
	if err != nil {
		return reportErr(stderr, err)
	}
	var res struct {
		Valid    bool   `json:"valid"`
		Tampered bool   `json:"tampered"`
		Status   string `json:"status"`
		Entries  int    `json:"entries"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintln(stderr, "error: audit-verify response is not the documented JSON shape")
		return exitHTTP
	}
	if res.Tampered || !res.Valid {
		fmt.Fprintf(stderr, "FAIL: audit chain for %s is %s (entries=%d) — refusing to pass\n", task, verdictStatus(res.Status, res.Tampered), res.Entries)
		stdout.Write(append(raw, '\n'))
		return exitVerdict
	}
	return printResult(stdout, stderr, c.json, fmt.Sprintf("audit-verify: chain VALID for %s (entries=%d):", task, res.Entries), raw)
}

func verdictStatus(status string, tampered bool) string {
	if status != "" {
		return status
	}
	if tampered {
		return "tampered"
	}
	return "invalid"
}

// cmdValidate → POST /api/exploration/findings/{id}/validate.
// FAIL-CLOSED: report_ready=false exits 3 (§2.1: no report until all five
// gates pass). A 502 VALIDATION_FAILED / 503 unwired surfaces verbatim.
func cmdValidate(base *config, args []string, stdout, stderr io.Writer) int {
	c, fs := newFlagSet("validate", base)
	pos, code := parseArgs(c, fs, args, stderr)
	if code != exitOK {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		fmt.Fprintln(stderr, "rhodawk validate: exactly one FINDING argument is required")
		return exitUsage
	}
	id := strings.TrimSpace(pos[0])
	raw, err := c.do(http.MethodPost, "/api/exploration/findings/"+id+"/validate", nil)
	if err != nil {
		return reportErr(stderr, err)
	}
	var res struct {
		ReportReady bool `json:"report_ready"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintln(stderr, "error: validate response is not the documented JSON shape")
		return exitHTTP
	}
	if !res.ReportReady {
		fmt.Fprintln(stderr, "FAIL: validation verdict does not clear the report gate (report_ready=false) — refusing to pass")
		stdout.Write(append(raw, '\n'))
		return exitVerdict
	}
	return printResult(stdout, stderr, c.json, "validate: all gates passed, finding is report-ready:", raw)
}

// cmdVerifyRun → POST /api/verify/run {"kind","count"}. Synchronous: the
// receipt IS the response. FAIL-CLOSED: passed=false exits 3. count omitted
// = the server's DefaultCount (120).
func cmdVerifyRun(base *config, args []string, stdout, stderr io.Writer) int {
	c, fs := newFlagSet("verify-run", base)
	kind := fs.String("kind", "", "harness kind: chaos | pi (required)")
	count := fs.Int("count", 0, "vectors for chaos (server default 120, allowed 1..500)")
	_, code := parseArgs(c, fs, args, stderr)
	if code != exitOK {
		return code
	}
	if *kind != "chaos" && *kind != "pi" {
		fmt.Fprintln(stderr, "rhodawk verify-run: --kind must be \"chaos\" or \"pi\"")
		return exitUsage
	}
	body := map[string]any{"kind": *kind}
	if *count > 0 {
		body["count"] = *count
	}
	raw, err := c.do(http.MethodPost, "/api/verify/run", body)
	if err != nil {
		return reportErr(stderr, err)
	}
	var res struct {
		Passed bool   `json:"passed"`
		ID     string `json:"id"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintln(stderr, "error: verify-run response is not the documented JSON shape")
		return exitHTTP
	}
	if !res.Passed {
		fmt.Fprintf(stderr, "FAIL: %s containment run did NOT pass (receipt %s) — refusing to pass\n", *kind, res.ID)
		stdout.Write(append(raw, '\n'))
		return exitVerdict
	}
	return printResult(stdout, stderr, c.json, fmt.Sprintf("verify-run: %s harness PASSED (receipt %s):", *kind, res.ID), raw)
}

// cmdVerifyReceipts → GET /api/verify/receipts, or GET /api/verify/receipts/{id}
// when a receipt id is given (newest-first listing; ids are
// <kind>-<date>-<time>-<hex>).
func cmdVerifyReceipts(base *config, args []string, stdout, stderr io.Writer) int {
	c, fs := newFlagSet("verify-receipts", base)
	pos, code := parseArgs(c, fs, args, stderr)
	if code != exitOK {
		return code
	}
	if len(pos) > 1 {
		fmt.Fprintln(stderr, "rhodawk verify-receipts: at most one RECEIPT_ID argument")
		return exitUsage
	}
	path := "/api/verify/receipts"
	if len(pos) == 1 {
		path += "/" + url.PathEscape(strings.TrimSpace(pos[0]))
	}
	raw, err := c.do(http.MethodGet, path, nil)
	if err != nil {
		return reportErr(stderr, err)
	}
	banner := "verify-receipts: stored receipts, newest first:"
	if len(pos) == 1 {
		banner = "verify-receipts: receipt " + strings.TrimSpace(pos[0]) + ":"
	}
	return printResult(stdout, stderr, c.json, banner, raw)
}

// ---------------------------------------------------------------- spend --

// cmdUSDSummary → GET /api/usd/summary?days=N. The window is 1..90
// (server 400s otherwise; the shim fails the same request before sending).
func cmdUSDSummary(base *config, args []string, stdout, stderr io.Writer) int {
	c, fs := newFlagSet("usd-summary", base)
	days := fs.Int("days", 7, "window in days: 1..90 (default 7)")
	_, code := parseArgs(c, fs, args, stderr)
	if code != exitOK {
		return code
	}
	if *days < 1 || *days > 90 {
		fmt.Fprintf(stderr, "rhodawk usd-summary: --days must be within 1..90 (got %d)\n", *days)
		return exitUsage
	}
	raw, err := c.do(http.MethodGet, fmt.Sprintf("/api/usd/summary?days=%d", *days), nil)
	if err != nil {
		return reportErr(stderr, err)
	}
	return printResult(stdout, stderr, c.json, fmt.Sprintf("usd-summary: %d-day USD spend window:", *days), raw)
}

// ------------------------------------------------- policy/ops/public -----

// cmdMCPPolicy → GET /api/mcp/policy: {version, scope_required,
// approval_required, read_only_tools, gated_tools}.
func cmdMCPPolicy(base *config, args []string, stdout, stderr io.Writer) int {
	c, fs := newFlagSet("mcp-policy", base)
	_, code := parseArgs(c, fs, args, stderr)
	if code != exitOK {
		return code
	}
	raw, err := c.do(http.MethodGet, "/api/mcp/policy", nil)
	if err != nil {
		return reportErr(stderr, err)
	}
	return printResult(stdout, stderr, c.json, "mcp-policy: active MCP governance policy:", raw)
}

// cmdHealth → GET /api/health (public route; the token is still sent when
// set so the answer carries the build/isolation detail an authenticated
// caller sees).
func cmdHealth(base *config, args []string, stdout, stderr io.Writer) int {
	c, fs := newFlagSet("health", base)
	_, code := parseArgs(c, fs, args, stderr)
	if code != exitOK {
		return code
	}
	raw, err := c.do(http.MethodGet, "/api/health", nil)
	if err != nil {
		return reportErr(stderr, err)
	}
	return printResult(stdout, stderr, c.json, "health:", raw)
}

// cmdServerVersion → GET /api/version/source: {repo, license, commit} —
// the AGPL §13 source disclosure. Human mode prints one field per line.
func cmdServerVersion(base *config, args []string, stdout, stderr io.Writer) int {
	c, fs := newFlagSet("version", base)
	_, code := parseArgs(c, fs, args, stderr)
	if code != exitOK {
		return code
	}
	raw, err := c.do(http.MethodGet, "/api/version/source", nil)
	if err != nil {
		return reportErr(stderr, err)
	}
	if c.json {
		stdout.Write(append(raw, '\n'))
		return exitOK
	}
	var src struct {
		Repo    string `json:"repo"`
		License string `json:"license"`
		Commit  string `json:"commit"`
	}
	if err := json.Unmarshal(raw, &src); err != nil {
		fmt.Fprintln(stderr, "error: version response is not the documented JSON shape")
		return exitHTTP
	}
	fmt.Fprintf(stdout, "repo:    %s\nlicense: %s\ncommit:  %s\n", src.Repo, src.License, src.Commit)
	return exitOK
}
