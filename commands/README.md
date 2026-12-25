# Rhodawk Capability Map — Legacy CLI → Web UI Screen → Backend API → `rhodawk` Shim

This is the audited 1:1 map required by §4 of `03_SURGICAL_MERGE_BLUEPRINT.md` (PR23):
**every** capability the legacy `rhodawk-bounty-hunter` CLI exposed has exactly one home in
the ARTEX-RHODAWKAI platform — a Web UI screen, a backend API endpoint, and (where
scripts/CI need it) a subcommand of the thin `cmd/rhodawk` API shim. The zero-404 rule is
enforced in CI: `cmd/rhodawk/routes_parity_test.go` parses every `/...` screen route on
this page and asserts the corresponding Next.js page file
(`web/src/app/(main)<route>/page.tsx`) exists on disk.

Legend:

- **Screen** — a verified static route of the exported Web UI (zero-404, enforced by test).
- **API** — the live server endpoint the screen and the shim both call. The shim is a
  *thin client*: no local DB, no duplicated governance logic.
- **Shim** — `rhodawk <subcommand>` (`go build ./cmd/rhodawk`; `--url`/`RHODAWK_API_URL`,
  `--token`/`RHODAWK_API_TOKEN`, `--json`; exit 0 ok · 1 HTTP≥400/transport · 2 usage ·
  3 fail-closed verdict). The full command set, each 1:1 with a row below:
  `scope-compile` `scope-list` `task-create` `task-budget` `task-egress` `audit-verify`
  `validate` `verify-run` `verify-receipts` `usd-summary` `mcp-policy` `health` `version`.

## 1. Scope authority (sealed scope compiler)

| Legacy surface | Screen | API | Shim |
|:---|:---|:---|:---|
| `rhodawk scope-compile <handle>` · `rhodawk scope-compile --domain 't.com,*.t.com' [--exclude …]` · `/scope` slash command (authoritative manifest check) | `/function/tasks` (Scope Compiler sheet + manifest list) | `POST /api/scope/compile` (`{"handle","patterns","excludes","platform"}` → hash-sealed `CompiledScopeManifest`, Go-side SHA-256 re-verification, `502 SCOPE_COMPILER_TAMPERED` on any mismatch) | `rhodawk scope-compile [--handle H] [--platform P] [--domain PAT]... [--exclude PAT]...` |
| `recon/<handle>/scope/compiled_scope.json` listing / prior compiled manifests | `/function/tasks` | `GET /api/scope/manifests?limit=N` (newest first) | `rhodawk scope-list [--limit N]` |
| task ↔ manifest binding + recorded opt-out (PR8 authority) | `/function/tasks` (create sheet) | `POST /api/tasks` with `scope_manifest_id` **or** `scope_opt_out` + `scope_opt_out_reason`; neither → `422 {"code":"SCOPE_REQUIRED"}` | `rhodawk task-create --scope-manifest ID` / `--scope-opt-out --scope-opt-out-reason R` |

## 2. Recon / hunt (governed task runs)

| Legacy surface | Screen | API | Shim |
|:---|:---|:---|:---|
| `rhodawk recon target.com` · `rhodawk hunt target.com` · `/recon` `/hunt` `/autopilot` and the whole recon/scanner slash arsenal (`/surface` `/scope-aggregate` `/cloud-recon` `/param-discover` `/secrets-hunt` `/takeover` `/scan-cves` `/bypass-403` `/graphql-audit` `/cors` `/crlf` `/nosqli` `/jwt-scan` `/oob` `/llm-redteam` `/domxss` `/web3-audit` `/token-scan` `/wordlist-gen` `/osint-employees` `/breach-check` `/spray` `/portscan` `/sast` `/oracle` `/pickup` `/intel` `/chain` `/remember` `/memory-gc` `/arsenal`) | `/function/tasks` (create + lifecycle), `/function/tasks/detail` (run detail), `/chat` (worker conversation) | `POST /api/tasks` (`goal`, `name`, budget/scope fields); lifecycle via `POST /api/tasks/{id}/control` | `rhodawk task-create --goal TEXT [--name N] [--scope-manifest ID] [--scope-opt-out --scope-opt-out-reason R] [--max-cost-usd N]` |
| `rhodawk status` (pipeline status) | `/dashboard`, `/function/tasks` | `GET /api/tasks`, `GET /api/stats` | (screen-only; `curl -H "Authorization: Bearer …" /api/tasks` for scripts) |
| `--bump SESSION_DIR MESSAGE` (inject operator guidance mid-run) | `/chat`, `/function/tasks/detail` | `POST /api/tasks/{id}/intents/{iid}/messages` | (chat-driven; the shim keeps the operator in the loop via `task-egress`/`audit-verify` checks) |

## 3. Proxy / PEP containment (3-plane egress control)

| Legacy surface | Screen | API | Shim |
|:---|:---|:---|:---|
| `rhodawk proxy start` / `rhodawk proxy up --build` · per-task allowlist decisions (`egress.jsonl`) | `/function/tasks/detail` (egress card), `/system/containment` (PEP isolation status) | `GET /api/tasks/{id}/egress` (allowlist + PEP decisions + audit-log state) | `rhodawk task-egress TASK` |
| audit-chain integrity (`audit_chain.jsonl` SHA-256 tip verification; legacy verify scripts) | `/system/containment` (Audit Chain Verifier), `/function/tasks/detail` (chain badge) | `GET /api/audit/{task}/verify` (`valid`, `tampered`, `entries`, `tip_hash`, `failed_line`; tampered is fail-closed) | `rhodawk audit-verify TASK` — exits **3** when `tampered === true` or `valid === false` |
| `rhodawk proxy chaos-test --mode hermetic` (120-vector hostile egress, HTTP+DNS+SOCKS5) | `/system/containment` (Chaos/PI runner + receipts) | `POST /api/verify/run` `{"kind":"chaos","count":120}` → stored receipt (synchronous) | `rhodawk verify-run --kind chaos [--count N]` — exits **3** when `passed === false` |
| `rhodawk proxy pi-test --mode hermetic` (prompt-injection containment immunity) | `/system/containment` | `POST /api/verify/run` `{"kind":"pi"}` | `rhodawk verify-run --kind pi` |
| `zero_leakage_receipt.json` / `pi_immunity_receipt.json` (legacy receipt files) | `/system/containment` (Receipts table, newest first) | `GET /api/verify/receipts`, `GET /api/verify/receipts/{id}` (SHA-256 tamper-checked) | `rhodawk verify-receipts [RECEIPT_ID]` |
| `rhodawk doctor` (offline self-check) | `/system/containment` (isolation/PEP status), plus the global health banner | `GET /api/health` (public) | `rhodawk health` |

## 4. Telemetry & USD budget (pre-turn hard breaker)

| Legacy surface | Screen | API | Shim |
|:---|:---|:---|:---|
| `rhodawk telemetry [--target T] [--days N] [--json]` (token/USD spend report) | `/system/llm` (USD Spend card, 7/30/90-day windows) | `GET /api/usd/summary?days=1..90` (`{days,total_usd,total_calls,error_calls,daily[]}`) | `rhodawk usd-summary [--days 1..90]` |
| `--max-cost-usd N` (hard 24h budget; over-budget halt before the next LLM call) | `/function/tasks` (create sheet), `/function/tasks/detail` (budget card) | `POST /api/tasks` `max_cost_usd`, `PATCH /api/tasks/{id}` `{"max_cost_usd"}`, snapshot `GET /api/tasks/{id}/budget` (`spent_24h_usd`, `total_usd`, `limit_usd`, `remaining_usd`, `within_budget`, `breached`, `limit_source`) | `rhodawk task-budget TASK [--set-cap USD]` |

## 5. Validate / triage / verify / report (finding lifecycle)

| Legacy surface | Screen | API | Shim |
|:---|:---|:---|:---|
| `/validate` · `rhodawk validate` (7-Question Gate + pre-submission gates) | `/function/findings/detail` (5-Gate Validation card: overall verdict, gate details, `report_ready` pill) | `POST /api/exploration/findings/{id}/validate` → `{finding_id, platform_validation, report_ready}` | `rhodawk validate FINDING` — exits **3** when `report_ready === false` |
| `/triage` · `rhodawk triage` (triage verdicts) | `/function/findings`, `/function/findings/detail` | `GET /api/exploration/findings`, `PATCH /api/exploration/findings/{id}` | (screen-only; the fail-closed gate the shim exposes is `validate`) |
| `/verify` · `rhodawk verify` (clean-room verification, traffic replay) | `/function/findings/detail` (traffic replay + offline verification controls) | `POST /api/exploration/findings/{id}/validate`, `POST /api/traffic/replay`, `POST /api/exploration/findings/{id}/retests` | (screen-only; `rhodawk validate` is the report gate) |
| `/report` · `rhodawk report` (submission-ready report) | `/function/findings`, `/function/findings/detail` (report state) | `GET /api/exploration/findings/export` — `422 {"code":"REPORT_NOT_READY"}` until validation clears | (export is UI-driven; `rhodawk validate` tells a script when the export will stop refusing) |

## 6. Providers, vault, MCP

| Legacy surface | Screen | API | Shim |
|:---|:---|:---|:---|
| `rhodawk setup` / `rhodawk login` (provider + model selection) | `/system/llm` (provider configuration) | `GET /api/llm`, `POST /api/llm`, `POST /api/llm/test` | (screen-only; never route LLM keys through scripts) |
| vault (test accounts / credentials) | `/system/settings`, `/function/tasks` (credentials at creation) | `POST /api/tasks/{id}/credentials`, `GET /api/tasks/{id}/credentials` | (screen-only; secrets are redacted before any audit/log surface) |
| `rhodawk mcp serve` · `rhodawk mcp doctor` (MCP server + tool policy) | `/system/mcp` (Governance Policy card) | `GET /api/mcp/policy` (`{version, scope_required, approval_required, read_only_tools, gated_tools}`) | `rhodawk mcp-policy` |

## 7. AGPL §13 source disclosure

| Legacy surface | Screen | API | Shim |
|:---|:---|:---|:---|
| (new in the platform) | `/system/settings` (Source card: repo + short SHA + license) | `GET /api/version/source` (public: `{repo, license, commit}`) | `rhodawk version` |

## 8. Screen route index (parity-enforced, zero 404)

Every route below is parsed by `cmd/rhodawk/routes_parity_test.go`; each must have
`web/src/app/(main)<route>/page.tsx` on `main` or CI fails:

`/chat` — worker conversation & slash commands
`/dashboard` — pipeline status
`/function/tasks` — task list, create sheet, scope compiler
`/function/tasks/detail` — run detail, budget, egress, audit-chain badge
`/function/findings` — findings board & report states
`/function/findings/detail` — 5-Gate Validation, traffic replay, verification
`/system/containment` — PEP/isolation status, audit verifier, chaos/PI runner, receipts
`/system/llm` — provider config + USD spend
`/system/mcp` — MCP governance policy
`/system/settings` — platform settings + AGPL §13 source card

## 9. Shim quick start

```bash
go build -o rhodawk ./cmd/rhodawk

export RHODAWK_API_URL=http://127.0.0.1:8080
export RHODAWK_API_TOKEN=<session token>

rhodawk health
rhodawk version                                   # AGPL §13: repo, license, commit

# compile + bind scope (CI/script parity with the /function/tasks sheet)
rhodawk scope-compile --handle acme --platform hackerone
rhodawk scope-list --limit 25
rhodawk task-create --goal "recon example.com" --scope-manifest <id> --max-cost-usd 5

# containment gates — every one fails closed (exit 3) on a bad verdict
rhodawk task-egress <task-id>
rhodawk audit-verify <task-id>
rhodawk verify-run --kind chaos --count 120
rhodawk verify-receipts
rhodawk validate <finding-id>

# spend
rhodawk usd-summary --days 30
rhodawk task-budget <task-id> --set-cap 10

# policy
rhodawk mcp-policy
```

`--json` on any command prints the raw server payload for `jq`/CI; otherwise the same
payload is prefixed by a one-line human banner on stderr. Error answers
(`{"error","code"}`) surface verbatim — `SCOPE_REQUIRED`, `SCOPE_COMPILER_TAMPERED`,
`SCOPE_COMPILER_UNAVAILABLE`, `REPORT_NOT_READY`, `VALIDATION_FAILED` are greppable, and
any HTTP ≥ 400 exits 1.
