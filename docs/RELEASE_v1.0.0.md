# ARTEX-RHODAWKAI v1.0.0 — Release Notes, Governance & Architecture Overview, Verification Gate

This document is the release record for **v1.0.0** of the ARTEX-RHODAWKAI platform
(`github.com/Rhodawk-AI/platform`): the state of the surgical merge blueprint
(`03_SURGICAL_MERGE_BLUEPRINT.md`) at which every stage — scope authority, PEP containment,
audit verification, budget enforcement, finding validation, verification receipts, secret
redaction, MCP policy facade, the six governance screens, and the `rhodawk` API shim — is
merged, tested, and verifiable from outside the process. It is the single starting point for
an operator or auditor who asks: *what is this system, what does it enforce, and how do I
reproduce the proof?*

## 1. Architectural overview

v1.0.0 is a combined work: the **ARTEX multi-agent spine** (planner, workers, assets,
exploration store, traffic capture) fused with the vendored **Rhodawk 3-plane Policy
Enforcement Point (PEP)**. The spine keeps its product surface; every offensive capability
runs through the governance plane described here.

### 1.1 The 3-plane PEP (pep/)

Every task gets its own dual-homed PEP container (`artex-pep-<task>`):

- **Plane 1 — HTTP/HTTPS** `:8080`: the egress proxy the worker's tools are wired through.
- **Plane 2 — DNS** `:53`: scoped resolution; the worker's `/etc/resolv.conf` is pinned
  exclusively to its PEP, so no resolver bypass exists.
- **Plane 3 — SOCKS5** `:1080`: scoped tunneling for tool traffic that needs it.

One SHA-256 **hash-chained audit ledger** (`audit_chain.jsonl`) records every decision across
the three planes. The Go verifier (`sandbox/pep_audit.go`) is byte-for-byte parity with
`pep/rhodawk/proxy/audit.py`, and `GET /api/audit/{task}/verify` re-verifies a task's chain
on demand — `valid: false` or `tampered: true` fail closed everywhere, including the
`rhodawk audit-verify` shim command (exit 3).

### 1.2 Sealed scope authority (server/scope_compile.go, server/scope_authority.go)

The only way a program's scope enters the platform is `POST /api/scope/compile`: the vendored
Python compiler produces a `CompiledScopeManifest`, staged 0700, whose SHA-256 the Go side
**re-verifies** before persisting — `502 SCOPE_COMPILER_TAMPERED` on any disagreement, never
an unverified fallback. Task creation binds one verified manifest (`scope_manifest_id`) or
records an explicit operator opt-out (`scope_opt_out` + reason); with the gate enabled,
neither is `422 {"code":"SCOPE_REQUIRED"}`. The per-task PEP boots from the same staged
bytes, so the enforced allowlist and the audited manifest are one artifact.

### 1.3 USD hard breaker (governance/budget, server/budget_gate.go, db/usd_ledger.go)

Every LLM call is wrapped by the budget breaker. Spend is booked in the Postgres USD ledger,
`GET /api/tasks/{id}/budget` exposes the per-task snapshot (`spent_24h_usd`, `total_usd`,
`limit_usd`, `remaining_usd`, `within_budget`, `breached`, `limit_source`), and
`GET /api/usd/summary?days=1..90` is the platform window behind Screen `/system/llm`. The
breaker is a **pre-turn** refusal (`budget.ErrBudgetExceeded`): when the cap is reached the
next LLM call is refused before it starts, with no retry and no profile failover escalation.

### 1.4 5-gate validator (validation/, server/finding_validation.go)

`POST /api/exploration/findings/{id}/validate` runs the vendored non-AI validator
(`validation/rhodawk`) as a fail-closed subprocess: five deterministic gates over the
finding's evidence, a SHA-256-verified verdict persisted as `findings.platform_validation`,
and the computed `report_ready` flag. The findings export refuses (`422 REPORT_NOT_READY`)
until validation clears. The screen `/function/findings/detail` shows the overall verdict,
per-gate detail and the `report_ready` pill; `rhodawk validate FINDING` exits 3 when the
gate is not cleared.

### 1.5 Verification receipts (verify/, server/verify_api.go)

`POST /api/verify/run {"kind":"chaos"|"pi","count":N}` runs the vendored hermetic containment
harnesses synchronously and stores an immutable, SHA-256 self-hashed receipt
(`{id, kind, mode, passed, gates, vectors/blocked/leaked | checks, audit_chain_valid,
generated_at, receipt_sha256}`). Chaos proves zero egress leakage over the hostile multi-plane
vector sweep (120 vectors by default, 1..500 accepted); PI proves prompt-injection containment
immunity with positive controls. Every read goes through `os.Root` containment and a
`receipt_sha256` tamper check — a doctored receipt is never served. Unwired deployments
answer 503 and spawn nothing.

### 1.6 Secret redaction (governance/redaction, governance/budget/redact.go)

The Go secret-redaction port keeps credentials, tokens and keys out of audit logs, activity
metadata, receipts and any wire surface. Combined with the runner's allowlist subprocess
environment (`os.Environ()` is never forwarded), the DB DSN, JWT key, `ARTEX_RUNNER_TOKEN`
and LLM API keys are structurally absent from child processes and from persisted artifacts.

### 1.7 MCP policy facade (mcp/policy, server/mcp_policy.go, cmd/artex-mcp-server)

`GET /api/mcp/policy` serves the exact contract the MCP server enforces in-process:
`{version, scope_required, approval_required, read_only_tools, gated_tools}`. External MCP
clients and Screen `/system/mcp` read it *before* the first `tools/call`, so the facade's
enforcement is discoverable, versioned (`policy_version` 1.0.0) and auditable.

### 1.8 The six governance screens (web/)

The static-exported Next.js UI (`web/`, React 19, TanStack Query, Recharts) carries the
merge's six governance screens inside the wider app:

| Screen | Route | Governs |
|:---|:---|:---|
| Tasks + scope compiler | `/function/tasks`, `/function/tasks/detail` | scope binding, budget cap, egress card, audit-chain badge |
| Findings + 5-gate validation | `/function/findings`, `/function/findings/detail` | validation verdict, `report_ready`, traffic replay |
| Containment | `/system/containment` | PEP/isolation status, audit-chain verifier, chaos/PI runner, receipts |
| LLM & spend | `/system/llm` | providers, USD Spend card (7/30/90-day) |
| MCP | `/system/mcp` | governance policy contract |
| Settings | `/system/settings` | AGPL §13 source card (repo + short SHA + license) |

`commands/README.md` is the audited 1:1 map from every legacy Rhodawk CLI surface to its
screen, API endpoint and shim command; `cmd/rhodawk/routes_parity_test.go` enforces the
**zero-404** criterion in CI by asserting every referenced route has a `page.tsx` on disk.

### 1.9 The `rhodawk` API shim (cmd/rhodawk/)

A thin, zero-external-dependency Go CLI over the live `/api/*` surface — the scripting and
CI parity layer for the merge (§4 of the blueprint): no local DB, no duplicated governance
logic, strict exit codes (0 ok · 1 HTTP≥400/transport · 2 usage · 3 fail-closed verdict).

```bash
go build -o rhodawk ./cmd/rhodawk
export RHODAWK_API_URL=http://127.0.0.1:8080   # or --url
export RHODAWK_API_TOKEN=<session token>       # or --token (sent as Bearer when non-empty)

rhodawk health && rhodawk version              # AGPL §13 disclosure: repo, license, commit
rhodawk scope-compile --handle acme --platform hackerone
rhodawk scope-list --limit 25
rhodawk task-create --goal "recon example.com" --scope-manifest <id> --max-cost-usd 5
rhodawk task-budget <task-id> [--set-cap 10]
rhodawk task-egress <task-id>
rhodawk audit-verify <task-id>                 # exit 3 on tampered/invalid chain
rhodawk validate <finding-id>                  # exit 3 when report_ready=false
rhodawk verify-run --kind chaos [--count 120]  # exit 3 when passed=false
rhodawk verify-run --kind pi
rhodawk verify-receipts [<receipt-id>]
rhodawk usd-summary --days 30
rhodawk mcp-policy
```

`--json` prints the raw payload for `jq`; structured `{"error","code"}` bodies
(`SCOPE_REQUIRED`, `SCOPE_COMPILER_TAMPERED`, `REPORT_NOT_READY`, …) surface verbatim.

## 2. Licensing & AGPL §13 compliance

- **License:** the combined work is **AGPL-3.0** (root [`LICENSE`](../LICENSE)).
- **Attribution:** root [`NOTICE`](../NOTICE) carries the combined-work attribution blocks —
  ARTEX (AGPL-3.0) and RhodawkAI vendored components (MIT, full text under `licenses/`).
- **§13 remote-source disclosure:** users who interact with a deployed (possibly modified)
  build are offered the source it was built from:
  - `GET /api/version/source` — public, cheap, returns `{"repo","license","commit"}`
    (`server/version_source.go`; `-ldflags`-injected `BuildCommit` when present, VCS stamp
    otherwise).
  - Screen `/system/settings` renders the same disclosure as the Source card
    (repo + short SHA + license) on every panel session.
  - The `rhodawk version` shim command fetches the same endpoint for CLI users.

A distributor who modifies the platform must keep these three surfaces truthful — they are
the compliance mechanism, not decoration. `cmd/rhodawk/routes_parity_test.go` and the CI
web job keep the screens the disclosure depends on alive.

## 3. Release verification checklist & reproducible receipts

Every command below is reproducible from a clean checkout. Run them in order; a release is
blocked until all are green.

### 3.1 Contract/unit suites

```bash
go test -race -count=1 ./cmd/rhodawk/... ./mcp/... ./cmd/artex-mcp-server/... ./verify/... ./governance/...
```

Covers: the shim's HTTP contract (every subcommand, auth header, `{"error","code"}` error
formatting, fail-closed verdicts), the MCP policy engine, the MCP server, the verification
runner + scheduler, the canary benchmark, the budget breaker and the redaction port.

### 3.2 Whole-tree checks

```bash
go build ./...
go vet ./...
```

(CI runs `go test -race -p 1 ./...` over every package plus cross-compilation of the release
targets; `cmd/rhodawk` is inside `./...` and needs no per-package listing.)

### 3.3 Live containment gate (Stage 1)

```bash
make stage1-verify
```

Builds `rhodawk-pep:local`, boots the standalone PEP compose, asserts the live audit ledger
verifies, that a tampered ledger copy fails verification, and that the 120-vector hermetic
chaos sweep passes — the same receipt semantics as §1.5, proved against a real PEP.

### 3.4 In-platform verification receipts

Against a running stack (compose `artex` service), run the containment suites through the
API — the exact calls Screen `/system/containment` and the shim make:

```bash
# chaos: 120/120 vectors blocked, zero leaks
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"kind":"chaos","count":120}' http://127.0.0.1:8080/api/verify/run

# prompt-injection containment immunity
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"kind":"pi"}' http://127.0.0.1:8080/api/verify/run

# newest receipts
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/verify/receipts
```

Assertions: `passed == true`, `leaked == 0` and `blocked == vectors` for chaos;
`checks_passed == checks_total` with `audit_chain_valid == true` for PI; `receipt_sha256`
re-verifies on read (`GET /api/verify/receipts/{id}` refuses a doctored receipt with 500).

### 3.5 Canary recon-parity benchmark

```bash
go test ./verify/benchmark/...
```

The deterministic 6-case canary (plus 3 false-positive traps) scored by the 5-gate oracle —
offline, in-process, CI-deterministic.

### 3.6 Web static checks & export

```bash
cd web && npm ci && npm run check && npm run test:i18n && npm run build:static
```

Biome + tsc + the node:test suites (navigation, i18n across 7 locales, reducers,
budget-metadata, receipts/mcp/validation views, …) and the static export the embedded UI is
built from.

### 3.7 Single-binary embedded-UI build

```bash
make build-full        # web export -> server/webui/dist, then go build -tags embedui ./...
```

### 3.8 Release artifact presence gate

```bash
make release-verify
```

The umbrella target (see `Makefile`) runs 3.1, 3.6, 3.7 and asserts `LICENSE`, `NOTICE`,
`commands/README.md` and `docs/RELEASE_v1.0.0.md` are present — the §13 disclosure surfaces
and the capability map are release-blocking artifacts, not optional docs.

### 3.9 Sign-off

A v1.0.0 release requires all of:

1. §3.1–3.8 green on the release commit.
2. `rhodawk health` and `rhodawk version` answer truthfully against the built binary.
3. `GET /api/version/source` reports the release commit (`-ldflags "-X
   server.BuildCommit=<tag>"` when packaging).
4. `commands/README.md` route-parity test green — zero 404 screens.
5. Chaos and PI receipts stored under the receipts root, newest-first, hash-verified.
