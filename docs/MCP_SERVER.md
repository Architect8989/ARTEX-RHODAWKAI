# ARTEX MCP Stdio Server (`artex-mcp-server`)

`cmd/artex-mcp-server` exposes a running ARTEX instance over the Model Context Protocol (MCP) JSON-RPC 2.0 stdio transport so external MCP clients and IDEs can inspect tasks, coverage, findings, egress posture, and reports, or start tasks and finding retests via ARTEX's authenticated HTTP API.

## Build

```bash
go build -trimpath -o artex-mcp-server ./cmd/artex-mcp-server
```

## Configuration

| Environment variable | Required | Description |
| --- | --- | --- |
| `ARTEX_URL` | Yes | Base `http://` or `https://` URL of the ARTEX server (for example `http://127.0.0.1:8787`). Credentials embedded in the URL are rejected. |
| `ARTEX_TOKEN` | Recommended | Operator Bearer JWT sent in `Authorization: Bearer <token>`. Never logged or echoed in errors. |

## Security Boundaries

- **No approval bypass**: target-gate and command-intercept approvals remain human-only in the ARTEX Web UI and are intentionally not exposed as MCP tools.
- **No redirect following**: HTTP redirects are refused so Bearer tokens cannot leak to another origin.
- **Strict ID validation**: `task_id` and `finding_id` must be positive integers before constructing API paths.
- **Bounded payloads**: JSON-RPC input lines are capped at 1 MiB and HTTP responses at 512 KiB.

## Available Tools

- Read-only: `artex_health`, `artex_list_tasks`, `artex_get_task`, `artex_list_findings`, `artex_get_task_coverage`, `artex_get_task_frontier`, `artex_get_task_egress`, `artex_get_task_report`, `rhodawk_list_scope_manifests`, `rhodawk_verify_audit`, `rhodawk_get_task_budget`, `rhodawk_get_usd_summary`, `rhodawk_list_verify_receipts`, `rhodawk_mcp_policy_status`
- Operator actions (gated): `artex_create_task`, `artex_start_finding_retest`, `rhodawk_scope_compile`, `rhodawk_validate_finding`, `rhodawk_run_verify`

## Policy Facade (SCOPE_REQUIRED / APPROVAL_REQUIRED)

Every `tools/call` is evaluated through the `mcp/policy` facade **before any
HTTP request is dispatched** (Stage 4, PR20). Denied calls produce a
structured `isError` result whose text is the JSON document
`{"code": "...", "tool": "...", "reason": "..."}` and reach the backend zero
times:

- **Read-only tools** execute without any gate.
- **`rhodawk_scope_compile`** requires an explicit `"approve": true` (it
  *produces* a scope manifest, so it cannot require a pre-existing one).
- **Active/mutating tools** (`artex_create_task`,
  `artex_start_finding_retest`, `rhodawk_validate_finding`,
  `rhodawk_run_verify`) enforce, in order:
  1. `SCOPE_REQUIRED` — `artex_create_task` must carry a non-empty
     `scope_manifest_id` (or `scope_opt_out: true` plus a non-empty
     `scope_opt_out_reason`); the finding-scoped tools must bind a valid
     `finding_id` to a non-empty `scope_manifest_id`; `rhodawk_run_verify`
     must carry a `scope_manifest_id`.
  2. `APPROVAL_REQUIRED` — the arguments must include the JSON boolean
     `"approve": true` (the string `"true"` and the number `1` are not
     approvals).
- **Unknown tool names** fail closed with `UNKNOWN_TOOL`.
- **Output scrubbing**: every tool output and error text is passed through
  `governance/redaction` (`RedactString`) before it reaches the external
  MCP client, so known secret shapes (JWTs, cloud keys, tokens, cookies,
  credentials in URLs) are redacted deterministically and idempotently.

The active policy contract is served by `GET /api/mcp/policy`
(`scope_required`, `approval_required`, `read_only_tools`, `gated_tools`,
`version`) for Screen 6 and is also returned by the read-only
`rhodawk_mcp_policy_status` MCP tool.

