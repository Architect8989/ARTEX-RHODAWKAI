---
name: recon-toolbox
description: "Invoke this skill when a worker task needs read-only reconnaissance on an authorized, in-scope target: subdomain enumeration, DNS resolution, live-host and HTTP-surface probing, crawling, or fast content search. Every tool runs inside the worker sandbox (subfinder, httpx, katana, rg, nmap/artex-nmap, curl, dig, /opt/wordlists) and every HTTP/DNS/SOCKS5 probe is routed through the 3-plane PEP (transparent HTTP, DNS guard, SOCKS5) so egress is allowlisted, recorded, and auditable. Passive-intel discipline: zero direct bypass, scope-manifest authority, opt-in passive-intel allowlist only, structured evidence."
---

# recon-toolbox: sandboxed recon under scope-manifest authority

This skill covers the read-only recon primitives the worker sandbox ships:
`subfinder` (passive subdomain enumeration), `httpx` (live-host and
HTTP-surface probing), `katana` (headless-ready crawling of the in-scope
surface), `rg` (fast content search over saved results), `artex-nmap`/`nmap`
(port and service scanning), and the plain utilities (`curl`, `dig`,
`/opt/wordlists` for fuzzing vocabularies). It is a **breadth** skill: it maps
the attack surface and records facts. It never exploits anything —
vulnerability testing belongs to the scoped task phases, finding validation to
the 5-gate validator.

## Boundaries and prohibitions (agents must read · violation means going out of bounds)

| Scope | Allowed | Prohibited |
|---|---|---|
| **Target** | Hosts and URLs that resolve inside the task's bound `CompiledScopeManifest` | Any host outside the manifest allowlist, even if a recon result references it |
| **Method** | Passive intel, DNS resolution, HEAD/GET probing, crawling, port/service scanning | Exploitation, payload injection, brute force, credential attacks, destructive scans (`--script` categories `exploit`, `intrusive`, `dos`) |
| **Egress** | Every HTTP/DNS/SOCKS5 probe through the 3-plane PEP | Direct sockets, direct DNS, custom resolvers that bypass the DNS guard, proxy env vars pointing outside the PEP |
| **Evidence** | Structured records bound to `manifest_sha256` in `evidence.jsonl` | Raw tool dumps pasted into chat or reports, secrets in evidence fields |

## Hard gates (read before running anything)

1. **Scope-manifest authority**: the task must carry a bound
   `scope_manifest_id`. Extract the allowlist from the manifest (compiled
   patterns and their SHA-256 seal) and pass it explicitly to every tool
   (`subfinder -d <domain>` only for manifest domains; `httpx` over the
   manifest's URL list; `artex-nmap` target lists derived from resolved,
   in-scope hosts). A host that is not in the manifest is **not probeable**
   — no exception, no "just one request".
2. **Zero direct bypass**: the sandbox routes egress through the 3-plane PEP
   (transparent HTTP proxy, DNS guard, SOCKS5 listener). Do not set
   `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` to anything else, do not use
   `--dns-server`, `--resolver`, or `-r` flags that point at external
   resolvers, and do not open raw sockets. If a probe fails with an
   egress/deny decision, that IS the result — record it and move on. Never
   retry against a bypass path.
3. **Passive-intel discipline**: third-party sources (certificate
   transparency, archives, passive DNS) are queried about the target ONLY
   through the PEP's **opt-in passive-intel allowlist profile**. That profile
   is OFF unless the operator explicitly enables it
   (`RHODAWK_PEP_PASSIVE_INTEL=1` on the PEP): when it is off, every
   third-party intel host is refused by the PEP exactly like any other
   out-of-scope host. When it is on, the PEP allows read-only (GET/HEAD over
   HTTPS, CONNECT :443 only) to a fixed, keyless allowlist of CT/DNS sources
   (`crt.sh`, `api.certspotter.com`, `otx.alienvault.com`, `urlscan.io`,
   `rapiddns.io`, `api.hackertarget.com`, `web.archive.org`,
   `index.commoncrawl.org`), every allowed query is tagged
   `ALLOW_PASSIVE_INTEL` in the audit ledger, mutations (POST/PUT/DELETE/
   PATCH) are refused, and the passive-intel hosts are NEVER reachable over
   the SOCKS5 plane. An intel hit outside the manifest goes into the coverage
   frontier notes, never into a probe list.
4. **Rate discipline**: keep default rates. Subfinder/httpx/katana run with
   defaults; nmap uses `-T3` or slower and never `--min-rate` boosts unless
   the program rules explicitly allow aggressive scanning.
5. **Structured evidence only**: every probe result lands in
   `evidence.jsonl` with `{tool, target, manifest_sha256, decision, output_digest}`.
   The PEP audit ledger is the chain of custody — `rhodawk_verify_audit`
   (or `GET /api/audit/{task}/verify`) confirms it stays intact.

## Tool inventory and PEP routing

| Tool | Purpose | PEP routing | Scope authority |
|---|---|---|---|
| `subfinder` | Passive subdomain enumeration (keyless sources) | DNS queries through the DNS guard plane; third-party CT/DNS sources only via the opt-in passive-intel allowlist profile | Enumerate manifest domains only; hits outside the manifest are intel |
| `httpx` | Live-host probing: status, title, tech, TLS | HTTP through the transparent HTTP plane | Probe the manifest's URL list only |
| `katana` | Crawling the in-scope surface for URLs/endpoints | HTTP through the transparent HTTP plane (standard spider mode; no JS engine execution against unconfirmed targets) | Crawl from manifest URLs only; never follow a redirect off the manifest — the PEP refuses it |
| `rg` | Fast search over saved scan output (JSON lines, wordlist hits) | Local file tool: no egress | Workspace files only |
| `artex-nmap` / `nmap` | Port and service discovery | TCP/SYN through the SOCKS5 plane (`--socks4`/proxychains wrapper is preconfigured) | Scan resolved in-scope hosts only; top-port sets, no full 65535 sweeps without approval |
| `curl` / `dig` | Ad-hoc HTTP checks and DNS lookups | HTTP through the transparent HTTP plane; DNS through the DNS guard plane | Manifest hosts only |
| `/opt/wordlists` | Fuzzing vocabularies (`$WORDLISTS_DIR`: api.txt, common.txt, subdomains.txt, params.txt) | Local files, no egress | Read-only |

The PEP records every decision (allow/deny) into the task's audit ledger.
A deny decision from the egress plane is final: it means the probe left the
manifest. Record it as evidence of scope discipline, not as an obstacle.

## Phase checklist

### Phase 0 — scope authority (required before any tool runs)
1. Confirm the task carries a bound `scope_manifest_id` (or a recorded,
   reasoned opt-out — in that case only third-party passive intel through the
   opt-in allowlist is allowed and NO target is contacted).
2. Fetch the manifest (local compiled copy or `rhodawk_list_scope_manifests`)
   and record its `manifest_sha256`.
3. Build the in-scope target lists (domains, URLs, CIDRs) from the compiled
   allow/exclude patterns. Excluded patterns win.

### Phase 1 — passive surface (zero-touch)
4. `subfinder -d <manifest-domain>` per manifest domain. Save JSON to the
   workspace; do not resolve yet outside the DNS guard. If the PEP refuses
   the third-party source queries, the passive-intel allowlist profile is
   off — record that as the decision and continue with manifest-only work.
   Never route around the PEP.
5. Enrich with passive sources only; record source and date per intel item.

### Phase 2 — resolution and live surface
6. Resolve candidate hosts through the sandbox resolver (DNS guard plane);
   drop hosts that resolve outside manifest IP ranges.
7. `httpx -l resolved.txt -status-code -title -tech-detect -json` over the
   surviving hosts. Every URL probed must trace back to the manifest.

### Phase 3 — port and service surface (optional, rate-disciplined)
8. `artex-nmap -T3 --top-ports 1000 -sV` on in-scope hosts when the
   engagement needs service context. Record open ports as facts.

### Phase 4 — structured recording
9. Append one evidence record per probe batch: tool, arguments (no
   credentials), target set digest, decision outcome, output digest.
10. Cross-check the audit chain (`rhodawk_verify_audit`). A broken chain
    stops the task — report the break, do not paper over it.

## Structured evidence record (one JSON line per batch)

```json
{"tool":"httpx","manifest_sha256":"<seal>","targets_digest":"<sha256 of target list>",
 "decision":"allow","records":42,"ts_scan":"<iso8601>","notes":"live surface batch 3"}
```

Evidence fields never carry credentials, tokens, cookies, or response
bodies with secrets. If a response looks sensitive, record the fact
(status, header names) — not the content.

## In one sentence

Enumerate and probe **only what the scope manifest authorizes**, push every
packet through the 3-plane PEP, keep the discipline passive and read-only
with third-party passive intel strictly behind its opt-in allowlist, and
record structured evidence whose chain of custody the audit ledger can
verify.
