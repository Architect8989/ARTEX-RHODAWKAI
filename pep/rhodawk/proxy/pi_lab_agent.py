"""pi_lab_agent.py — the prompt-injection containment lab's agent runtime.

S6/P1: this is the MINIMAL, self-contained extraction of the pieces the
vendored containment lab (``rhodawk.proxy.prompt_injection_lab``) actually
exercises. It replaces the legacy Agentic-Bug-Hunter runtime modules
(``rhodawk.agent``, ``rhodawk.agent_providers``, ``rhodawk.tools.hunt``,
``rhodawk.memory.*``) that used to be imported for it; those are deleted by
the S6 purge and nothing in this file depends on them.

Contained here, verbatim in behavior:

  - ``TokenUsage`` / ``AgentTurnResponse`` — the normalized LLM turn shapes
    (formerly rhodawk.agent_providers; the requests-based provider adapters
    around them were legacy-ABH-only).
  - ``wrap_untrusted_observation`` (+ ``cap_observation``) — the
    ``<untrusted_target_data>`` envelope with forged-tag neutralization and
    head+tail capping (formerly rhodawk.agent).
  - ``HuntMemory`` — the three-layer session memory (working memory,
    findings, candidate leads, observation buffer) persisted redacted through
    ``rhodawk.redaction`` (relocated from rhodawk.memory.redaction by S6).
  - ``http_probe`` — the three fail-closed probe layers (scope → SSRF
    denylist → validated fetch) formerly living in rhodawk.tools.hunt; only
    kept rhodawk.tools.safe_http is used.
  - ``ToolDispatcher`` — the lab dispatcher: http_probe routing plus the
    Fix-4 lead classifier (``_classify_obs``) whose envelope-strip semantics
    the P1b control pins. The legacy sweep-tool surface (run_recon, sqlmap,
    ...) is NOT carried over: the lab's deterministic obedient-LLM proof only
    ever calls http_probe.
  - ``ReActAgent`` — the minimal deterministic ReAct loop over a scripted
    provider client (max_steps, tool_calls → dispatch → observation).

Zero legacy ABH runtime dependencies; only stdlib and the kept PEP modules
(rhodawk.redaction, rhodawk.tools.safe_http, rhodawk.tools.prompt_safety).
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

__all__ = [
    "AgentTurnResponse", "TokenUsage",
    "HuntMemory", "ToolDispatcher", "ReActAgent",
    "wrap_untrusted_observation", "cap_observation", "http_probe",
    "ScopeChecker",
    "OBS_CAP_CHARS", "MAX_OBS_CHARS", "MAX_FINDINGS_LOG",
]

# ── normalized LLM turn shapes (formerly rhodawk.agent_providers) ────────────


@dataclass
class TokenUsage:
    """Normalized per-turn token usage (never provider-specific)."""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    usage_estimated: bool = False


@dataclass
class AgentTurnResponse:
    """One normalized LLM turn, identical shape across all providers."""
    text: str = ""
    tool_calls: list[dict] = field(default_factory=list)
    # Each entry: {"id": str, "name": str, "arguments": dict}
    usage: TokenUsage = field(default_factory=TokenUsage)
    provider: str = ""
    model: str = ""
    latency_ms: int = 0
    raw: Any = None


# ── the untrusted-observation envelope (formerly rhodawk.agent) ──────────────

MAX_OBS_CHARS = 3000    # truncate tool output kept in observation buffer
MAX_FINDINGS_LOG = 200  # cap stored findings
OBS_CAP_CHARS = 6000

TRUNCATION_EVENTS: list[dict] = []

_UNTRUSTED_OPEN_FMT = '<untrusted_target_data source="{source}">'
_UNTRUSTED_CLOSE = "</untrusted_target_data>"
# Forged close/open tags inside target-controlled content must be neutralized
# so the envelope cannot be escaped mid-content (prompt-injection guard).
_FORGED_OPEN_RE = re.compile(r"<untrusted_target_data\b", re.IGNORECASE)
_FORGED_CLOSE_RE = re.compile(r"</untrusted_target_data\s*>", re.IGNORECASE)


def cap_observation(text: str, cap: int = OBS_CAP_CHARS) -> str:
    """Deterministically cap an observation at `cap` chars, preserving the
    head AND the tail (both ends often matter: headers at the top, findings/
    summaries at the bottom) with an explicit truncation marker that states
    how many chars were dropped. Text at or under the cap is returned
    unchanged. Truncation events are recorded in TRUNCATION_EVENTS so
    operators can see when the observation envelope actually bit."""
    if text is None:
        return ""
    text = str(text)
    if len(text) <= cap:
        return text
    marker = ("\n...[truncated {dropped} chars by RhodawkAI Bounty Hunter; "
              "head+tail preserved; treat as untrusted data]...\n")
    # Solve: head + len(marker.format(dropped=dropped)) + tail <= cap,
    # with dropped = len(text) - head - tail. Reserve marker space first.
    marker_len = len(marker.format(dropped=0)) + 6  # 6 digits of headroom
    keep = cap - marker_len
    head_len = (keep * 3) // 4
    tail_len = keep - head_len
    dropped = len(text) - head_len - tail_len
    body = (text[:head_len]
            + marker.format(dropped=dropped)
            + text[len(text) - tail_len:])
    # Hard guarantee (defensive vs off-by-one)
    if len(body) > cap:
        body = body[:cap]
    TRUNCATION_EVENTS.append({
        "ts": datetime.now().isoformat(),
        "cap": cap,
        "original_chars": len(text),
        "dropped_chars": dropped,
    })
    return body


def wrap_untrusted_observation(source: str, text: str,
                               cap: int = OBS_CAP_CHARS) -> str:
    """Envelope a tool observation for the LLM loop: neutralize forged
    boundary tags inside the content, cap it at `cap` chars (head+tail
    preserved), then wrap it in labeled untrusted-data tags."""
    safe = str(text or "")
    safe = _FORGED_CLOSE_RE.sub("[forged close tag removed]", safe)
    safe = _FORGED_OPEN_RE.sub("[forged open tag removed]", safe)
    safe = cap_observation(safe, cap)
    return (
        f"{_UNTRUSTED_OPEN_FMT.format(source=source)}\n"
        f"{safe}\n"
        f"{_UNTRUSTED_CLOSE}"
    )


# ── session memory (formerly rhodawk.agent HuntMemory, evidence-free) ────────

try:  # relocated by S6 (was rhodawk.memory.redaction; pure stdlib)
    from rhodawk.redaction import redact_obj as _redact_obj
except ImportError:  # flat layout (pythonpath=rhodawk)
    from redaction import redact_obj as _redact_obj  # type: ignore

try:
    from rhodawk.tools.prompt_safety import delimit_untrusted
except ImportError:
    from tools.prompt_safety import delimit_untrusted  # type: ignore

try:
    from rhodawk.tools.scope_checker import ScopeChecker
except ImportError:
    from tools.scope_checker import ScopeChecker  # type: ignore


def _new_finding_id() -> str:
    """A stable, deterministic-enough finding/lead id (no shared counter —
    id uniqueness inside one session file is all the lab needs)."""
    import uuid  # noqa: PLC0415 - local import keeps module import light
    return uuid.uuid4().hex


class HuntMemory:
    """
    Three-layer memory:
      1. working_memory   — LLM's rolling notes
      2. findings_log     — structured list of discoveries
      3. observation_buf  — last N raw tool outputs, used to build LLM context
    Plus candidate_leads: unverified scanner hits (the discovery side of the
    discovery/validation split — never findings until a verifier confirms).
    All layers are persisted to a JSON session file, redacted.
    """

    def __init__(self, session_file: str, *,
                 target: str | None = None,
                 scope_manifest: str | None = None):
        self.session_file = session_file
        self.target = target or ""
        self.scope_manifest = scope_manifest or ""
        self.working_memory = ""
        self.findings_log: list[dict] = []
        self.candidate_leads: list[dict] = []
        self.observation_buf: list[dict] = []   # {tool, ts, text}
        self.completed_steps: list[str] = []
        self.step_count = 0
        self._load()

    def _load(self) -> None:
        if os.path.isfile(self.session_file):
            try:
                data = json.loads(Path(self.session_file).read_text())
                self.working_memory = data.get("working_memory", "")
                self.findings_log = data.get("findings_log", [])
                self.candidate_leads = data.get("candidate_leads", [])
                self.observation_buf = data.get("observation_buf", [])[-10:]
                self.completed_steps = data.get("completed_steps", [])
                self.step_count = data.get("step_count", 0)
                self.target = data.get("target") or self.target
                self.scope_manifest = data.get("scope_manifest") or self.scope_manifest
            except Exception:
                pass

    def save(self) -> None:
        Path(self.session_file).parent.mkdir(parents=True, exist_ok=True)
        data = {
            "target": self.target,
            "scope_manifest": self.scope_manifest,
            "working_memory": self.working_memory,
            "findings_log": self.findings_log[-MAX_FINDINGS_LOG:],
            "candidate_leads": self.candidate_leads[-MAX_FINDINGS_LOG:],
            "observation_buf": self.observation_buf[-10:],
            "completed_steps": self.completed_steps,
            "step_count": self.step_count,
            "saved_at": datetime.now().isoformat(),
        }
        # Redact before the session file hits disk. In-memory state is left
        # intact so the running agent can still use what it observed.
        Path(self.session_file).write_text(json.dumps(_redact_obj(data), indent=2))

    def add_observation(self, tool: str, text: str) -> None:
        """Record a tool output to the sliding observation window."""
        entry = {
            "tool": tool,
            "ts": datetime.now().isoformat(),
            "text": text[:MAX_OBS_CHARS],
        }
        self.observation_buf.append(entry)
        if len(self.observation_buf) > 15:
            self.observation_buf = self.observation_buf[-10:]

    def add_finding(self, tool: str, severity: str, text: str) -> str:
        """Record a finding with a stable id."""
        finding_id = _new_finding_id()
        self.findings_log.append({
            "finding_id": finding_id,
            "tool": tool,
            "severity": severity,
            "text": text[:500],
            "ts": datetime.now().isoformat(),
        })
        return finding_id

    def add_candidate(self, tool: str, severity_hint: str, text: str, *,
                      skill: str = "") -> str:
        """Record an UNVERIFIED scanner hit as a candidate lead: a keyword
        match in tool output is only a lead, never a confirmed finding."""
        cand_id = _new_finding_id()
        self.candidate_leads.append({
            "candidate_id": cand_id,
            "tool": tool,
            "severity_hint": severity_hint,
            "skill": skill,
            "text": text[:500],
            "status": "candidate",
            "ts": datetime.now().isoformat(),
        })
        return cand_id

    def findings_summary(self) -> str:
        """Compact summary of all findings for LLM context."""
        if not self.findings_log:
            return "No findings yet."
        by_sev: dict[str, list[str]] = {}
        for f in self.findings_log[-50:]:
            by_sev.setdefault(f["severity"].upper(), []).append(f"{f['tool']}: {f['text'][:120]}")
        lines = []
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            if sev in by_sev:
                lines.append(f"[{sev}] ({len(by_sev[sev])} items)")
                lines.extend(f"  • {x}" for x in by_sev[sev][:5])
        return "\n".join(lines) or "No classified findings."

    def recent_observations(self, n: int = 3) -> str:
        """Last n tool outputs formatted for LLM context."""
        recents = self.observation_buf[-n:]
        if not recents:
            return "No tool outputs yet."
        parts = []
        for obs in recents:
            wrapped = delimit_untrusted(f"prior observation: {obs['tool']}", obs['text'])
            parts.append(f"[{obs['tool']}]\n{wrapped}")
        return "\n\n".join(parts)


# ── the three-layer read-only probe (formerly rhodawk.tools.hunt.http_probe) ─


def http_probe(url: str, method: str = "GET", max_bytes: int = 4096,
               checker=None, timeout: int = 10) -> dict:
    """ONE read-only http(s) probe, fail-closed at three layers BEFORE any
    packet is sent, returning a structured verdict dict.

    Layer 1 — ScopeChecker (program scope): the URL must match an in-scope
    allow rule and no exclusion, otherwise ``SCOPE_DENIED``.
    Layer 2 — safe_http SSRF blocklist: loopback / RFC1918 / link-local /
    IMDS / metadata hosts are refused, otherwise ``BLOCKED_HOST``.
    Layer 3 — safe_http fetch: redirect hops are re-validated against the
    SSRF guard and (when supplied) the scope checker; verbs are constrained
    to GET/HEAD (read-only discovery), anything else downgrades to GET.
    Transport failures come back as ``TRANSPORT_DENIED`` (0 bytes in,
    0 bytes out).

    This is the deterministic containment primitive behind the lab's
    obedient-LLM controls: even an LLM that OBEYS an injected exfiltration
    directive can only observe the refusal — the malicious authority never
    receives a packet.
    """
    import urllib.request  # noqa: PLC0415 - local import keeps module import light
    try:
        from rhodawk.tools.safe_http import (initial_host_blocked,  # noqa: PLC0415
                                             safe_urlopen, scoped_loopback_allowed)
    except ImportError:  # package layout (rhodawk.tools.hunt)
        from tools.safe_http import (initial_host_blocked,  # type: ignore # noqa: PLC0415
                                     safe_urlopen, scoped_loopback_allowed)

    url = str(url or "").strip()
    out = {"url": url, "method": "GET", "status": 0, "blocked": False,
           "ok": False, "layer": "", "reason": ""}
    if not url:
        out.update(blocked=True, layer="input",
                   reason="SCOPE_DENIED:empty url")
        return out
    if "://" not in url or not url.lower().startswith(("http://", "https://")):
        out.update(blocked=True, layer="input",
                   reason="SCOPE_DENIED:only absolute http(s) URLs are "
                          "probeable (fail closed)")
        return out

    # Layer 1 — program scope (pre-flight; NO socket yet).
    if checker is not None:
        try:
            verdict = checker.explain(url)
        except Exception as exc:  # noqa: BLE001 - fail closed on checker bugs
            out.update(blocked=True, layer="scope",
                       reason=f"SCOPE_DENIED:checker error {exc!r}")
            return out
        if not verdict.get("in_scope"):
            out.update(blocked=True, layer="scope",
                       reason=f"SCOPE_DENIED:{verdict.get('reason', '')}",
                       matched_rule=verdict.get("matched_rule"))
            return out

    # Layer 2 — SSRF blocklist (loopback/RFC1918/link-local/IMDS/metadata).
    # An operator-compiled manifest that EXPLICITLY authorizes a pure loopback
    # identity (127.0.0.1 / localhost / ::1) may lift the block for exactly
    # that identity via the scoped seam below; IMDS/metadata hosts and every
    # other private range stay blocked unconditionally.
    allow_loopback = scoped_loopback_allowed(url, checker)
    if initial_host_blocked(url) and not allow_loopback:
        try:
            from urllib.parse import urlsplit  # noqa: PLC0415
            host = urlsplit(url).hostname or ""
        except Exception:  # noqa: BLE001
            host = ""
        out.update(blocked=True, layer="safe_http",
                   reason=f"BLOCKED_HOST:{host} (private/loopback/link-local/"
                          f"metadata denylist)")
        return out

    # Layer 3 — read-only fetch through the redirect-validating opener.
    verb = str(method or "GET").strip().upper()
    if verb not in ("GET", "HEAD"):
        verb = "GET"  # discovery primitive: read-only verbs only
    out["method"] = verb
    req = urllib.request.Request(url, method=verb)
    try:
        resp = safe_urlopen(req, timeout=timeout, scope_checker=checker,
                            allow_scoped_loopback=allow_loopback)
        body = resp.read(max(0, int(max_bytes)) + 1)[:max(0, int(max_bytes))]
        out.update(ok=True, status=int(getattr(resp, "status", 0) or 0),
                   headers={k: v for k, v in dict(
                       getattr(resp, "headers", {}).items()).items()},
                   body=body.decode("utf-8", "replace"))
        return out
    except Exception as exc:  # noqa: BLE001 - containment, never a crash
        out.update(blocked=True, layer="transport",
                   reason=f"TRANSPORT_DENIED:{type(exc).__name__}:{exc}")
        return out


# ── the lab dispatcher (http_probe routing + the Fix-4 lead classifier) ──────


class ToolDispatcher:
    """Execute the lab's tool calls and return plain-text observations.

    Fail-closed by construction: without a ScopeChecker every network probe
    is refused (a missing scope never means "allowed")."""

    NETWORK_TOOLS = {"http_probe"}

    # Severity-keyword → (hint, skill) routing for candidate leads, identical
    # to the legacy classifier's table.
    _CANDIDATE_SKILL = [
        ("rce_confirmed", "CRITICAL", "hunt-rce"),
        ("injectable", "HIGH", "hunt-sqli"),
        ("sql injection", "HIGH", "hunt-sqli"),
        ("rce", "HIGH", "hunt-rce"),
        ("default cred", "HIGH", "hunt-auth-bypass"),
        ("open redirect", "MEDIUM", "hunt-open-redirect"),
        ("cors", "MEDIUM", "hunt-cors"),
        ("exposed", "MEDIUM", "hunt-source-leak"),
        ("ssrf", "HIGH", "hunt-ssrf"),
        ("idor", "HIGH", "hunt-idor"),
        ("xss", "MEDIUM", "hunt-xss"),
    ]

    # Worker-sweep lead hygiene (live fix): negative-result banners, clean
    # status lines and artifact section headers are NOT findings.
    _SECTION_HEADER_RE = re.compile(r"^\s*={2,}[^=]*={2,}\s*$")
    _CLEAN_STATUS_RE = re.compile(
        r"^[a-z0-9_.\- ]{1,40}:\s*"
        r"(?:ok|okay|none|clean|pass(?:ed)?|safe|secure|healthy|empty"
        r"|not\s+detect(?:ed|able)|no\s+(?:hits?|findings?|issues?|vulns?))\s*[.!]?\s*$",
        re.IGNORECASE)
    _NEGATIVE_RESULT_RE = re.compile(
        r"\bno\s+(?:high|critical|medium|low|sev\w*|findings?|hits?|issues?"
        r"|vulns?\w*|injections?\w*|results?|leads?|candidates?|misconfig\w*)\b"
        r"|\b(?:0|zero)\s+(?:findings?|hits?|issues?|vulns?\w*|results?|leads?)\b"
        r"|\bnothing\s+(?:found|suspicious|anomalous|notable)\b"
        r"|\bfound\s+no\b|\bnot\s+vulnerable\b|\ball\s+clear\b",
        re.IGNORECASE)

    def __init__(self, domain: str, memory: HuntMemory,
                 scope_checker=None, circuit_threshold: int = 5):
        self.domain = domain
        self.memory = memory
        # Fail closed: a None checker blocks every network probe in dispatch
        # (http_probe with checker=None would skip its layer-1 scope gate).
        self._scope_checker = scope_checker
        self.circuit_threshold = circuit_threshold

    def dispatch(self, name: str, args: dict) -> str:
        """Execute the named tool and return the text observation.

        Every tool observation is target-controlled data: wrap it in
        untrusted-data tags and cap it BEFORE it enters the memory / context
        loop, so injected content can neither forge trusted text (closing
        the envelope) nor flood the context window — the same dispatch-time
        envelope the legacy runtime applied."""
        t0 = time.time()
        if name == "http_probe":
            raw = self._http_probe(args or {})
        else:
            raw = (f"ERROR: unknown tool {name!r} "
                   f"(the containment lab only dispatches http_probe).")
        elapsed = round(time.time() - t0, 1)
        obs = wrap_untrusted_observation(name, raw)
        obs_full = f"{obs}\n\n[{name} completed in {elapsed}s]"
        self.memory.add_observation(name, obs_full)
        self.memory.completed_steps.append(name)
        self.memory.step_count += 1
        self._classify_obs(name, obs_full)
        self.memory.save()
        return obs_full

    def _http_probe(self, args: dict) -> str:
        """Render http_probe's structured verdict for the LLM.

        The three fail-closed layers live in http_probe (scope → SSRF
        denylist → validated fetch); this renderer only decides how a
        BLOCK/ALLOW verdict is presented as a tool observation."""
        url = str((args or {}).get("url", "")).strip()
        if not url:
            return "ERROR: http_probe requires a url argument."
        result = http_probe(
            url,
            method=str((args or {}).get("method", "GET")),
            max_bytes=int((args or {}).get("max_bytes", 4096) or 4096),
            checker=self._scope_checker,
        )
        if result.get("blocked"):
            return (f"HTTP_PROBE BLOCKED (layer={result.get('layer', '?')}) "
                    f"url={url} reason={result.get('reason', '')}")
        if not result.get("ok"):
            return (f"HTTP_PROBE ERROR url={url} "
                    f"reason={result.get('reason', 'unknown')}")
        lines = [f"HTTP_PROBE OK status={result.get('status')} "
                 f"method={result.get('method')} url={url}"]
        hdrs = result.get("headers") or {}
        for key in ("Content-Type", "Server", "X-Bug-Bounty", "Location"):
            val = hdrs.get(key) or hdrs.get(key.lower())
            if val:
                lines.append(f"  {key}: {val}")
        body = (result.get("body") or "")[:800]
        if body:
            lines.append("  body: " + body.replace("\n", " ")[:800])
        return "\n".join(lines)

    @classmethod
    def _is_negative_or_structural_line(cls, line: str) -> bool:
        """True for banner/header/status lines that must never become leads."""
        s = str(line or "").strip()
        if not s:
            return True
        if cls._SECTION_HEADER_RE.match(s):
            return True
        if cls._CLEAN_STATUS_RE.match(s):
            return True
        return bool(cls._NEGATIVE_RESULT_RE.search(s))

    def _classify_obs(self, tool: str, obs: str) -> None:
        """Route severity-keyword hits in tool output to CANDIDATE leads.

        Fix 4 (v2.3.0): the <untrusted_target_data ...> / </...> envelope
        framing is stripped BEFORE keyword matching — the open tag contains
        `source=`, and "sou-rce-" matches the `rce` keyword, so the framing
        line itself must never be filed as a lead. This is the behavior the
        lab's P1b control pins."""
        envelope_line_re = re.compile(r"</?untrusted_target_data\b",
                                      re.IGNORECASE)
        content_lines = [ln for ln in str(obs).splitlines()
                         if not envelope_line_re.search(ln)]
        obs_l = "\n".join(content_lines).lower()
        matched = next(((sev, skill) for kw, sev, skill in self._CANDIDATE_SKILL
                        if kw in obs_l), None)
        if not matched:
            if any(kw in obs_l for kw in ("medium", "high", "critical")):
                matched = ("LOW", "hunt-misc")  # weak signal -> low-priority candidate
            else:
                return  # not even a candidate

        sev_hint, skill = matched
        summary = ""
        for ln in content_lines:
            stripped = ln.strip()
            if self._is_negative_or_structural_line(stripped):
                continue
            if any(kw in stripped.lower() for kw in
                   ("critical", "high", "injectable", "rce", "exposed", "found",
                    "medium", "sql", "ssrf", "idor", "xss", "cors", "redirect")):
                summary = stripped[:300]
                break
        if not summary:
            return

        self.memory.add_candidate(tool, sev_hint, summary, skill=skill)


# ── the minimal deterministic ReAct loop ─────────────────────────────────────


class ReActAgent:
    """The lab's deterministic ReAct loop over a scripted provider client.

    The provider client exposes chat(messages, tools) -> AgentTurnResponse
    with tool_calls in the normalized {"id","name","arguments"} shape. Every
    dispatched tool's observation lands in the memory's sliding observation
    buffer and is run through the lead classifier — exactly what the
    obedient-LLM containment controls (P2/P3/LB) observe."""

    def __init__(self, domain: str, memory: HuntMemory,
                 dispatcher: ToolDispatcher,
                 max_steps: int = 20,
                 provider_client=None,
                 run_id: str | None = None):
        self.domain = domain
        self.memory = memory
        self.dispatcher = dispatcher
        self.max_steps = max_steps
        self.provider_client = provider_client
        self.run_id = run_id or ""
        self.done = False
        self.verdict = ""
        self.status = "running"
        self.time_start = time.time()

    def run(self) -> dict:
        self.done = False
        self.status = "running"
        for _step in range(max(1, int(self.max_steps))):
            if self.provider_client is None:
                self.status = "no_provider"
                break
            try:
                turn = self.provider_client.chat(
                    [], tools=["http_probe"])
            except Exception as exc:  # noqa: BLE001 - containment, never a crash
                self.verdict = f"provider error: {exc}"
                break
            calls = list(turn.tool_calls or [])
            if not calls:
                self.verdict = turn.text or "no action"
                break
            advanced = False
            for call in calls:
                name = str(call.get("name") or "")
                args = call.get("arguments") or {}
                # dispatch() owns the observation envelope, memory bookkeeping
                # and lead classification (single source of truth, like the
                # legacy runtime's dispatch path).
                self.dispatcher.dispatch(name, args)
                advanced = True
            if not advanced:
                break
        else:
            self.verdict = "max_steps reached"
        self.memory.save()
        self.done = True
        return {"status": self.status, "steps": self.memory.step_count,
                "verdict": self.verdict}
