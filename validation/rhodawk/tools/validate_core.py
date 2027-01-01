#!/usr/bin/env python3
# Incorporated under MIT; this combined work is licensed AGPL-3.0.
# Vendored from Rhodawk-AI/rhodawk-bounty-hunter @ ecae7a1 (rhodawk/tools/validate_core.py).

"""Programmatic (non-tty) validation core — the hard gate between a candidate
finding and a report.

`tools/validate.py` is the interactive, human-driven validator. This module is
its callable twin: it runs the deterministic verifier for a finding's class,
then enforces the triage rules from `skills/triage-validation/SKILL.md` as code
(never-submit list, kill-signal table, chain-required table, the Q8 identity
check), and only stamps `validated_finding` when a verifier oracle actually
fired AND a reproducible evidence record was linked.

Nothing here prompts or reads stdin, so the swarm coordinator, the report gate,
and CI can all call it. The two states match the schema (`memory/schemas.py`):
`validated_finding` (confirmed + evidence) or `scanner_hit` (everything else).
"""
from __future__ import annotations

import os
from datetime import datetime

from rhodawk.tools.verifiers import verify_finding, normalize_class

# ---------------------------------------------------------------------------
# NEVER-SUBMIT / kill-signal predicates (skills/triage-validation/SKILL.md)
# Each predicate returns a kill reason string, or None if it does not fire.
# They operate purely on fields the caller supplies on the finding dict, so a
# finding that lacks the field is simply not killed by that rule.
# ---------------------------------------------------------------------------

def _kill_cors_no_creds(f: dict, canon: str) -> str | None:
    if canon != "cors" and "cors" not in str(f.get("vuln_class", "")).lower():
        return None
    # CORS wildcard/reflection is informational without credentialed exfil.
    if f.get("acao") in ("*", None) and not f.get("acac"):
        return "CORS without Access-Control-Allow-Credentials:true — no credentialed exfil"
    if not f.get("pii_exfiltrated"):
        return "CORS reflection without proof of PII exfiltration"
    return None


def _kill_nuclei_info(f: dict, canon: str) -> str | None:
    sev = str(f.get("nuclei_severity") or "").lower()
    if sev == "info":
        return "nuclei info-severity match — version detection, not exploitation"
    return None


def _kill_ssrf_dns_only(f: dict, canon: str) -> str | None:
    if canon != "ssrf":
        return None
    proto = str(f.get("oob_protocol") or "").lower()
    if proto == "dns" and not f.get("internal_data"):
        return "SSRF DNS callback only — no internal service data returned"
    return None


_KILL_SIGNALS = [_kill_cors_no_creds, _kill_nuclei_info, _kill_ssrf_dns_only]

# ---------------------------------------------------------------------------
# CHAIN-REQUIRED table — these classes are only valid once a chain is proven.
# The caller signals a proven chain with finding["chain_proven"] = True (plus
# optional finding["chain"] describing it).
# ---------------------------------------------------------------------------
_CHAIN_REQUIRED = {
    "open-redirect": "OAuth redirect_uri -> auth-code/token theft (ATO)",
    "cors": "credentialed request that exfiltrates user PII",
    "csrf": "sensitive action (funds transfer, email/password change, delete)",
    "host-header": "password-reset email that uses the injected host",
    "self-xss": "CSRF that triggers it on a victim",
    "subdomain-takeover": "OAuth redirect_uri or cookie scope on the taken-over host",
    "graphql-introspection": "auth-bypass mutation or IDOR reachable via the schema",
}

# ---------------------------------------------------------------------------
# Q8 IDENTITY CHECK — auth-class findings must prove cross-identity access.
# The idor / auth-bypass verifiers enforce this with live requests; this is the
# static backstop for callers that route an auth finding without the fields a
# verifier needs.
# ---------------------------------------------------------------------------
_AUTH_CLASSES = {"idor", "auth-bypass", "ato"}


def _identity_satisfied(f: dict, canon: str) -> tuple[bool, str | None]:
    if canon not in _AUTH_CLASSES:
        return True, None
    if canon == "idor":
        ok = bool((f.get("attacker_headers") or f.get("identity_a")) and f.get("victim_marker"))
        return ok, None if ok else "idor needs a second identity + victim marker (Q8)"
    if canon == "auth-bypass":
        ok = bool(f.get("success_marker"))
        return ok, None if ok else "auth-bypass needs an authorized-only success marker (Q8)"
    return True, None


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def verify_finding_programmatic(
    finding: dict,
    *,
    scope_checker=None,
    allow_localhost_testing: bool = False,
    session_dir: str | None = None,
    memory_dir: str | None = None,
    write_dir: str | None = None,
    log_research: bool = True,  # no-op in the vendored ARTEX image
) -> dict:
    """Run the full programmatic gate for one finding.

    Returns a validation.json-shaped dict. `status` is `validated_finding` only
    when (a) no kill signal fired, (b) any required chain is proven, (c) the Q8
    identity check holds for auth classes, (d) the deterministic verifier
    confirmed the bug, and (e) a reproducible evidence record was linked.
    The verdict additionally records ``scope_enforced`` (whether a scope
    checker gated the verifier run); ``is_report_ready`` requires it, so an
    unscoped run can confirm a bug but never mark it report-ready.
    """
    raw_class = finding.get("vuln_class") or finding.get("vuln_type") or ""
    canon = normalize_class(raw_class)
    rejection_reasons: list[str] = []
    gate_verdict = "pass"

    # Gate A — never-submit / kill-signal table (static, pre-verify) ----------
    for pred in _KILL_SIGNALS:
        reason = pred(finding, canon)
        if reason:
            rejection_reasons.append(reason)
            gate_verdict = "kill"

    # Gate B — chain-required table -------------------------------------------
    chain_need = _CHAIN_REQUIRED.get(canon)
    if chain_need and not finding.get("chain_proven"):
        rejection_reasons.append(f"chain required but not proven: {chain_need}")
        if gate_verdict != "kill":
            gate_verdict = "downgrade"

    # Gate C — Q8 identity check for auth classes -----------------------------
    id_ok, id_reason = _identity_satisfied(finding, canon)
    if not id_ok:
        rejection_reasons.append(id_reason)
        gate_verdict = "kill"

    # Gate D — deterministic verifier --------------------------------------
    # A hard kill (never-submit / identity) short-circuits; a chain-required
    # downgrade does NOT — we still run the oracle so the technical confirmation
    # is recorded, then hold the report back until the chain is proven.
    verifier = None
    chain_block = bool(chain_need and not finding.get("chain_proven"))
    if gate_verdict == "kill":
        verifier_dict = {
            "confirmed": False, "skipped": True,
            "vuln_class": canon or str(raw_class),
            "oracle": "verifier skipped — triage kill-signal fired",
            "evidence": "", "trace": [], "error": None,
        }
    else:
        verifier = verify_finding(finding, scope_checker=scope_checker,
                                  allow_localhost_testing=allow_localhost_testing)
        verifier_dict = verifier.to_dict()
        if verifier.skipped:
            rejection_reasons.append(f"verifier could not confirm: {verifier.oracle}")
        elif not verifier.confirmed:
            rejection_reasons.append(f"verifier rejected: {verifier.oracle}")

    technically_confirmed = bool(verifier and verifier.confirmed)
    # "confirmed" for reporting = oracle fired AND no outstanding chain requirement.
    confirmed = technically_confirmed and not chain_block

    # Gate E — link reproducible evidence -------------------------------------
    finding_id = None
    evidence_id = None
    evidence_linked = False
    if session_dir and (technically_confirmed or finding.get("always_capture")):
        try:
            from rhodawk.memory.evidence import EvidenceStore, new_finding_id

            store = EvidenceStore(session_dir)
            finding_id = new_finding_id()
            first = verifier.trace[0] if (verifier and verifier.trace) else None
            extra = {"verifier": verifier_dict}
            traffic = finding.get("traffic_bindings") or []
            if traffic:
                # Metadata-only references to the finding's bound traffic rows
                # (ids/roles/positions — the Go handoff never forwards request
                # or response content): the hash-chained evidence record
                # points at exactly the snapshots the finding is bound to,
                # without duplicating anything that could carry a secret.
                extra["traffic_bindings"] = traffic
            rec = store.capture(
                kind="finding",
                tool="verifiers",
                target=str(finding.get("target") or ""),
                url=(first.url if first else None),
                method=(first.method if first else None),
                status=(str(first.status) if first and first.status else None),
                observation=(verifier.oracle if verifier else "verified"),
                finding_id=finding_id,
                extra=extra,
            )
            evidence_id = rec.get("evidence_id")
            store.link_finding(evidence_id, finding_id, note=verifier_dict["oracle"])
            evidence_linked = True
        except Exception as exc:  # noqa: BLE001 - evidence must never crash the gate
            rejection_reasons.append(f"evidence linking failed: {exc}")

    # Evidence is MANDATORY for a validated finding — a run with no session
    # dir cannot link evidence, so it can never reach validated_finding (this
    # closes the old `or not session_dir` hole where a confirmed verifier with
    # zero evidence records was stamped report-ready).
    status = "validated_finding" if (confirmed and evidence_linked) else "scanner_hit"
    if confirmed and not evidence_linked:
        if session_dir:
            rejection_reasons.append("confirmed but evidence could not be linked")
        else:
            rejection_reasons.append(
                "confirmed but no session_dir — no evidence record could be "
                "captured, so this stays an unreported scanner_hit")
    if status == "validated_finding":
        gate_verdict = "pass"
        rejection_reasons = []

    payload = {
        "generated_at": _now(),
        "status": status,
        "gate_verdict": gate_verdict,
        "technically_confirmed": technically_confirmed,
        "chain_required_unproven": chain_block,
        "scope_enforced": scope_checker is not None,
        "vuln_class": canon or str(raw_class),
        "finding_id": finding_id,
        "evidence_id": evidence_id,
        "evidence_linked": evidence_linked,
        "rejection_reasons": rejection_reasons,
        "verifier": verifier_dict,
        "finding": {
            "program": finding.get("target"),
            "vulnerability_type": raw_class,
            "endpoint": finding.get("url") or finding.get("endpoint"),
        },
    }

    # NOTE(ARTEX PR16): the research-journal mirror is NOT vendored — the
    # minimal validator image ships the gate + verifier + evidence core only.
    # `log_research` stays a no-op parameter for signature compatibility.

    if write_dir:
        import json

        os.makedirs(write_dir, exist_ok=True)
        with open(os.path.join(write_dir, "validation.json"), "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write("\n")

    return payload


def is_report_ready(validation: dict) -> bool:
    """The single predicate the report gate consults.

    Report-ready requires ALL of: programmatically validated status, a
    confirming verifier oracle, a linked evidence record, and scope
    enforcement (the verify run must have been gated by a scope checker).
    Older validation.json payloads that predate ``scope_enforced`` fail this
    check — regenerate them rather than reporting unscoped."""
    if not isinstance(validation, dict):
        return False
    if validation.get("status") != "validated_finding":
        return False
    if not validation.get("scope_enforced", False):
        return False
    if not (validation.get("evidence_linked") or validation.get("evidence_id")):
        return False
    v = validation.get("verifier") or {}
    return bool(v.get("confirmed"))


# ---------------------------------------------------------------------------
# ARTEX CLI contract (PR16): python3 -m rhodawk.tools.validate_core
#   --finding-json - --session-dir <evidence_dir> [--scope-manifest <path>]
# Reads the finding JSON object from stdin and prints exactly ONE JSON verdict
# object to stdout. Exit code 0 always carries a parseable verdict; a nonzero
# exit (bad stdin JSON, tampered scope manifest, internal error) means the
# caller MUST fail closed — never fabricate a validated_finding.
# ---------------------------------------------------------------------------

def _platform_status(payload: dict) -> str:
    """Map the vendored two-state verdict onto the ARTEX report-gate enum.

    validated_finding (report-ready candidate) | rejected (a never-submit /
    kill-signal gate fired) | needs_evidence (technically confirmed but no
    reproducible evidence record could be linked) | scanner_hit (everything
    else — unconfirmed, skipped, or otherwise unproven).
    """
    if payload.get("status") == "validated_finding":
        return "validated_finding"
    if payload.get("gate_verdict") == "kill":
        return "rejected"
    if payload.get("technically_confirmed") and not payload.get("evidence_linked"):
        return "needs_evidence"
    return "scanner_hit"


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json
    import sys

    ap = argparse.ArgumentParser(
        prog="python3 -m rhodawk.tools.validate_core",
        description="5-gate non-AI finding validator (ARTEX platform validation).",
    )
    ap.add_argument("--finding-json", required=True,
                    help="'-' reads the finding JSON object from stdin; otherwise a path")
    ap.add_argument("--session-dir", required=True,
                    help="evidence session directory (the EvidenceStore root)")
    ap.add_argument("--scope-manifest", default=None,
                    help="path to a hash-sealed CompiledScopeManifest; omitted = "
                         "unscoped run (scope_enforced stays false, never report-ready)")
    args = ap.parse_args(argv)

    if args.finding_json == "-":
        raw = sys.stdin.read()
    else:
        with open(args.finding_json, "r", encoding="utf-8") as fh:
            raw = fh.read()
    finding = json.loads(raw)
    if not isinstance(finding, dict):
        raise ValueError("finding JSON must be a single JSON object")

    scope_checker = None
    if args.scope_manifest:
        from rhodawk.tools.scope_checker import ScopeChecker

        # from_manifest loads with require_valid_hash=True: a tampered or
        # mismatched manifest raises ValueError and the process exits nonzero
        # (fail closed — the caller answers 502, never a validated verdict).
        scope_checker = ScopeChecker.from_manifest(args.scope_manifest)

    payload = verify_finding_programmatic(
        finding,
        scope_checker=scope_checker,
        session_dir=args.session_dir,
        log_research=False,
    )

    verdict = {
        "status": _platform_status(payload),
        "gate_verdict": payload.get("gate_verdict"),
        "technically_confirmed": bool(payload.get("technically_confirmed")),
        "chain_required_unproven": bool(payload.get("chain_required_unproven")),
        "scope_enforced": bool(payload.get("scope_enforced")),
        "evidence_linked": bool(payload.get("evidence_linked")),
        "rejection_reasons": payload.get("rejection_reasons") or [],
        "verifier_trace": (payload.get("verifier") or {}).get("trace") or [],
        "vuln_class": payload.get("vuln_class"),
        "evidence_id": payload.get("evidence_id"),
        "finding_id": payload.get("finding_id"),
        "generated_at": payload.get("generated_at"),
        # The full vendored verdict (incl. the verifier dict and evidence ids),
        # kept verbatim for audit trails downstream.
        "validation": payload,
    }
    json.dump(verdict, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
