#!/usr/bin/env python3
"""Regression tests for the `evidence_linked` gate on DOM-XSS findings.

Root cause documented (and locked) here: Gate E in validate_core runs ONLY
when the verifier technically confirmed the finding, so a browser verifier
that skipped ("playwright/chromium not installed") cascaded into
evidence_linked=False alongside technically_confirmed=False — the two Fail
columns moved together. The Go handoff additionally forwards the finding's
bound traffic rows as metadata (`traffic_bindings`), and Gate E records them
in the hash-chained evidence record.

These tests stub the verifier (no browser, no network) and drive the real
gate + real EvidenceStore, so the cascade and the binding references are
locked by the suite.
"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from rhodawk.memory.evidence import EvidenceStore  # noqa: E402
from rhodawk.tools import validate_core  # noqa: E402
from rhodawk.tools.verifiers.base import HttpExchange, confirmed, skipped  # noqa: E402

DOM_XSS_FINDING = {
    "vuln_class": "xss",
    "name": "DOM XSS via fragment",
    "severity": "high",
    "url": "https://target.example/#name=x",
    "params": ["name"],
    "target": "target.example",
    "summary": "reflected fragment reaches innerHTML",
    "evidence_text": "payload reflected in DOM",
}


def _trace(url: str) -> list[HttpExchange]:
    return [HttpExchange("GET", url, 200, {}, {}, "reflected", 12.0)]


class EvidenceLinkedCascadeTest(unittest.TestCase):
    def _run(self, finding: dict, verifier) -> dict:
        # mkdtemp (not TemporaryDirectory): the caller inspects the evidence
        # store AFTER the verdict comes back, so the session must outlive the
        # call; addCleanup removes it at test end.
        session = tempfile.mkdtemp(prefix="validate-test-")
        self.addCleanup(lambda: __import__("shutil").rmtree(session, ignore_errors=True))
        with mock.patch.object(validate_core, "verify_finding", return_value=verifier):
            verdict = validate_core.verify_finding_programmatic(
                finding.copy(), scope_checker=None, session_dir=session,
            )
        return verdict, session

    def test_skipped_verifier_cascades_to_evidence_linked_fail(self):
        """The documented cascade: a skipped browser verifier never reaches
        Gate E, so evidence_linked stays False (and the status scanner_hit).
        The browser fix makes this path unreachable for real DOM-XSS findings
        with a working Chromium, but the gate's fail-closed shape is locked."""
        verifier = skipped("xss", "playwright/chromium not installed")
        verdict, _ = self._run(DOM_XSS_FINDING, verifier)
        self.assertFalse(verdict["technically_confirmed"])
        self.assertFalse(verdict["evidence_linked"])
        self.assertEqual(verdict["status"], "scanner_hit")
        self.assertIn("verifier could not confirm: playwright/chromium not installed",
                      verdict["rejection_reasons"])

    def test_confirmed_verifier_links_evidence_with_traffic_bindings(self):
        """Once the browser verifier confirms (the fixed path), Gate E links a
        hash-chained evidence record AND records the finding's bound traffic
        rows (the Go handoff's metadata-only traffic_bindings)."""
        binding = {"id": 7, "snapshot_id": "deadbeef" * 8, "role": "proof", "position": 0}
        finding = dict(DOM_XSS_FINDING)
        finding["traffic_bindings"] = [binding]
        verifier = confirmed("xss", "payload canary executed in a real headless browser",
                             _trace("https://target.example/#name=x"), "canary fired")
        verdict, session = self._run(finding, verifier)
        self.assertTrue(verdict["technically_confirmed"])
        self.assertTrue(verdict["evidence_linked"])
        self.assertEqual(verdict["status"], "validated_finding")
        self.assertEqual(verdict["rejection_reasons"], [])

        # The evidence store really holds the record, chained, with the
        # binding reference and nothing that could carry a secret. read_all()
        # returns capture AND link records in order; the finding record is the
        # one with kind="finding" (the last record is link_finding's link).
        store = EvidenceStore(session)
        records = [r for r in store.read_all() if r.get("kind") == "finding"]
        self.assertTrue(records, "the evidence record must exist in the session")
        rec = records[-1]
        extra = rec.get("extra") or {}
        self.assertEqual(extra.get("traffic_bindings"), [binding])
        self.assertIn("verifier", extra)
        # No request/response content may ride along (redaction contract).
        self.assertNotIn("req_head", json.dumps(extra))
        self.assertNotIn("resp_head", json.dumps(extra))

    def test_confirmed_without_bindings_still_links(self):
        """A DOM-XSS finding with NO bound traffic rows (the handoff sends
        none) links evidence exactly as before — the gate never depended on
        traffic bindings."""
        verifier = confirmed("xss", "payload canary executed in a real headless browser",
                             _trace("https://target.example/#name=x"), "canary fired")
        verdict, _ = self._run(DOM_XSS_FINDING, verifier)
        self.assertTrue(verdict["evidence_linked"])
        self.assertEqual(verdict["status"], "validated_finding")


if __name__ == "__main__":
    unittest.main()
