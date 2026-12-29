"""audit_zero_entries_test.py — pin the 0-entry / absent-ledger fail-closed
parity with the Go verifier (sandbox/pep_audit.go, PR21).

A valid PEP always emits a BOOT entry, so an audit ledger with zero entries
(or an absent ledger) can never represent a healthy deployment: both Go and
Python refuse it. These tests pin the Python side of that contract; the Go
side is pinned in sandbox/pep_audit_test.go
(TestPEPAuditCorruptionFailsClosedGoAndPython/zero-byte,
TestPEPAuditMissingFileIsErrNotExist).
"""

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rhodawk.proxy.audit import AUDIT_GENESIS_HASH, verify_audit_chain


def _valid_boot_ledger(dir: Path, name: str = "boot.jsonl") -> Path:
    """Build a 1-entry BOOT ledger using the module's own hash rules."""
    entry = {
        "seq": 1,
        "ts": 1765941234.5,
        "decision": "BOOT",
        "plane": "http",
        "prev_hash": AUDIT_GENESIS_HASH,
        "extra": {},
    }
    payload = json.dumps(entry, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8")
    entry["curr_hash"] = hashlib.sha256(payload).hexdigest()
    path = dir / name
    path.write_text(
        json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8")
    return path


class AuditZeroEntriesFailClosed(unittest.TestCase):
    def test_zero_entry_ledger_fails_closed(self):
        """A 0-byte ledger is TAMPERED, never a valid empty chain."""
        with tempfile.TemporaryDirectory() as d:
            empty = Path(d) / "empty.jsonl"
            empty.write_bytes(b"")
            result = verify_audit_chain(empty)
            self.assertFalse(result.valid)
            self.assertEqual(result.total_entries, 0)
            self.assertIn("no BOOT entry", result.error)

    def test_whitespace_only_ledger_fails_closed(self):
        """Blank lines only (a 'tolerated' trailing newline run) = zero entries."""
        with tempfile.TemporaryDirectory() as d:
            blank = Path(d) / "blank.jsonl"
            blank.write_text("\n\n\n", encoding="utf-8")
            result = verify_audit_chain(blank)
            self.assertFalse(result.valid)
            self.assertEqual(result.total_entries, 0)
            self.assertIn("no BOOT entry", result.error)

    def test_absent_ledger_fails_closed(self):
        """A missing ledger file is invalid (Go returns os.ErrNotExist)."""
        with tempfile.TemporaryDirectory() as d:
            result = verify_audit_chain(Path(d) / "absent.jsonl")
            self.assertFalse(result.valid)
            self.assertEqual(result.total_entries, 0)
            self.assertIn("not found", result.error)

    def test_one_entry_boot_ledger_verifies(self):
        """The contrast case: a ledger with its BOOT entry verifies clean."""
        with tempfile.TemporaryDirectory() as d:
            path = _valid_boot_ledger(Path(d))
            result = verify_audit_chain(path)
            self.assertTrue(result.valid, result.error)
            self.assertEqual(result.total_entries, 1)


if __name__ == "__main__":
    unittest.main()
