#!/usr/bin/env python3
"""Tests for the DOM-XSS harness's version-decoupled Chromium launch.

Covers: executable resolution from PLAYWRIGHT_BROWSERS_PATH (headless shell
preferred, highest revision wins, non-executable builds skipped), the
container-safe launch-args heuristic, and the ARTEX_VALIDATOR_TIMEOUT bound.

Pure-stdlib tests: no browser is launched, so the suite runs anywhere the
vendored validation slice imports (stdlib-only by construction).
"""
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from rhodawk import dom_xss_harness  # noqa: E402


def _make_exe(path: str) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(b"#!/bin/sh\nexit 0\n")
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


class ResolveChromiumExecutableTest(unittest.TestCase):
    def test_unset_or_missing_path_is_none(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PLAYWRIGHT_BROWSERS_PATH", None)
            self.assertIsNone(dom_xss_harness.resolve_chromium_executable(None))
        self.assertIsNone(dom_xss_harness.resolve_chromium_executable(""))
        self.assertIsNone(dom_xss_harness.resolve_chromium_executable("/nonexistent/ms-playwright"))
        # "0" is the Playwright convention for "never touch browsers".
        self.assertIsNone(dom_xss_harness.resolve_chromium_executable("0"))

    def test_prefers_headless_shell(self):
        with tempfile.TemporaryDirectory() as root:
            shell = _make_exe(os.path.join(root, "chromium_headless_shell-1255", "chrome-linux", "headless_shell"))
            chrome = _make_exe(os.path.join(root, "chromium-1255", "chrome-linux", "chrome"))
            got = dom_xss_harness.resolve_chromium_executable(root)
            self.assertEqual(got, shell, "headless shell must be preferred over the full chromium")
            self.assertNotEqual(got, chrome)

    def test_falls_back_to_chromium(self):
        with tempfile.TemporaryDirectory() as root:
            chrome = _make_exe(os.path.join(root, "chromium-1255", "chrome-linux", "chrome"))
            self.assertEqual(dom_xss_harness.resolve_chromium_executable(root), chrome)

    def test_highest_revision_wins(self):
        with tempfile.TemporaryDirectory() as root:
            old = _make_exe(os.path.join(root, "chromium_headless_shell-1194", "chrome-linux", "headless_shell"))
            new = _make_exe(os.path.join(root, "chromium_headless_shell-1255", "chrome-linux", "headless_shell"))
            got = dom_xss_harness.resolve_chromium_executable(root)
            self.assertEqual(got, new, "the newest revision must win")
            self.assertNotEqual(got, old)

    def test_modern_playwright_layout(self):
        """Playwright >= ~1.53 renamed the inner directories (chrome-linux ->
        chrome-linux64 / chrome-headless-shell-linux64) — both eras resolve."""
        with tempfile.TemporaryDirectory() as root:
            shell = _make_exe(os.path.join(root, "chromium_headless_shell-1255",
                                           "chrome-headless-shell-linux64", "chrome-headless-shell"))
            chrome = _make_exe(os.path.join(root, "chromium-1255", "chrome-linux64", "chrome"))
            self.assertEqual(dom_xss_harness.resolve_chromium_executable(root), shell)
            import shutil
            shutil.rmtree(os.path.join(root, "chromium_headless_shell-1255"))
            self.assertEqual(dom_xss_harness.resolve_chromium_executable(root), chrome)

    def test_non_executable_build_is_skipped(self):
        with tempfile.TemporaryDirectory() as root:
            dead = os.path.join(root, "chromium_headless_shell-1255", "chrome-linux", "headless_shell")
            os.makedirs(os.path.dirname(dead), exist_ok=True)
            with open(dead, "wb") as f:
                f.write(b"broken")
            os.chmod(dead, 0o644)  # not executable
            self.assertIsNone(dom_xss_harness.resolve_chromium_executable(root))

    def test_directory_with_no_builds_is_none(self):
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "firefox-1400"), exist_ok=True)
            self.assertIsNone(dom_xss_harness.resolve_chromium_executable(root))

    def test_env_is_used_when_path_arg_is_none(self):
        with tempfile.TemporaryDirectory() as root:
            shell = _make_exe(os.path.join(root, "chromium_headless_shell-1255", "chrome-linux", "headless_shell"))
            with mock.patch.dict(os.environ, {"PLAYWRIGHT_BROWSERS_PATH": root}):
                self.assertEqual(dom_xss_harness.resolve_chromium_executable(None), shell)


class LaunchArgsTest(unittest.TestCase):
    def test_container_gets_no_sandbox(self):
        args = dom_xss_harness._launch_args(in_container=True, as_root=False)
        self.assertIn("--no-sandbox", args)
        self.assertIn("--disable-dev-shm-usage", args)

    def test_root_gets_no_sandbox(self):
        args = dom_xss_harness._launch_args(in_container=False, as_root=True)
        self.assertIn("--no-sandbox", args)

    def test_forced_env_gets_no_sandbox(self):
        with mock.patch.dict(os.environ, {"ARTEX_VALIDATOR_NO_SANDBOX": "1"}):
            self.assertIn("--no-sandbox", dom_xss_harness._launch_args(in_container=False, as_root=False))

    def test_outside_container_without_root_keeps_sandbox(self):
        args = dom_xss_harness._launch_args(in_container=False, as_root=False)
        self.assertEqual(args, [])

    def test_forced_env_off_keeps_sandbox(self):
        with mock.patch.dict(os.environ, {"ARTEX_VALIDATOR_NO_SANDBOX": "0"}):
            self.assertEqual(dom_xss_harness._launch_args(in_container=False, as_root=False), [])


class TimeoutBudgetTest(unittest.TestCase):
    def test_finding_timeout_stands_without_env(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ARTEX_VALIDATOR_TIMEOUT", None)
            self.assertEqual(dom_xss_harness._timeout_budget_ms(10000), 10000)

    def test_budget_caps_the_finding_timeout(self):
        with mock.patch.dict(os.environ, {"ARTEX_VALIDATOR_TIMEOUT": "5"}):
            self.assertEqual(dom_xss_harness._timeout_budget_ms(60000), 3000)

    def test_finding_timeout_under_budget_is_kept(self):
        with mock.patch.dict(os.environ, {"ARTEX_VALIDATOR_TIMEOUT": "60"}):
            self.assertEqual(dom_xss_harness._timeout_budget_ms(10000), 10000)

    def test_garbage_env_is_ignored(self):
        with mock.patch.dict(os.environ, {"ARTEX_VALIDATOR_TIMEOUT": "soon"}):
            self.assertEqual(dom_xss_harness._timeout_budget_ms(10000), 10000)

    def test_never_below_one_ms(self):
        with mock.patch.dict(os.environ, {"ARTEX_VALIDATOR_TIMEOUT": "1"}):
            self.assertGreaterEqual(dom_xss_harness._timeout_budget_ms(1), 1)


class RunFailClosedWithoutBrowserTest(unittest.TestCase):
    """run() must fail closed when the promised browser is absent."""

    def test_missing_build_under_set_browsers_path_raises_filenotfound(self):
        with mock.patch.dict(os.environ, {"PLAYWRIGHT_BROWSERS_PATH": tempfile.gettempdir()}):
            with mock.patch.object(dom_xss_harness, "resolve_chromium_executable", return_value=None):
                with self.assertRaises(FileNotFoundError):
                    # The resolution gate fails closed when the image promised
                    # a browser under PLAYWRIGHT_BROWSERS_PATH and none is
                    # there — no silent second download, no revision-lottery
                    # fallback.
                    dom_xss_harness.run("https://example.test/?q=1", [], 1000, None)

    def test_import_error_maps_to_filenotfound(self):
        from rhodawk.tools.verifiers import xss

        with mock.patch.dict(sys.modules, {"playwright.sync_api": None}):
            with self.assertRaises(FileNotFoundError):
                dom_xss_harness.run("https://127.0.0.1:1/?q=1", ["q"], 1000, None)
            # And the verifier turns exactly that into the historical skip
            # reason. allow_localhost_testing + loopback is the unit-test seam
            # (base.py): the finding reaches the harness, not the scope gate.
            result = xss.verify({"url": "http://127.0.0.1:1/?q=1", "params": ["q"]}, None, True)
        self.assertTrue(result.skipped)
        self.assertIn("playwright/chromium not installed", result.oracle)


if __name__ == "__main__":
    unittest.main()
