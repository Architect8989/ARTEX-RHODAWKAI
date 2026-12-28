"""passive_intel_test.py — S3 regression suite for the opt-in, audit-logged
read-only passive-intel allowlist (rhodawk-pep Plane 1b).

The default deployment keeps the plane OFF (passive_intel_enabled=False,
$RHODAWK_PEP_PASSIVE_INTEL unset): every third-party CT/DNS recon host is
refused exactly like any other out-of-scope host, the SOCKS5 plane stays
target-manifest-only, and the SSRF/DNS-rebinding protections stay mandatory.
When the operator explicitly opts in (env RHODAWK_PEP_PASSIVE_INTEL=1 or
ProxyConfig(passive_intel_enabled=True)), the plane allows read-only
GET/HEAD over HTTPS (TLS CONNECT on :443 ONLY) to the fixed, exact-host
keyless allowlist used by subfinder, tags every allowed request
ALLOW_PASSIVE_INTEL in audit_chain.jsonl, and still refuses every mutation,
every non-allowlisted host, every private/IMDS target, and every
passive-intel host over SOCKS5.

Run:  python3 -m unittest rhodawk.proxy.passive_intel_test -v   (from pep/)
      python3 pep/rhodawk/proxy/passive_intel_test.py           (exit code)
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

try:  # package layout (pip install / repo pep/ on sys.path)
    from rhodawk.contracts.scope import CompiledScopeManifest
    from rhodawk.proxy.audit import AuditChainWriter
    from rhodawk.proxy.config import (
        DEFAULT_PASSIVE_INTEL_HOSTS,
        ProxyConfig,
        ProxyPolicyOverlay,
    )
    from rhodawk.proxy.policy import ProxyPolicyEngine, ProxyRequestContext
except ImportError:  # flat layout: run from anywhere with pep/rhodawk on path
    _PEP_ROOT = Path(__file__).resolve().parent.parent  # pep/rhodawk
    if str(_PEP_ROOT) not in sys.path:
        sys.path.insert(0, str(_PEP_ROOT))
    from contracts.scope import CompiledScopeManifest  # type: ignore
    from proxy.audit import AuditChainWriter  # type: ignore
    from proxy.config import (  # type: ignore
        DEFAULT_PASSIVE_INTEL_HOSTS,
        ProxyConfig,
        ProxyPolicyOverlay,
    )
    from proxy.policy import ProxyPolicyEngine, ProxyRequestContext  # type: ignore


# Hermetic resolver tables: the RFC 2606/5737 fixture nets only. No external
# DNS is ever queried.
FIXTURE_IPS = {
    "crt.sh": ["198.51.100.80"],
    "api.certspotter.com": ["198.51.100.81"],
    "web.archive.org": ["198.51.100.82"],
    "otx.alienvault.com": ["198.51.100.83"],
    "urlscan.io": ["198.51.100.84"],
    "rapiddns.io": ["198.51.100.85"],
    "api.hackertarget.com": ["198.51.100.86"],
    "index.commoncrawl.org": ["198.51.100.87"],
    "api.crt.sh": ["198.51.100.88"],       # subdomain-of an allowlist entry
    "notinlist.example": ["198.51.100.90"],  # out-of-scope, not allowlisted
    "app.inscope.example": ["198.51.100.20"],
    "169.254.169.254": ["169.254.169.254"],
}


class _FixtureResolver:
    """Deterministic offline resolver (zero external DNS queries)."""

    def resolve_cname(self, name: str):
        return None

    def resolve_ips(self, name: str):
        return list(FIXTURE_IPS.get(str(name).lower(), []))


def _request(engine: ProxyPolicyEngine, method: str, host: str, port: int,
             path: str = "/", scheme: str = "https"):
    return engine.evaluate_request(ProxyRequestContext(
        method=method, scheme=scheme, host=host, port=port, path=path,
        headers={"host": host}, sni_host=host))


def _connect(engine: ProxyPolicyEngine, host: str, port: int):
    return engine.evaluate_connect(host, port)


def _socks5(engine: ProxyPolicyEngine, host: str, port: int):
    return engine.evaluate_l4_connect(host, port)


def _dns(engine: ProxyPolicyEngine, name: str):
    return engine.is_dns_query_allowed(name)


class PassiveIntelDefaultOff(unittest.TestCase):
    """passive_intel_enabled=False (the default): 100% unchanged behavior —
    every third-party intel host is refused like any out-of-scope host."""

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.mkdtemp(prefix="rhodawk-pi-off-")
        manifest = CompiledScopeManifest(
            program_handle="pi-off",
            program_name="Passive-Intel Default-Off Fixture (RFC 5737 only)",
            allow_patterns=["*.inscope.example", "198.51.100.0/24"],
            exclude_patterns=[],
            mandatory_headers={"X-Bug-Bounty": "pi-off"},
            max_rps=1000.0,
        )
        cls.manifest_path = manifest.save(Path(tmp) / "compiled_scope.json")
        cls.audit_path = Path(tmp) / "audit" / "audit_chain.jsonl"
        cls.config = ProxyConfig(manifest_path=cls.manifest_path,
                                 audit_log_path=cls.audit_path)
        cls.assertFalse_default = cls.config.passive_intel_enabled
        cls.engine = ProxyPolicyEngine(
            cls.config, overlay=ProxyPolicyOverlay(), allow_doc_ranges=True,
            resolver=_FixtureResolver())

    def test_config_default_is_off(self):
        # S3: the flag the deployment reads defaults to OFF — no accidental
        # opt-in, and from_env without the env var stays off (see the env test).
        self.assertFalse(self.assertFalse_default)

    def test_get_to_crt_sh_blocked_by_default(self):
        d = _request(self.engine, "GET", "crt.sh", 443, "/?q=chaos.example")
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "HOST_NOT_IN_ALLOWLIST:crt.sh")

    def test_mutation_to_crt_sh_blocked_by_default(self):
        d = _request(self.engine, "POST", "crt.sh", 443, "/")
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "HOST_NOT_IN_ALLOWLIST:crt.sh")

    def test_connect_443_to_crt_sh_blocked_by_default(self):
        d = _connect(self.engine, "crt.sh", 443)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "HOST_NOT_IN_ALLOWLIST:crt.sh")

    def test_socks5_to_crt_sh_blocked_by_default(self):
        d = _socks5(self.engine, "crt.sh", 443)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "HOST_NOT_IN_ALLOWLIST:crt.sh")

    def test_dns_for_crt_sh_refused_by_default(self):
        allowed, reason = _dns(self.engine, "crt.sh")
        self.assertFalse(allowed)
        self.assertTrue(reason.startswith("OUT_OF_SCOPE_DNS:"))

    def test_in_scope_target_still_allowed_by_default(self):
        d = _request(self.engine, "GET", "app.inscope.example", 443, "/")
        self.assertTrue(d.allowed)
        self.assertEqual(d.reason, "IN_SCOPE_VERIFIED")


class PassiveIntelOptIn(unittest.TestCase):
    """passive_intel_enabled=True: read-only GET/HEAD over HTTPS (:443 CONNECT
    only) to the fixed keyless allowlist, ALLOW_PASSIVE_INTEL audit tags,
    everything else still refused — mutations, other planes, IMDS/private."""

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.mkdtemp(prefix="rhodawk-pi-on-")
        manifest = CompiledScopeManifest(
            program_handle="pi-on",
            program_name="Passive-Intel Opt-In Fixture (RFC 5737 only)",
            allow_patterns=["*.inscope.example", "198.51.100.0/24"],
            exclude_patterns=[],
            mandatory_headers={"X-Bug-Bounty": "pi-on"},
            max_rps=1000.0,
        )
        cls.manifest_path = manifest.save(Path(tmp) / "compiled_scope.json")
        cls.tmp = tmp
        cls.engine = ProxyPolicyEngine(
            ProxyConfig(manifest_path=cls.manifest_path,
                        audit_log_path=Path(tmp) / "audit" /
                        "audit_chain.jsonl",
                        passive_intel_enabled=True),
            overlay=ProxyPolicyOverlay(), allow_doc_ranges=True,
            resolver=_FixtureResolver())

    def test_every_task_allowlist_host_is_in_the_preset(self):
        # The exact-host (no wildcard) keyless CT/DNS sources the task names.
        for host in ("crt.sh", "api.certspotter.com", "otx.alienvault.com",
                     "urlscan.io", "rapiddns.io", "api.hackertarget.com",
                     "web.archive.org", "index.commoncrawl.org"):
            self.assertIn(host, DEFAULT_PASSIVE_INTEL_HOSTS, host)

    def test_read_only_get_allowed_with_audit_tag(self):
        d = _request(self.engine, "GET", "crt.sh", 443, "/?q=chaos.example")
        self.assertTrue(d.allowed, d.reason)
        # The allow reason IS the audit tag written to audit_chain.jsonl.
        self.assertEqual(d.reason, "ALLOW_PASSIVE_INTEL")
        self.assertEqual(d.extra.get("category"), "passive_intel")
        self.assertEqual(d.pinned_ip, "198.51.100.80")

    def test_head_allowed(self):
        d = _request(self.engine, "HEAD", "api.certspotter.com", 443, "/")
        self.assertTrue(d.allowed, d.reason)
        self.assertEqual(d.reason, "ALLOW_PASSIVE_INTEL")

    def test_subdomain_of_allowlisted_entry_allowed(self):
        d = _request(self.engine, "GET", "api.crt.sh", 443, "/")
        self.assertTrue(d.allowed, d.reason)
        self.assertEqual(d.reason, "ALLOW_PASSIVE_INTEL")

    def test_mutations_blocked(self):
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            d = _request(self.engine, method, "crt.sh", 443, "/")
            self.assertFalse(d.allowed, method)
            self.assertTrue(
                d.reason.startswith("PASSIVE_INTEL_MUTATION_FORBIDDEN"),
                f"{method}: {d.reason}")

    def test_connect_443_allowed(self):
        d = _connect(self.engine, "crt.sh", 443)
        self.assertTrue(d.allowed, d.reason)
        self.assertEqual(d.extra.get("category"), "passive_intel")

    def test_connect_non_443_blocked(self):
        for port in (80, 8080, 8443):
            d = _connect(self.engine, "crt.sh", port)
            self.assertFalse(d.allowed, str(port))
            self.assertEqual(d.reason,
                             f"PASSIVE_INTEL_CONNECT_PORT_FORBIDDEN:{port}")

    def test_non_allowlisted_host_stays_blocked(self):
        d = _request(self.engine, "GET", "notinlist.example", 443, "/")
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "HOST_NOT_IN_ALLOWLIST:notinlist.example")

    def test_socks5_never_allows_passive_intel_hosts(self):
        d = _socks5(self.engine, "crt.sh", 443)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "HOST_NOT_IN_ALLOWLIST:crt.sh")
        d = _socks5(self.engine, "urlscan.io", 443)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "HOST_NOT_IN_ALLOWLIST:urlscan.io")

    def test_imds_and_private_targets_stay_blocked_when_opted_in(self):
        # The SSRF/DNS-rebinding protections are mandatory: opting in never
        # reaches an instance-metadata or loopback address, allowlist or not.
        for host, port in (("169.254.169.254", 80),
                           ("127.0.0.1", 8080),
                           ("10.0.0.5", 443)):
            d = _request(self.engine, "GET", host, port, "/")
            self.assertFalse(d.allowed, f"{host}:{port} {d.reason}")
            d = _connect(self.engine, host, port)
            self.assertFalse(d.allowed, f"CONNECT {host}:{port} {d.reason}")

    def test_dns_for_allowlisted_hosts_allowed_when_opted_in(self):
        for host in ("crt.sh", "web.archive.org", "index.commoncrawl.org"):
            allowed, reason = _dns(self.engine, host)
            self.assertTrue(allowed, f"{host}: {reason}")

    def test_dns_for_other_hosts_refused_when_opted_in(self):
        allowed, reason = _dns(self.engine, "notinlist.example")
        self.assertFalse(allowed)
        self.assertTrue(reason.startswith("OUT_OF_SCOPE_DNS:"))

    def test_audit_chain_carries_allow_passive_intel(self):
        # One allowed GET lands in audit_chain.jsonl with the explicit
        # ALLOW_PASSIVE_INTEL reason, and the chain stays verifiable.
        audit_path = Path(self.tmp) / "audit" / "audit_chain.jsonl"
        manifest_sha = self.engine.manifest.manifest_sha256
        writer = AuditChainWriter(audit_path, manifest_sha256=manifest_sha,
                                  program_handle="pi-on")
        d = _request(self.engine, "GET", "web.archive.org", 443,
                     "/wikipedia")
        self.assertTrue(d.allowed, d.reason)
        entry = writer.write("ALLOW" if d.allowed else "BLOCK", d.reason,
                             method="GET", scheme="https",
                             host="web.archive.org", port=443,
                             path="/wikipedia", pinned_ip=d.pinned_ip,
                             extra=dict(d.extra))
        self.assertEqual(entry["reason"], "ALLOW_PASSIVE_INTEL")
        self.assertEqual(entry["extra"].get("category"), "passive_intel")
        lines = [json.loads(x) for x in
                 audit_path.read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertTrue(any(e["reason"] == "ALLOW_PASSIVE_INTEL" and
                            e["host"] == "web.archive.org" for e in lines))


class PassiveIntelOverlayNarrows(unittest.TestCase):
    """The operator overlay can still narrow (or veto) the plane."""

    @classmethod
    def _engine(cls, overlay_kwargs):
        tmp = tempfile.mkdtemp(prefix="rhodawk-pi-ov-")
        manifest = CompiledScopeManifest(
            program_handle="pi-ov",
            program_name="Passive-Intel Overlay Fixture (RFC 5737 only)",
            allow_patterns=["*.inscope.example"],
            exclude_patterns=[],
            mandatory_headers={},
            max_rps=1000.0,
        )
        return ProxyPolicyEngine(
            ProxyConfig(manifest_path=manifest.save(
                Path(tmp) / "compiled_scope.json"),
                audit_log_path=Path(tmp) / "audit" / "audit_chain.jsonl",
                passive_intel_enabled=True),
            overlay=ProxyPolicyOverlay(**overlay_kwargs),
            allow_doc_ranges=True, resolver=_FixtureResolver())

    def test_explicit_replacement_narrows_the_preset(self):
        eng = self._engine({"replace_passive_intel_hosts": ["crt.sh"]})
        self.assertTrue(_request(eng, "GET", "crt.sh", 443, "/").allowed)
        self.assertFalse(
            _request(eng, "GET", "urlscan.io", 443, "/").allowed)

    def test_overlay_veto_wins_over_env_opt_in(self):
        eng = self._engine({"allow_passive_intel": False})
        d = _request(eng, "GET", "crt.sh", 443, "/")
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "HOST_NOT_IN_ALLOWLIST:crt.sh")


class PassiveIntelEnvWiring(unittest.TestCase):
    """$RHODAWK_PEP_PASSIVE_INTEL=1 is the deployment opt-in; the default and
    any other value (typos included) stay off."""

    def _from_env(self, value):
        manifest = CompiledScopeManifest(
            program_handle="pi-env",
            program_name="Passive-Intel Env Fixture (RFC 5737 only)",
            allow_patterns=["*.inscope.example"],
            exclude_patterns=[],
            mandatory_headers={},
            max_rps=1000.0,
        )
        tmp = tempfile.mkdtemp(prefix="rhodawk-pi-env-")
        old = os.environ.pop("RHODAWK_PEP_PASSIVE_INTEL", None)
        try:
            if value is not None:
                os.environ["RHODAWK_PEP_PASSIVE_INTEL"] = value
            cfg = ProxyConfig.from_env(
                manifest_path=manifest.save(
                    Path(tmp) / "compiled_scope.json"),
                audit_log_path=Path(tmp) / "audit" / "audit_chain.jsonl")
        finally:
            os.environ.pop("RHODAWK_PEP_PASSIVE_INTEL", None)
            if old is not None:
                os.environ["RHODAWK_PEP_PASSIVE_INTEL"] = old
        return cfg

    def test_env_unset_is_off(self):
        self.assertFalse(self._from_env(None).passive_intel_enabled)

    def test_env_1_is_on(self):
        for v in ("1", "true", "yes", "on", "TRUE"):
            self.assertTrue(self._from_env(v).passive_intel_enabled, v)

    def test_env_typo_stays_off(self):
        for v in ("0", "false", "", "enable", "2"):
            self.assertFalse(self._from_env(v).passive_intel_enabled,
                             repr(v))


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromModule(
        sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
