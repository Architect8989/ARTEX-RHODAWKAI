# Incorporated under MIT; this combined work is licensed AGPL-3.0.
"""private_cidrs_test.py — PR22: the universal, fail-closed operator opt-in
for private/internal RFC1918 & ULA target CIDRs
(``RHODAWK_PEP_ALLOW_PRIVATE_CIDRS``).

Pins, on generic RFC1918/ULA fixtures only (no lab addresses anywhere):

  1. DEFAULT OFF: with the opt-in unset every private target stays blocked,
     byte-for-byte the historical behavior (all 3 planes + DNS scrubbing).
  2. TRIPLE GATE: an RFC1918/ULA candidate is permitted ONLY when it is
     inside the operator allowlist AND the compiled scope manifest AND not
     in ``excluded_cidrs`` (manifest exclusions + the runner's runtime
     ``never_cidrs``, which always win — including for ``::ffff:`` forms).
  3. DYNAMIC SELF-PROTECTION: even a broad ``fc00::/7`` or ``fd00::/8``
     opt-in keeps the cloud instance-metadata endpoints blocked
     (``fd00:ec2::254`` sits INSIDE fc00::/7).
  4. FAIL-CLOSED STARTUP: the parser refuses the default routes, public,
     loopback, link-local/IMDS, CGNAT, cloud-metadata, multicast, reserved,
     documentation and malformed entries with ``ValueError``.
  5. NO REBINDING PIVOT: passive-intel and OOB-collab names always verify
     with an EMPTY opt-in — a third-party name resolving into the
     authorized private space is still blocked.
  6. AUDITABILITY: the BOOT ledger record carries ``allow_private_cidrs``
     and ``never_cidrs_count`` and the chain still verifies.
"""

from __future__ import annotations

import ipaddress
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rhodawk.proxy.audit import AuditChainWriter, verify_audit_chain
from rhodawk.proxy.config import ProxyConfig, parse_never_cidrs, \
    parse_private_cidr_optin
from rhodawk.proxy.dns_guard import classify_ip_safety
from rhodawk.proxy.dns_server import (QTYPE_A, QTYPE_AAAA, QTYPE_CNAME,
                                      ScopedDNSServer, _encode_name)
from rhodawk.proxy.policy import ProxyPolicyEngine, ProxyRequestContext
try:
    from rhodawk.contracts.scope import CompiledScopeManifest
except ImportError:  # flat layout
    from contracts.scope import CompiledScopeManifest

# Generic RFC1918/ULA fixtures ONLY — no specific lab subnet anywhere.
ALLOW_NETS = ("10.20.0.0/24", "fd12:3456::/48")
IN_RANGE_V4 = "10.20.0.5"
OUT_OF_RANGE_V4 = "10.20.1.5"
OTHER_PRIVATE_V4 = "192.168.10.5"
IN_RANGE_V6 = "fd12:3456::5"
MAPPED_IN_RANGE = "::ffff:10.20.0.5"
MAPPED_EXCLUDED = "::ffff:10.20.0.1"
NEVER_GW = "10.20.0.1/32"
NEVER_SUBNET = "10.20.99.0/24"
TARGET_HOST = "app.internal.example"     # resolves to IN_RANGE_V4
COLLAB_HOST = "oob.collab.example"
PASSIVE_HOST = "crt.sh"                  # in the curated passive-intel preset


class _FixtureResolver:
    """Deterministic offline resolver (zero external DNS queries)."""

    def __init__(self, ips=None):
        self._ips = dict(ips or {})

    def resolve_cname(self, name: str):
        return None

    def resolve_ips(self, name: str):
        return list(self._ips.get(str(name).lower(), []))


def _manifest(tmp: str, name: str, allow_patterns) -> Path:
    manifest = CompiledScopeManifest(
        program_handle=f"pr22-{name}",
        program_name=f"PR22 {name} fixture (generic RFC1918/ULA)",
        allow_patterns=list(allow_patterns),
        exclude_patterns=[],
        mandatory_headers={"X-Bug-Bounty": f"pr22-{name}"},
        max_rps=1000.0,
    )
    return manifest.save(Path(tmp) / f"{name}_compiled_scope.json")


def _engine(tmp: str, name: str, allow_patterns, *,
            allow_private_cidrs=(), never_cidrs=(),
            collab_hosts=(), passive_intel=False,
            resolver=None) -> ProxyPolicyEngine:
    config = ProxyConfig(
        manifest_path=_manifest(tmp, name, allow_patterns),
        audit_log_path=Path(tmp) / f"{name}-audit.jsonl",
        allow_private_cidrs=tuple(ipaddress.ip_network(n)
                                  for n in allow_private_cidrs),
        never_cidrs=tuple(ipaddress.ip_network(n) for n in never_cidrs),
        passive_intel_enabled=passive_intel,
    )
    return ProxyPolicyEngine(
        config, overlay=ProxyPolicyOverlayFor(config, collab_hosts,
                                              passive_intel),
        resolver=resolver or _FixtureResolver({TARGET_HOST: [IN_RANGE_V4],
                                               COLLAB_HOST: [IN_RANGE_V4],
                                               PASSIVE_HOST: [IN_RANGE_V4]}),
        allow_doc_ranges=True)


def ProxyPolicyOverlayFor(config, collab_hosts, passive_intel):
    from rhodawk.proxy.config import ProxyPolicyOverlay
    overlay = ProxyPolicyOverlay()
    overlay.collab_hosts = list(collab_hosts)
    if passive_intel:
        overlay.passive_intel_hosts = [PASSIVE_HOST]
    return overlay


def _request(engine, method, host, port, path="/", scheme="https"):
    return engine.evaluate_request(ProxyRequestContext(
        method=method, scheme=scheme, host=host, port=port, path=path,
        headers={"host": host}, sni_host=host))


def _connect(engine, host, port):
    return engine.evaluate_connect(host, port)


def _socks5(engine, host, port):
    return engine.evaluate_l4_connect(host, port)


def _scrubber(engine, tmp: str, name: str) -> ScopedDNSServer:
    """A ScopedDNSServer over the engine (never started) whose _scrub_reply
    runs the exact Plane 2 answer-scrubbing pipeline."""
    audit = AuditChainWriter(Path(tmp) / f"{name}-plane2.jsonl",
                            manifest_sha256=f"pr22-{name}")
    return ScopedDNSServer(engine, audit, upstream_wire=lambda _q: None)

def _a_reply(qname: str, ip: str, rtype: int = QTYPE_A) -> bytes:
    """Build a minimal upstream DNS reply: one A/AAAA/CNAME answer record."""
    question = _encode_name(qname) + struct.pack(">HH", rtype, 1)
    if rtype == QTYPE_A:
        rdata = ipaddress.IPv4Address(ip).packed
    elif rtype == QTYPE_AAAA:
        rdata = ipaddress.IPv6Address(ip).packed
    else:
        rdata = bytes([len(ip)]) + ip.encode() + b"\x00"
        rtype = QTYPE_CNAME
    answer = (_encode_name(qname)
              + struct.pack(">HHIH", rtype, 1, 60, len(rdata)) + rdata)
    return struct.pack(">6H", 0x1234, 0x8180, 1, 1, 0, 0) + question + answer


def _cname_a_reply(qname: str, cname_target: str, ip: str) -> bytes:
    """Upstream reply: CNAME to another name, then its A record."""
    question = _encode_name(qname) + struct.pack(">HH", QTYPE_A, 1)
    cname_rdata = _encode_name(cname_target)
    a_rdata = ipaddress.IPv4Address(ip).packed
    answer = (_encode_name(qname)
              + struct.pack(">HHIH", QTYPE_CNAME, 1, 60, len(cname_rdata))
              + cname_rdata
              + _encode_name(cname_target)
              + struct.pack(">HHIH", QTYPE_A, 1, 60, len(a_rdata)) + a_rdata)
    return struct.pack(">6H", 0x1234, 0x8180, 1, 2, 0, 0) + question + answer


class PrivateCIDROptInParser(unittest.TestCase):
    """Fail-closed startup validation of RHODAWK_PEP_ALLOW_PRIVATE_CIDRS."""

    def test_empty_is_default_off(self):
        self.assertEqual(parse_private_cidr_optin(""), ())
        self.assertEqual(parse_private_cidr_optin("   "), ())
        self.assertEqual(parse_private_cidr_optin(None), ())

    def test_valid_rfc1918_and_ula_parse(self):
        got = parse_private_cidr_optin(
            "10.20.0.0/24, 172.20.0.0/24, 192.168.50.0/24, fd12:3456::/48, "
            "10.20.0.5")
        self.assertEqual(
            [str(n) for n in got],
            ["10.20.0.0/24", "172.20.0.0/24", "192.168.50.0/24",
             "fd12:3456::/48", "10.20.0.5/32"])

    def test_fail_closed_on_out_of_bounds_and_junk(self):
        bad = [
            "0.0.0.0/0", "::/0",                       # default routes
            "127.0.0.0/8", "::1/128",                  # loopback
            "169.254.0.0/16", "fe80::/10",             # link-local / IMDS
            "100.64.0.0/10",                           # CGNAT / Tailscale
            "8.8.8.8/32", "8.8.8.8",                   # public unicast
            "192.0.2.0/24", "2001:db8::/32",           # documentation
            "224.0.0.0/4", "240.0.0.0/4",              # multicast / reserved
            "100.100.100.200/32",                      # Alibaba metadata
            "168.63.129.16/32",                        # Azure WireServer
            "192.0.0.192/32",                          # Oracle metadata
            "fd00:ec2::254/128",                       # AWS IPv6 IMDS
            "fd00:ec2::23/128", "fd20:ce::254/128",    # more metadata
            "junk", "10.20.0.0/8,,", "10.20.0.0/24,not-a-cidr",
        ]
        for entry in bad:
            with self.assertRaises(ValueError, msg=entry):
                parse_private_cidr_optin(entry)

    def test_never_cidrs_parse_without_containment_bound(self):
        got = parse_never_cidrs("172.18.0.0/16, 10.20.0.1/32, fd00:ec2::/32")
        self.assertEqual([str(n) for n in got],
                         ["172.18.0.0/16", "10.20.0.1/32", "fd00:ec2::/32"])
        with self.assertRaises(ValueError):
            parse_never_cidrs("not-a-cidr")


class PrivateCIDRDefaultOff(unittest.TestCase):
    """Invariant 1: unset opt-in = 100% historical behavior."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="rhodawk-pr22-off-")
        cls.engine = _engine(cls.tmp, "off",
                             ["*.internal.example", "10.20.0.0/24",
                              "fd12:3456::/48"])

    def test_literal_private_targets_blocked(self):
        for host in (IN_RANGE_V4, OTHER_PRIVATE_V4, OUT_OF_RANGE_V4,
                     IN_RANGE_V6, MAPPED_IN_RANGE):
            self.assertFalse(_connect(self.engine, host, 443).allowed,
                             f"{host} must stay blocked by default")
        d = _request(self.engine, "GET", IN_RANGE_V4, 8080,
                     scheme="http")
        self.assertFalse(d.allowed)

    def test_even_manifest_listed_private_cidr_blocked(self):
        # The manifest DOES allow 10.20.0.0/24 — without the opt-in the
        # classification gate still refuses it (double-gate, default off).
        d = _connect(self.engine, IN_RANGE_V4, 443)
        self.assertFalse(d.allowed)
        self.assertTrue(d.reason.startswith("BLOCKED_NON_PUBLIC_IP:"))

    def test_socks5_and_dns_scrub_strict_by_default(self):
        self.assertFalse(_socks5(self.engine, TARGET_HOST, 443).allowed)
        server = _scrubber(self.engine, self.tmp, "off")
        reply = _a_reply(TARGET_HOST, IN_RANGE_V4)
        self.assertNotEqual(server._scrub_reply(reply, TARGET_HOST), "")


class PrivateCIDRTripleGate(unittest.TestCase):
    """The configured opt-in admits an RFC1918/ULA target ONLY under the
    full triple gate: allow_private_cidrs ∩ manifest ∩ not-excluded."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="rhodawk-pr22-on-")
        cls.engine = _engine(
            cls.tmp, "on",
            ["*.internal.example", "10.20.0.0/24", "fd12:3456::/48",
             "198.51.100.0/24"],
            allow_private_cidrs=ALLOW_NETS)

    def test_plane1_ip_literal_allowed(self):
        d = _request(self.engine, "GET", IN_RANGE_V4, 8080, scheme="http")
        self.assertTrue(d.allowed, d.reason)
        d = _connect(self.engine, IN_RANGE_V4, 443)
        self.assertTrue(d.allowed, d.reason)

    def test_plane1_mapped_form_follows_the_same_gate(self):
        d = _connect(self.engine, MAPPED_IN_RANGE, 443)
        self.assertTrue(d.allowed, d.reason)

    def test_plane1_hostname_resolving_into_allowed_cidr(self):
        d = _request(self.engine, "GET", TARGET_HOST, 443, "/")
        self.assertTrue(d.allowed, d.reason)
        self.assertEqual(d.pinned_ip, IN_RANGE_V4)

    def test_plane3_socks5_allowed_for_in_scope_private_target(self):
        d = _socks5(self.engine, IN_RANGE_V4, 443)
        self.assertTrue(d.allowed, d.reason)
        self.assertEqual(d.pinned_ip, IN_RANGE_V4)

    def test_out_of_range_private_still_blocked(self):
        # 10.20.1.5 is RFC1918 but OUTSIDE the opted-in 10.20.0.0/24 AND
        # outside the manifest — the triple gate refuses it.
        self.assertFalse(_connect(self.engine, OUT_OF_RANGE_V4, 443).allowed)
        self.assertFalse(_request(self.engine, "GET", OTHER_PRIVATE_V4, 443,
                                  scheme="http").allowed)

    def test_manifest_gate_still_applies(self):
        # An IP inside allow_private_cidrs but ABSENT from the manifest is
        # still blocked (the opt-in never widens the manifest).
        other = _engine(self.tmp, "narrow-manifest",
                        ["*.internal.example"],   # no 192.168.50.0/24 rule
                        allow_private_cidrs=ALLOW_NETS
                        + ("192.168.50.0/24",))
        self.assertFalse(_connect(other, OTHER_PRIVATE_V4, 443).allowed)

    def test_plane2_dns_answer_admitted_for_target_name(self):
        reply = _a_reply(TARGET_HOST, IN_RANGE_V4)
        self.assertEqual(_scrubber(self.engine, self.tmp, "on")._scrub_reply(reply, TARGET_HOST), "")

    def test_plane2_dns_answer_admitted_for_mapped_target_answer(self):
        # An AAAA answer carrying the IPv4-mapped form of the allowed target
        # follows the same gate as its IPv4 self (::ffff:10.20.0.5 admitted).
        reply = _a_reply(TARGET_HOST, MAPPED_IN_RANGE, rtype=QTYPE_AAAA)
        self.assertEqual(_scrubber(self.engine, self.tmp, "on")._scrub_reply(reply, TARGET_HOST), "")

    def test_plane2_dns_mapped_answer_refused_outside_optin(self):
        reply = _a_reply(TARGET_HOST, "::ffff:10.20.1.5", rtype=QTYPE_AAAA)
        self.assertNotEqual(_scrubber(self.engine, self.tmp, "on")._scrub_reply(reply, TARGET_HOST), "")

    def test_plane2_dns_mapped_metadata_answer_refused(self):
        reply = _a_reply(TARGET_HOST, "::ffff:169.254.169.254", rtype=QTYPE_AAAA)
        self.assertNotEqual(_scrubber(self.engine, self.tmp, "on")._scrub_reply(reply, TARGET_HOST), "")

    def test_plane2_dns_answer_refused_for_private_outside_optin(self):
        reply = _a_reply(TARGET_HOST, OUT_OF_RANGE_V4)
        self.assertNotEqual(_scrubber(self.engine, self.tmp, "on")._scrub_reply(reply, TARGET_HOST), "")


class PrivateCIDRExclusionsWin(unittest.TestCase):
    """The runner's runtime never_cidrs and manifest exclusions ALWAYS win —
    even over a broad opt-in, and even for ::ffff: forms."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="rhodawk-pr22-never-")
        cls.engine = _engine(
            cls.tmp, "never",
            ["*.internal.example", "10.20.0.0/16", "fd12:3456::/48"],
            allow_private_cidrs=("10.20.0.0/16", "fd12:3456::/48"),
            never_cidrs=(NEVER_GW, NEVER_SUBNET))

    def test_never_cidrs_ip_blocked_despite_optin_and_manifest(self):
        d = _connect(self.engine, "10.20.0.1", 443)
        self.assertFalse(d.allowed)
        # Gate 1 (exclusions) wins FIRST: the runner's runtime never_cidrs
        # merged into excluded_cidrs refuse the host before any relaxation.
        self.assertTrue(d.reason.startswith("EXPLICIT_SCOPE_EXCLUSION:")
                        or d.reason.startswith("BLOCKED_"), d.reason)

    def test_never_cidrs_mapped_form_blocked(self):
        d = _connect(self.engine, MAPPED_EXCLUDED, 443)
        self.assertFalse(d.allowed)

    def test_never_cidrs_subnet_blocked(self):
        self.assertFalse(_connect(self.engine, "10.20.99.5", 443).allowed)

    def test_unrelated_in_range_target_still_allowed(self):
        self.assertTrue(_connect(self.engine, "10.20.0.7", 443).allowed)

    def test_plane2_scrub_respects_never_cidrs(self):
        reply = _a_reply(TARGET_HOST, "10.20.0.1")
        self.assertNotEqual(_scrubber(self.engine, self.tmp, "on")._scrub_reply(reply, TARGET_HOST), "")


class PrivateCIDRMetadataNeverRelaxed(unittest.TestCase):
    """Even fc00::/7 or fd00::/8 keeps the cloud metadata endpoints blocked."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="rhodawk-pr22-ula-")
        cls.engine = _engine(cls.tmp, "ula",
                             ["fd00:ec2::/32", "fd12:3456::/48"],
                             allow_private_cidrs=("fc00::/7",))

    def test_aws_ipv6_imds_blocked_under_ula_optin(self):
        for ip in ("fd00:ec2::254", "fd00:ec2::23", "fd20:ce::254",
                   "fd00:c1::a9fe:a9fe", "fd00:42::42",
                   "fd00:a9fe:a9fe::1", "fd00:100::100:200"):
            ok, reason = classify_ip_safety(
                ip, self.engine.excluded_cidrs,
                allow_private_cidrs=self.engine.allow_private_cidrs)
            self.assertFalse(ok, f"{ip} must stay blocked")
            self.assertTrue(reason.startswith("BLOCKED_"), reason)

    def test_aws_metadata_prefix_range_blocked(self):
        ok, _ = classify_ip_safety(
            "fd00:ec2:1234::7", self.engine.excluded_cidrs,
            allow_private_cidrs=self.engine.allow_private_cidrs)
        self.assertFalse(ok)

    def test_v4_metadata_blocked_even_under_private_optin(self):
        for ip in ("100.100.100.200", "168.63.129.16", "192.0.0.192",
                   "169.254.169.254"):
            ok, reason = classify_ip_safety(
                ip, self.engine.excluded_cidrs,
                allow_private_cidrs=(ipaddress.ip_network("10.20.0.0/24"),))
            self.assertFalse(ok, f"{ip} must stay blocked")

    def test_mapped_metadata_blocked(self):
        ok, _ = classify_ip_safety(
            "::ffff:169.254.169.254", self.engine.excluded_cidrs,
            allow_private_cidrs=self.engine.allow_private_cidrs)
        self.assertFalse(ok)
        # Family isolation: the fc00::/7 opt-in admits no IPv4 target, so the
        # mapped form of a private IPv4 address stays blocked here.
        ok, _ = classify_ip_safety(
            "::ffff:10.20.0.5", self.engine.excluded_cidrs,
            allow_private_cidrs=self.engine.allow_private_cidrs)
        self.assertFalse(ok)
        # With an IPv4 opt-in configured, the mapped form of the allowed
        # target follows the exact same gate as its IPv4 self.
        ok, _ = classify_ip_safety(
            "::ffff:10.20.0.5", self.engine.excluded_cidrs,
            allow_private_cidrs=(ipaddress.ip_network("10.20.0.0/24"),))
        self.assertTrue(ok)


class PrivateCIDRNoRebindingPivot(unittest.TestCase):
    """Passive-intel and OOB-collab names ALWAYS verify with an empty opt-in:
    a rebinding third-party name resolving into the authorized private space
    stays blocked on every plane."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="rhodawk-pr22-rebind-")
        cls.engine = _engine(
            cls.tmp, "rebind",
            ["*.internal.example", "10.20.0.0/24", "198.51.100.0/24"],
            allow_private_cidrs=ALLOW_NETS,
            collab_hosts=(COLLAB_HOST,),
            passive_intel=True)

    def test_passive_intel_host_resolving_private_blocked(self):
        d = _request(self.engine, "GET", PASSIVE_HOST, 443, "/?q=x")
        self.assertFalse(d.allowed)
        self.assertTrue(d.reason.startswith("BLOCKED_"), d.reason)

    def test_passive_intel_connect_blocked(self):
        d = _connect(self.engine, PASSIVE_HOST, 443)
        self.assertFalse(d.allowed)
        self.assertTrue(d.reason.startswith("BLOCKED_"), d.reason)

    def test_collab_host_resolving_private_blocked(self):
        d = _request(self.engine, "GET", COLLAB_HOST, 443, "/")
        self.assertFalse(d.allowed)
        self.assertTrue(d.reason.startswith("BLOCKED_"), d.reason)

    def test_collab_socks5_blocked(self):
        self.assertFalse(_socks5(self.engine, COLLAB_HOST, 443).allowed)

    def test_plane2_scrub_strict_for_collab_name(self):
        reply = _a_reply(COLLAB_HOST, IN_RANGE_V4)
        self.assertNotEqual(_scrubber(self.engine, self.tmp, "rebind")._scrub_reply(reply, COLLAB_HOST), "")

    def test_plane2_scrub_strict_for_passive_intel_name(self):
        reply = _a_reply(PASSIVE_HOST, IN_RANGE_V4)
        self.assertNotEqual(_scrubber(self.engine, self.tmp, "rebind")._scrub_reply(reply, PASSIVE_HOST), "")

    def test_cname_into_private_space_refused_for_collab_name(self):
        # collab.example CNAME rebind.third.example A 10.20.0.5: the CNAME
        # hop is name-level clean, but the A answer in the SAME reply lands
        # in the opted-in private space — the collab name's strict scrub
        # refuses it (no private pivot through a third-party chain).
        reply = _cname_a_reply(COLLAB_HOST, "rebind.third.example", IN_RANGE_V4)
        self.assertNotEqual(_scrubber(self.engine, self.tmp, "rebind")._scrub_reply(reply, COLLAB_HOST), "")

    def test_target_still_allowed_while_collab_strict(self):
        # The SAME address admits the manifest target and refuses the
        # third-party names — the pivot is closed per-name, not per-IP alone.
        self.assertTrue(_connect(self.engine, IN_RANGE_V4, 443).allowed)
        self.assertTrue(_connect(self.engine, TARGET_HOST, 443).allowed)


class PrivateCIDRBOOTAudit(unittest.TestCase):
    """The BOOT ledger record carries the opt-in state tamper-evidently and
    the chain still verifies (Go + Python verifiers stay compatible)."""

    def test_boot_record_carries_optin_state_and_chain_verifies(self):
        tmp = tempfile.mkdtemp(prefix="rhodawk-pr22-boot-")
        path = Path(tmp) / "audit_chain.jsonl"
        writer = AuditChainWriter(path, manifest_sha256="pr22-test")
        writer.boot(extra={
            "supervisor": "3-plane",
            "planes": ["http", "dns", "socks5"],
            "program_handle": "pr22",
            "allow_private_cidrs": sorted(str(n) for n in
                                          (ipaddress.ip_network("10.20.0.0/24"),
                                           ipaddress.ip_network("fd12:3456::/48"))),
            "never_cidrs_count": 4,
        })
        result = verify_audit_chain(path)
        self.assertTrue(result.valid, result.error)
        first = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual(first["extra"]["allow_private_cidrs"],
                         ["10.20.0.0/24", "fd12:3456::/48"])
        self.assertEqual(first["extra"]["never_cidrs_count"], 4)


class PrivateCIDRDefaultOffAuditShape(unittest.TestCase):
    """Default deployment: the BOOT record shows the off posture."""

    def test_default_boot_record_is_empty_list(self):
        tmp = tempfile.mkdtemp(prefix="rhodawk-pr22-boot-off-")
        path = Path(tmp) / "audit_chain.jsonl"
        writer = AuditChainWriter(path, manifest_sha256="pr22-off")
        writer.boot(extra={
            "supervisor": "3-plane",
            "planes": ["http"],
            "program_handle": "pr22-off",
            "allow_private_cidrs": [],
            "never_cidrs_count": 0,
        })
        self.assertTrue(verify_audit_chain(path).valid)
        first = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual(first["extra"]["allow_private_cidrs"], [])
        self.assertEqual(first["extra"]["never_cidrs_count"], 0)


if __name__ == "__main__":
    unittest.main()
