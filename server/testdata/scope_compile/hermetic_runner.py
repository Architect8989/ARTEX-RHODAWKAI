#!/usr/bin/env python3
# Test-only hermetic runner for POST /api/scope/compile
# (server/scope_compile_test.go, Stage 2 PR7). Copied into a per-test temp
# directory by the Go test and injected through ScopeCompilerConfig.PythonBin.
#
# It runs the REAL vendored scope_compiler module end to end — manifest
# build, canonical SHA-256 sealing, save(), mirror write, stdout summary —
# with ONLY the network transport replaced by a local hackerone.com fixture
# program. This is the subprocess equivalent of the injection seam upstream
# tests use (rest_fn / graphql_fn / bounty_targets_fn callables): unit tests
# must have no live internet dependency.
#
# The production runner invokes: <this script> -m rhodawk.tools.scope_compiler
# <compiler args...> — the first two args are the module switch, the rest are
# the exact CLI args the Go handler built (handle/--patterns/--exclude/
# --output/--json). Everything after the switch is forwarded verbatim to
# scope_compiler.main(), so the exercised code path is the production one.
import json
import sys

from rhodawk.tools import scope_compiler as sc  # PYTHONPATH=<pep> from the handler

args = sys.argv[1:]
if args[:2] == ["-m", "rhodawk.tools.scope_compiler"]:
    args = args[2:]

# Local hackerone.com fixture program: one page of structured scope
# (*.acme.example + api.acme.example eligible for submission,
# vault.acme.example excluded), a policy Markdown that exercises the
# deterministic compiler (clickjacking excluded class, max_rps 30), and
# exactly-matching handle semantics for any other program (team: null ->
# ProgramNotFoundError -> exit 1, exercised by the failure test).
_FIXTURE_GRAPHQL = {
    "data": {
        "team": {
            "name": "Acme Corp",
            "handle": "acme-corp",
            "offers_bounties": True,
            "policy": (
                "# Acme Corp Bug Bounty\n\n"
                "In scope: web properties on the following assets.\n\n"
                "Out of scope: clickjacking findings are not eligible for "
                "submission and will not be awarded.\n\n"
                "Please respect the rate limit: maximum RPS 30.\n"
            ),
            "structured_scopes": {
                "pageInfo": {"hasNextPage": False, "endCursor": None},
                "nodes": [
                    {
                        "asset_identifier": "*.acme.example",
                        "asset_type": "URL",
                        "eligible_for_submission": True,
                        "eligible_for_bounty": True,
                        "max_severity": "high",
                        "instruction": "Main marketing site.",
                    },
                    {
                        "asset_identifier": "api.acme.example",
                        "asset_type": "URL",
                        "eligible_for_submission": True,
                        "eligible_for_bounty": False,
                        "max_severity": "critical",
                        "instruction": "Public API.",
                    },
                    {
                        "asset_identifier": "vault.acme.example",
                        "asset_type": "URL",
                        "eligible_for_submission": False,
                        "eligible_for_bounty": False,
                        "max_severity": "",
                        "instruction": "Admin console.",
                    },
                ],
            },
        }
    }
}


def fake_graphql(query, variables=None, timeout=sc.DEFAULT_TIMEOUT):
    """Stand-in for sc._graphql_request: fixture response, zero network."""
    handle = (variables or {}).get("handle", "")
    if handle == "acme-corp":
        return json.loads(json.dumps(_FIXTURE_GRAPHQL))
    # Any other handle: the program does not exist on the platform.
    return {"data": {"team": None}}


sc._graphql_request = fake_graphql
sys.exit(sc.main(args))
