#!/usr/bin/env python3
# Test-only capture runner for POST /api/scope/compile env-redaction tests
# (server/scope_compile_test.go, Stage 2 PR7).
#
# Invoked by the PRODUCTION runner (ScopeCompilerConfig.PythonBin -> this
# script) so the test observes the child process exactly as the real
# compiler would receive it: environment, argv and stdin. It dumps the
# capture as JSON next to the staging directory ($HOME — the handler anchors
# HOME inside the 0700 staging dir) and exits 0.
#
# The os.read(0, 1) probe doubles as the /dev/null stdin check: with
# cmd.Stdin == nil (the documented /dev/null discipline) it returns b''
# immediately; if stdin were ever an open pipe, this script would block and
# the test's compile timeout would fire instead — the test then fails.
import json
import os
import sys

capture = {
    "env": dict(os.environ),
    "argv": sys.argv,
    "stdin": repr(os.read(0, 1)),
}
# Next to this script (the Go test's own temp dir — persists after the
# handler removes the compile staging tree on failure).
target = os.path.join(os.path.dirname(os.path.abspath(__file__)), "child_capture.json")
with open(target, "w", encoding="utf-8") as fh:
    json.dump(capture, fh, indent=2, sort_keys=True)

# A deliberately invalid compiler summary: the handler must fail closed
# (502 SCOPE_COMPILER_TAMPERED) on stdout it cannot verify — asserted by the
# test — while the capture file carries the actual assertions.
print("{}")
