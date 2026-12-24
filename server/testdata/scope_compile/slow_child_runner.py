#!/usr/bin/env python3
# Test-only slow runner for POST /api/scope/compile timeout tests
# (server/scope_compile_test.go, Stage 2 PR7).
#
# Records its own PID and a spawned grandchild's PID, then sleeps well past
# the test's compile deadline. The Go test asserts that AFTER the handler
# returns 504 both PIDs are gone — proving the process-group teardown
# (Setpgid + killpg) killed the whole subtree, not just the direct child.
import json
import os
import subprocess
import time

# Next to this script (the Go test's own temp dir — persists after the
# handler removes the compile staging tree on timeout).
child = subprocess.Popen(["sleep", "60"])
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "slow_pids.json"), "w", encoding="utf-8") as fh:
    json.dump({"self": os.getpid(), "child": child.pid}, fh)
time.sleep(60)
