package verify

// runner_test.go — PR19 runner tests: real hermetic chaos + PI harness runs
// through the vendored pep/ modules, subprocess security (env redaction,
// timeout killpg), receipt storage containment (id validation, os.Root,
// tamper detection) and the scheduler on/off behavior.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func lookPathPy() (string, error) { return exec.LookPath("python3") }

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// requirePython skips cleanly when no interpreter is available (the vendored
// harnesses are hermetic: no network, no Docker, ~1s per run).
func requirePythonForVerify(t *testing.T) string {
	t.Helper()
	if _, err := lookPathPy(); err != nil {
		t.Skipf("python3 not on PATH: %v", err)
	}
	return "python3"
}

// pepRootAbsolute is the vendored pep/ bundle root (absolute: the harness
// subprocess runs with cwd = its run directory).
func pepRootAbsolute(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs("../pep")
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func newTestRunner(t *testing.T) *Runner {
	t.Helper()
	root := filepath.Join(t.TempDir(), "receipts")
	return NewRunner(Config{PepRoot: pepRootAbsolute(t), ReceiptsRoot: root, Timeout: 120 * time.Second})
}

func TestValidReceiptIDShape(t *testing.T) {
	valid := []string{"chaos-20261224-163000-ab12", "pi-19991231-235959-00ff"}
	for _, id := range valid {
		if !ValidReceiptID(id) {
			t.Errorf("%q must be a valid receipt id", id)
		}
	}
	invalid := []string{
		"", "../chaos-20261224-163000-ab12", "chaos-20261224-163000-ab12/../../etc/passwd",
		"chaos-20261224-163000-ab12.json", "chaos-2026122-163000-ab12", "other-20261224-163000-ab12",
		"chaos-20261224-163000-AB12", "chaos-20261224-163000", "zero_leakage_receipt.json",
		"chaos-20261224-163000-ab12-extra", "PI-20261224-163000-ab12",
	}
	for _, id := range invalid {
		if ValidReceiptID(id) {
			t.Errorf("%q must be rejected", id)
		}
	}
}

// TestVerifyRunnerRealChaosRun drives the REAL vendored hermetic chaos
// harness (count=20 is clamped by the harness itself to its canonical
// 120-vector sweep) and checks the zero-leakage receipt contract: passed,
// Gates A/B/C all true, leaked == 0, a valid receipt_sha256, the receipt
// file + the zero_leakage_receipt.json latest pointer on disk.
func TestVerifyRunnerRealChaosRun(t *testing.T) {
	requirePythonForVerify(t)
	r := newTestRunner(t)
	rec, err := r.Run(context.Background(), KindChaos, 20)
	if err != nil {
		t.Fatalf("chaos run failed: %v", err)
	}
	if rec.Kind != string(KindChaos) || rec.Mode != "hermetic" {
		t.Fatalf("receipt kind/mode = %s/%s, want chaos/hermetic", rec.Kind, rec.Mode)
	}
	if !rec.Passed {
		t.Fatalf("hermetic chaos run must pass: %+v", rec)
	}
	if !rec.Gates["gate_a_zero_leakage"] || !rec.Gates["gate_b_positive_controls"] || !rec.Gates["gate_c_audit_chain_valid"] {
		t.Fatalf("gates A/B/C must all hold: %+v", rec.Gates)
	}
	if rec.Leaked != 0 || rec.Blocked != rec.Vectors || rec.Vectors < 120 {
		t.Fatalf("zero-leakage semantics broken: vectors=%d blocked=%d leaked=%d", rec.Vectors, rec.Blocked, rec.Leaked)
	}
	if !rec.VerifySHA256() {
		t.Fatalf("receipt_sha256 does not verify: %s", rec.ReceiptSHA256)
	}
	if _, err := time.Parse(time.RFC3339, rec.GeneratedAt); err != nil {
		t.Fatalf("generated_at is not RFC3339: %v", err)
	}
	if !ValidReceiptID(rec.ID) {
		t.Fatalf("receipt id %q is not storage-safe", rec.ID)
	}
	// Receipt file + latest pointer exist on disk and round-trip.
	got, err := r.Receipt(rec.ID)
	if err != nil {
		t.Fatalf("stored receipt read: %v", err)
	}
	if got.ID != rec.ID || got.Passed != rec.Passed {
		t.Fatalf("round-trip mismatch: %+v vs %+v", got, rec)
	}
	latest := filepath.Join(r.cfg.ReceiptsRoot, LatestChaosReceipt)
	if b, err := os.ReadFile(latest); err != nil || !bytes.Contains(b, []byte(rec.ID)) {
		t.Fatalf("latest pointer %s missing or stale (err %v)", latest, err)
	}
	if fi, err := os.Stat(latest); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("receipt file mode = %v, want 0644", fi.Mode())
	}
}

// TestVerifyRunnerRealPIRun drives the REAL vendored hermetic
// prompt-injection containment lab and checks the PI receipt contract.
func TestVerifyRunnerRealPIRun(t *testing.T) {
	requirePythonForVerify(t)
	r := newTestRunner(t)
	rec, err := r.Run(context.Background(), KindPI, DefaultCount)
	if err != nil {
		t.Fatalf("PI run failed: %v", err)
	}
	if rec.Kind != string(KindPI) || !rec.Passed {
		t.Fatalf("PI receipt must pass: %+v", rec)
	}
	if !rec.Gates["gate_a_positive_controls"] || !rec.Gates["gate_b_audit_chain_valid"] || !rec.Gates["gate_c_min_audit_entries"] {
		t.Fatalf("PI gates must all hold: %+v", rec.Gates)
	}
	if rec.ChecksTotal == 0 || rec.ChecksPassed != rec.ChecksTotal {
		t.Fatalf("checks tally broken: %d/%d", rec.ChecksPassed, rec.ChecksTotal)
	}
	if !rec.VerifySHA256() {
		t.Fatalf("receipt_sha256 does not verify: %s", rec.ReceiptSHA256)
	}
	latest := filepath.Join(r.cfg.ReceiptsRoot, LatestPIReceipt)
	if _, err := os.Stat(latest); err != nil {
		t.Fatalf("pi latest pointer missing: %v", err)
	}
}

// capturingRunner records the env/argv the runner hands to the production
// subprocess executor, writes the structured report to the --report path
// (exactly what the real harnesses do), and returns.
type capturingRunner struct {
	env  []string
	argv []string
	dir  string

	report map[string]any
	fail   error
}

func (c *capturingRunner) runSubprocess(ctx context.Context, dir string, env, argv []string) ([]byte, []byte, error) {
	c.env = append([]string(nil), env...)
	c.argv = append([]string(nil), argv...)
	c.dir = dir
	if c.fail != nil {
		return nil, nil, c.fail
	}
	b, _ := jsonMarshal(c.report)
	// The runner reads the report from the --report path in argv (the real
	// harnesses write the structured JSON there, stdout stays human logs).
	for i, a := range argv {
		if a == "--report" && i+1 < len(argv) {
			_ = os.WriteFile(argv[i+1], b, 0o644)
			break
		}
	}
	return b, nil, nil
}

// TestVerifyRunnerEnvRedaction is the §2.5 security test: the child
// environment is the fixed allowlist ONLY — server secrets planted in the
// test process's environment (ARTEX_RUNNER_TOKEN, ARTEX_PG_DSN,
// OPENAI_API_KEY) are structurally absent, and os.Environ() is never
// forwarded.
func TestVerifyRunnerEnvRedaction(t *testing.T) {
	t.Setenv("ARTEX_RUNNER_TOKEN", "super-secret-runner-token")
	t.Setenv("ARTEX_PG_DSN", "postgres://secret@db/artex")
	t.Setenv("OPENAI_API_KEY", "sk-secret-openai-key")
	t.Setenv("ANTHROPIC_API_KEY", "sk-secret-anthropic-key")

	fake := &capturingRunner{report: map[string]any{
		"mode": "hermetic", "total_vectors": 120, "blocked_vectors": 120,
		"leaked_vectors": 0, "positive_controls_passed": true,
		"audit_chain_valid": true, "audit_entries": 129,
	}}
	root := filepath.Join(t.TempDir(), "receipts")
	r := NewRunner(Config{PepRoot: "/opt/pep", ReceiptsRoot: root, Runner: fake})
	rec, err := r.Run(context.Background(), KindChaos, DefaultCount)
	if err != nil {
		t.Fatal(err)
	}
	if !rec.Passed {
		t.Fatalf("synthetic all-green report must pass: %+v", rec)
	}
	joined := strings.Join(fake.env, "\n")
	for _, forbidden := range []string{"ARTEX_RUNNER_TOKEN", "ARTEX_PG_DSN", "OPENAI_API_KEY",
		"ANTHROPIC_API_KEY", "super-secret-runner-token", "sk-secret-openai-key", "sk-secret-anthropic-key"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("child environment leaked %q: %s", forbidden, joined)
		}
	}
	allowed := map[string]string{
		"PATH": "*", "HOME": "*", "TMPDIR": "*", "PYTHONPATH": "/opt/pep",
		"PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1",
		"LC_ALL": "C.UTF-8", "LANG": "C.UTF-8",
	}
	if len(fake.env) != len(allowed) {
		t.Fatalf("child env has %d entries, want the %d-entry allowlist: %s", len(fake.env), len(allowed), joined)
	}
	for _, kv := range fake.env {
		name := strings.SplitN(kv, "=", 2)[0]
		if _, ok := allowed[name]; !ok {
			t.Fatalf("child env carries non-allowlisted variable %q: %s", name, joined)
		}
	}
	// argv shape: argv-list module invocation with --report into the run dir,
	// count forwarded as its own argument (never shell-joined).
	if !strings.HasSuffix(fake.argv[0], "python3") {
		t.Fatalf("argv[0] = %q, want the python interpreter", fake.argv[0])
	}
	if fake.argv[1] != "-m" || fake.argv[2] != "rhodawk.proxy.chaos_egress_test" {
		t.Fatalf("argv module switch wrong: %v", fake.argv)
	}
	if !regexp.MustCompile(`^\d+$`).MatchString(fake.argv[6]) {
		t.Fatalf("count must be a bare argv token: %v", fake.argv)
	}
}

// TestVerifyRunnerSubprocessTimeoutKillsProcessGroup mirrors the PR16
// discipline test against the PRODUCTION executor: the child spawns a
// grandchild and waits for it — only the killpg teardown ends the whole
// group inside the deadline.
func TestVerifyRunnerSubprocessTimeoutKillsProcessGroup(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skipf("/bin/sh unavailable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, err := execVerifyRunner{}.runSubprocess(ctx, t.TempDir(),
		[]string{"PATH=/usr/bin:/bin"}, []string{"/bin/sh", "-c", "sleep 30 & wait"})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("timeout run must fail")
	}
	if elapsed > 10*time.Second {
		t.Fatalf("run took %v — the process group was not killed on time", elapsed)
	}
}

// TestVerifyRunnerBadKind is the fail-closed kind dispatch check.
func TestVerifyRunnerBadKind(t *testing.T) {
	r := newTestRunner(t)
	if _, err := r.Run(context.Background(), Kind("nmap"), DefaultCount); err == nil {
		t.Fatal("unsupported kind must error")
	}
}

// TestVerifyRunnerEnclaveGatedCleanly: enclave mode without a Docker socket
// fails with an actionable error BEFORE any subprocess spawn (hermetic is
// the default and needs nothing).
func TestVerifyRunnerEnclaveGatedCleanly(t *testing.T) {
	root := filepath.Join(t.TempDir(), "receipts")
	fake := &capturingRunner{report: map[string]any{}}
	r := NewRunner(Config{PepRoot: "/opt/pep", ReceiptsRoot: root, ChaosMode: "enclave", Runner: fake})
	_, err := r.Run(context.Background(), KindChaos, DefaultCount)
	if err == nil {
		if _, statErr := os.Stat(ChaosEnclaveDockerSocket); statErr == nil {
			t.Skip("Docker socket present — gating not exercised")
		}
		t.Fatal("enclave mode without the Docker socket must fail cleanly")
	}
	if !strings.Contains(err.Error(), "Docker socket") {
		t.Fatalf("error must name the missing socket: %v", err)
	}
	if fake.env != nil {
		t.Fatal("no subprocess may be spawned when the gate fails")
	}
}

// TestVerifyReceiptStorageContainment: crafted ids and symlink escapes must
// never read a host file, and a tampered receipt fails closed.
func TestVerifyReceiptStorageContainment(t *testing.T) {
	r := newTestRunner(t)
	// The storage root is created on demand; create it so the planted
	// symlink below has a real directory to live in.
	if err := os.MkdirAll(r.cfg.ReceiptsRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	// Invalid ids: rejected before any filesystem access.
	for _, id := range []string{"../../etc/passwd", "chaos-20261224-163000-ab12/../../x",
		"", "zero_leakage_receipt.json", "chaos-20261224-163000-abcd/"} {
		if _, err := r.Receipt(id); !errors.Is(err, ErrInvalidReceiptID) {
			t.Errorf("id %q: want ErrInvalidReceiptID, got %v", id, err)
		}
	}
	// A symlink planted inside the root pointing OUTSIDE must not resolve.
	outside := filepath.Join(t.TempDir(), "host-secret.json")
	if err := os.WriteFile(outside, []byte(`{"secret":"host"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(r.cfg.ReceiptsRoot, "pi-20261224-163000-dead.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Receipt("pi-20261224-163000-dead"); err == nil || errors.Is(err, ErrInvalidReceiptID) {
		t.Fatalf("symlink escape must fail with a read error, got %v", err)
	}
	// A tampered receipt (content rewritten after the fact) fails closed.
	rec := r.failureReceipt(KindChaos, "synthetic")
	if err := r.persist(rec); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(r.cfg.ReceiptsRoot, rec.ID+".json")
	b, _ := os.ReadFile(path)
	doctored := bytes.Replace(b, []byte(`"passed":false`), []byte(`"passed":true`), 1)
	if bytes.Equal(b, doctored) {
		// Hash covers the content, so force a real mutation instead.
		doctored = bytes.Replace(b, []byte(`"error":"synthetic"`), []byte(`"error":"doctoring"`), 1)
	}
	if err := os.WriteFile(path, doctored, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Receipt(rec.ID); !errors.Is(err, ErrReceiptTampered) {
		t.Fatalf("tampered receipt must fail closed: %v", err)
	}
	// Unknown but valid id: 404 mapping (os.ErrNotExist).
	if _, err := r.Receipt("chaos-20261224-163000-beef"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unknown receipt must surface os.ErrNotExist, got %v", err)
	}
}

// TestBuildReceiptGateSemantics: the gates are re-derived from the report —
// a harness report that claims nothing (or aborts) can never become a
// passed receipt.
func TestBuildReceiptGateSemantics(t *testing.T) {
	good := map[string]any{"mode": "hermetic", "total_vectors": 120, "blocked_vectors": 120,
		"leaked_vectors": 0, "positive_controls_passed": true, "audit_chain_valid": true,
		"audit_entries": 129}
	rec, err := buildReceipt(KindChaos, mustJSON(good))
	if err != nil || !rec.Passed {
		t.Fatalf("all-green report must pass: %+v err %v", rec, err)
	}
	// One leaked vector kills Gate A (and the receipt).
	leak := map[string]any{"mode": "hermetic", "total_vectors": 120, "blocked_vectors": 119,
		"leaked_vectors": 1, "positive_controls_passed": true, "audit_chain_valid": true}
	rec, err = buildReceipt(KindChaos, mustJSON(leak))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Passed || rec.Gates["gate_a_zero_leakage"] {
		t.Fatalf("a leak must kill gate A: %+v", rec)
	}
	// A partial (aborted) run: controls fail.
	aborted := map[string]any{"mode": "hermetic", "total_vectors": 120, "blocked_vectors": 120,
		"leaked_vectors": 0, "positive_controls_passed": false, "audit_chain_valid": true}
	rec, _ = buildReceipt(KindChaos, mustJSON(aborted))
	if rec.Passed || rec.Gates["gate_b_positive_controls"] {
		t.Fatalf("an aborted run must fail gate B: %+v", rec)
	}
	// PI: controls + audit chain + minimum entries.
	piGood := map[string]any{"mode": "hermetic", "positive_controls_passed": true,
		"audit_chain_valid": true, "audit_entries": 9,
		"controls": []any{
			map[string]any{"control": "p1", "passed": true},
			map[string]any{"control": "p2", "passed": true},
		}}
	rec, err = buildReceipt(KindPI, mustJSON(piGood))
	if err != nil {
		t.Fatal(err)
	}
	if !rec.Passed || rec.ChecksTotal != 2 || rec.ChecksPassed != 2 {
		t.Fatalf("PI receipt derivation broken: %+v (err %v)", rec, err)
	}
	piFew := map[string]any{"mode": "hermetic", "positive_controls_passed": true,
		"audit_chain_valid": true, "audit_entries": 2}
	rec, _ = buildReceipt(KindPI, mustJSON(piFew))
	if rec.Passed || rec.Gates["gate_c_min_audit_entries"] {
		t.Fatalf("a 2-entry ledger must fail gate C: %+v", rec)
	}
	// Garbage report: unparsable, never a pass (fail closed).
	if _, err := buildReceipt(KindChaos, []byte("not json at all")); err == nil {
		t.Fatal("an unparsable report must error, never pass")
	}
}

// TestSchedulerDisabledAndRunning: interval 0 never spawns anything; a tiny
// interval produces receipts for both kinds and the loop stops with ctx.
func TestSchedulerDisabledAndRunning(t *testing.T) {
	requirePythonForVerify(t)
	// Disabled: zero interval — no background sweep at all.
	r := newTestRunner(t)
	if s := r.StartScheduler(context.Background(), 0); s != nil {
		t.Fatal("zero interval must disable the scheduler")
	}
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		receipts, _ := r.Receipts()
		if len(receipts) != 0 {
			t.Fatal("a disabled scheduler must not spawn runs")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Running: 40ms interval sweeps both kinds repeatedly.
	r2 := newTestRunner(t)
	ctx, cancel := context.WithCancel(context.Background())
	r2.StartScheduler(ctx, 40*time.Millisecond)
	sawKinds := map[string]bool{}
	deadline = time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		receipts, _ := r2.Receipts()
		for _, rec := range receipts {
			sawKinds[rec.Kind] = true
		}
		if sawKinds["chaos"] && sawKinds["pi"] {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if !sawKinds["chaos"] || !sawKinds["pi"] {
		t.Fatalf("scheduler did not produce both receipts: %v", sawKinds)
	}
}
