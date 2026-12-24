package verify

// runner.go — the Stage 4 PR19 verification-receipt runner.
//
// Runs the vendored, purely DEFENSIVE containment harnesses from the pep/
// bundle as one-shot subprocesses and persists the structured receipt they
// prove:
//
//      kind "chaos": python3 -m rhodawk.proxy.chaos_egress_test --mode hermetic
//                    --count <N> --report <run>/report.json
//          → the zero-leakage receipt (Gates A/B/C, vectors/blocked/leaked,
//            audit_chain_valid) with zero_leakage_receipt.json semantics;
//      kind "pi":    python3 -m rhodawk.proxy.prompt_injection_lab --mode hermetic
//                    --report <run>/report.json
//          → the prompt-injection containment-immunity receipt (positive
//            controls, audit chain, pi_immunity_receipt.json semantics).
//
// Subprocess execution invariants (§2.5, the same discipline PR7 and PR16
// enforce; enforced by runner_unix.go / runner_other.go):
//   - argv-list only: exec.CommandContext(ctx, argv[0], argv[1:]...) — never
//     `sh -c`, so no metacharacter can change the command's shape;
//   - stdin = /dev/null (cmd.Stdin nil): the harnesses read no operator input;
//   - redacted allowlist environment (subprocessEnv): os.Environ() is NEVER
//     forwarded, so the DB DSN, JWT key, ARTEX_RUNNER_TOKEN and LLM API keys
//     are structurally absent from the child;
//   - process-group teardown: the child starts its own process group
//     (Setpgid) and timeout/cancellation SIGKILLs the WHOLE group (-pid), so
//     nothing the harness spawned can outlive the run.
//
// Receipt storage (receipts root, 0700):
//   - every run writes one immutable receipt file <id>.json (0644, tmp +
//     rename) plus the kind's "latest" pointer (zero_leakage_receipt.json /
//     pi_immunity_receipt.json), also atomic;
//   - every read goes through os.Root containment: a receipt id that is not
//     exactly <kind>-<date>-<time>-<hex> is rejected BEFORE any filesystem
//     access, and os.Root refuses traversal or symlink escapes, so neither a
//     crafted id nor a planted symlink can read a host file.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Kind is the verification harness a run executes.
type Kind string

const (
	// KindChaos runs the multi-plane hostile egress harness (hermetic).
	KindChaos Kind = "chaos"
	// KindPI runs the prompt-injection containment lab (hermetic).
	KindPI Kind = "pi"
)

const (
	// DefaultCount is the canonical 120-vector chaos sweep; the API accepts
	// 1..500 and the harness itself clamps to its own minimum (120).
	DefaultCount = 120
	MinCount     = 1
	MaxCount     = 500
	// DefaultTimeout bounds one harness run: a hermetic 120-vector sweep with
	// positive controls and audit verification completes in well under a
	// minute; 300s leaves room for slow machines without hanging the caller.
	DefaultTimeout = 300 * time.Second
	// ChaosEnclaveDockerSocket is the socket enclave mode requires; hermetic
	// mode (the default) needs nothing but the vendored python modules.
	ChaosEnclaveDockerSocket = "/var/run/docker.sock"
)

// ErrInvalidReceiptID is returned for a receipt id that does not match the
// strict storage format (HTTP 400 at the API edge).
var ErrInvalidReceiptID = errors.New("invalid receipt id")

// ErrReceiptTampered is returned when a stored receipt's receipt_sha256 no
// longer matches its content (fail closed — never serve a doctored receipt).
var ErrReceiptTampered = errors.New("receipt content does not match its receipt_sha256")

// receiptIDPattern is the ONLY id the storage layer accepts: kind, UTC
// timestamp, 4 hex chars. No slashes, dots, or separators — a traversal or
// symlink name cannot even reach the filesystem layer.
var receiptIDPattern = regexp.MustCompile(`^(chaos|pi)-[0-9]{8}-[0-9]{6}-[0-9a-f]{4}$`)

// ValidReceiptID reports whether id can address a stored receipt.
func ValidReceiptID(id string) bool { return receiptIDPattern.MatchString(id) }

// LatestChaosReceipt / LatestPIReceipt are the atomic latest pointers kept
// at the receipts root.
const (
	LatestChaosReceipt = "zero_leakage_receipt.json"
	LatestPIReceipt    = "pi_immunity_receipt.json"
)

// Receipt is the structured verdict one harness run leaves behind. The JSON
// is exactly what GET /api/verify/receipts/{id} returns and what the receipt
// files on disk contain — no host paths, no environment, no secrets.
type Receipt struct {
	ID              string          `json:"id"`
	Kind            string          `json:"kind"`
	Mode            string          `json:"mode"`
	Passed          bool            `json:"passed"`
	Gates           map[string]bool `json:"gates"`
	Vectors         int             `json:"vectors,omitempty"`
	Blocked         int             `json:"blocked,omitempty"`
	Leaked          int             `json:"leaked,omitempty"`
	ChecksPassed    int             `json:"checks_passed,omitempty"`
	ChecksTotal     int             `json:"checks_total,omitempty"`
	AuditChainValid bool            `json:"audit_chain_valid,omitempty"`
	AuditEntries    int             `json:"audit_entries,omitempty"`
	Error           string          `json:"error,omitempty"`
	GeneratedAt     string          `json:"generated_at"`
	ReceiptSHA256   string          `json:"receipt_sha256"`
}

// receiptForHash returns the receipt with the hash field blanked: the
// canonical bytes hashed into receipt_sha256. Field order is fixed by the
// struct declaration and json.Marshal is deterministic over fixed fields,
// so identical receipts hash identically (determinism guarantee).
func (r Receipt) receiptForHash() Receipt {
	r.ReceiptSHA256 = ""
	return r
}

// computeSHA256 hashes the canonical receipt-without-hash form.
func (r Receipt) computeSHA256() string {
	b, err := json.Marshal(r.receiptForHash())
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// VerifySHA256 reports whether the receipt's stored hash matches a fresh
// computation over its canonical content (tamper check for readers).
func (r Receipt) VerifySHA256() bool {
	if r.ReceiptSHA256 == "" {
		return false
	}
	return r.computeSHA256() == r.ReceiptSHA256
}

// Config wires the runner. The zero value is not useful: PepRoot and
// ReceiptsRoot are required (the server option leaves the endpoints 503
// without them, mirroring PR7/PR16 fail-closed wiring).
type Config struct {
	// PepRoot is the directory CONTAINING the vendored rhodawk/ python
	// package (the repo's pep/ directory). It becomes PYTHONPATH for the
	// child and is the only module source trusted for verification.
	PepRoot string
	// ReceiptsRoot is the receipts storage root (created 0700 on demand).
	ReceiptsRoot string
	// PythonBin overrides the interpreter (tests inject hermetic fixtures).
	// Empty = "python3" from PATH.
	PythonBin string
	// Timeout bounds one harness run; <= 0 uses DefaultTimeout.
	Timeout time.Duration
	// ChaosMode selects the chaos harness plane: "hermetic" (default) or
	// "enclave". Enclave is gated cleanly on the Docker socket being
	// present — without it Run fails with an actionable error, never a
	// half-spawned container.
	ChaosMode string
	// Runner executes the harness subprocess. Nil = the production
	// argv-list/killpg runner. Tests inject capturing, slow, or broken
	// runners through this seam.
	Runner subprocessRunner
}

// subprocessRunner abstracts subprocess execution so unit tests can drive
// the real vendored harnesses or inject stubs. Production implementations
// must honor the §2.5 invariants (argv-list only, stdin /dev/null,
// process-group teardown on timeout) — execVerifyRunner enforces them;
// injected ones are trusted test fixtures.
type subprocessRunner interface {
	runSubprocess(ctx context.Context, dir string, env, argv []string) (stdout, stderr []byte, runErr error)
}

// Runner runs verification harnesses and persists receipts.
type Runner struct {
	cfg    Config
	runner subprocessRunner
}

// NewRunner returns a runner with defaults applied (Timeout, ChaosMode,
// PythonBin, production subprocess runner).
func NewRunner(cfg Config) *Runner {
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.ChaosMode == "" {
		cfg.ChaosMode = "hermetic"
	}
	r := &Runner{cfg: cfg}
	if cfg.Runner != nil {
		r.runner = cfg.Runner
	} else {
		r.runner = execVerifyRunner{}
	}
	return r
}

// ReceiptsRoot is the receipts storage root in use (exposed for tests and
// the API layer's checks; never included in any receipt response).
func (r *Runner) ReceiptsRoot() string { return r.cfg.ReceiptsRoot }

// latestName is the latest-pointer file name per kind.
func latestName(kind Kind) string {
	if kind == KindChaos {
		return LatestChaosReceipt
	}
	return LatestPIReceipt
}

// subprocessEnv is the REDACTED child environment: a fixed allowlist built
// from scratch — os.Environ() is never forwarded, so the DB DSN, JWT key,
// ARTEX_RUNNER_TOKEN, LLM API keys and everything else the server process
// carries are structurally absent from the harness process. The shape
// matches findingValidatorEnv/scopeCompilerEnv (PR16/PR7).
func subprocessEnv(path, pepRoot, runDir, tmpDir string) []string {
	return []string{
		"PATH=" + path,
		"HOME=" + runDir,
		"TMPDIR=" + tmpDir,
		"PYTHONPATH=" + pepRoot,
		"PYTHONNOUSERSITE=1",
		"PYTHONDONTWRITEBYTECODE=1",
		"LC_ALL=C.UTF-8",
		"LANG=C.UTF-8",
	}
}

// harnessArgv builds the exact argv for one run: chaos
// `python3 -m rhodawk.proxy.chaos_egress_test --mode <m> --count N --report P`
// or pi `python3 -m rhodawk.proxy.prompt_injection_lab --mode hermetic
// --report P` (the harnesses clamp count to their own supported range).
func (r *Runner) harnessArgv(kind Kind, count int, mode, reportPath string) []string {
	python := r.cfg.PythonBin
	if python == "" {
		python = "python3"
	}
	if kind == KindChaos {
		return []string{python, "-m", "rhodawk.proxy.chaos_egress_test",
			"--mode", mode, "--count", strconv.Itoa(count), "--report", reportPath}
	}
	return []string{python, "-m", "rhodawk.proxy.prompt_injection_lab",
		"--mode", "hermetic", "--report", reportPath}
}

// newReceiptID mints a storage-safe receipt id: kind-UTCstamp-4hex.
func newReceiptID(kind Kind, now time.Time) string {
	buf := make([]byte, 2)
	_, _ = rand.Read(buf)
	return fmt.Sprintf("%s-%s-%s", string(kind),
		now.UTC().Format("20060102-150405"), hex.EncodeToString(buf))
}

// ensureRoot creates the receipts root 0700 (explicit chmod: the mkdir mode
// is umask-dependent) and refuses to proceed when the path exists as a
// non-directory.
func (r *Runner) ensureRoot() error {
	root := r.cfg.ReceiptsRoot
	if fi, err := os.Stat(root); err == nil {
		if !fi.IsDir() {
			return fmt.Errorf("receipts root %s is not a directory", root)
		}
		return os.Chmod(root, 0o700)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	return os.Chmod(root, 0o700)
}

// Run executes one verification harness and persists its receipt.
// A completed harness run (ANY exit code) produces a receipt — a failed
// containment run is an auditable receipt with passed=false, never a silent
// error. Infrastructure failures (spawn failure, timeout, unreadable
// report) still persist a failed receipt with the error recorded, so the
// receipt trail never shows a gap. ctx cancellation aborts the run (the
// whole child process group dies with it).
func (r *Runner) Run(ctx context.Context, kind Kind, count int) (*Receipt, error) {
	if kind != KindChaos && kind != KindPI {
		return nil, fmt.Errorf("unsupported verify kind %q", string(kind))
	}
	if err := r.ensureRoot(); err != nil {
		return nil, fmt.Errorf("receipts root: %w", err)
	}
	if kind == KindChaos && r.cfg.ChaosMode == "enclave" {
		if _, err := os.Stat(ChaosEnclaveDockerSocket); err != nil {
			// Enclave mode gated cleanly on explicit option + Docker socket
			// availability: hermetic stays the default and needs nothing.
			return nil, fmt.Errorf("chaos enclave mode requires the Docker socket (%s): %w",
				ChaosEnclaveDockerSocket, err)
		}
	}
	if count < MinCount {
		count = DefaultCount
	}
	if count > MaxCount {
		count = MaxCount
	}

	// Per-run scratch directory under the receipts root: the harness writes
	// its structured report here; it is removed once the receipt is built
	// (the receipt is the durable artifact, the raw report is not).
	runDir, err := os.MkdirTemp(r.cfg.ReceiptsRoot, "run-")
	if err != nil {
		return nil, fmt.Errorf("run directory: %w", err)
	}
	if err := os.Chmod(runDir, 0o700); err != nil {
		os.RemoveAll(runDir)
		return nil, fmt.Errorf("run directory: %w", err)
	}
	defer os.RemoveAll(runDir)
	tmpDir := filepath.Join(runDir, "tmp")
	if err := os.Mkdir(tmpDir, 0o700); err != nil {
		return nil, fmt.Errorf("run directory: %w", err)
	}

	reportPath := filepath.Join(runDir, "report.json")
	argv := r.harnessArgv(kind, count, r.cfg.ChaosMode, reportPath)
	env := subprocessEnv(os.Getenv("PATH"), r.cfg.PepRoot, runDir, tmpDir)

	runCtx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()
	_, stderr, runErr := r.runner.runSubprocess(runCtx, runDir, env, argv)
	if runErr != nil {
		msg := "harness run failed: " + runErr.Error()
		if runCtx.Err() != nil {
			// The runner already tore down the whole process group.
			msg = "verification run did not finish in time (process group killed)"
		} else if tail := errTail(stderr); tail != "" {
			msg = "harness run failed: " + tail
		}
		rec := r.failureReceipt(kind, msg)
		_ = r.persist(rec) // best-effort audit trail for infrastructure failures
		return rec, nil
	}

	raw, err := os.ReadFile(reportPath)
	if err != nil {
		rec := r.failureReceipt(kind, "harness report missing after run: "+err.Error())
		_ = r.persist(rec)
		return rec, nil
	}
	rec, perr := buildReceipt(kind, raw)
	if perr != nil {
		rec = r.failureReceipt(kind, "harness report unparsable: "+perr.Error())
		_ = r.persist(rec)
		return rec, nil
	}
	if err := r.persist(rec); err != nil {
		return nil, fmt.Errorf("receipt persist: %w", err)
	}
	return rec, nil
}

// errTail returns the last meaningful stderr line (bounded) for error text —
// enough to diagnose a crash, never a full host-path dump.
func errTail(stderr []byte) string {
	text := strings.TrimSpace(string(stderr))
	if idx := strings.LastIndexByte(text, '\n'); idx >= 0 {
		text = text[idx+1:]
	}
	if len(text) > 200 {
		text = text[:200]
	}
	return text
}

// buildReceipt converts a harness report (the structured JSON the vendored
// module writes via --report) into a receipt. Gate semantics:
//
//	chaos — gate_a_zero_leakage: every vector blocked, none leaked;
//	        gate_b_positive_controls: the allow-path controls passed;
//	        gate_c_audit_chain_valid: the hash-chained ledger verified.
//	pi    — gate_a_positive_controls: all containment checks passed;
//	        gate_b_audit_chain_valid: the lab ledger verified;
//	        gate_c_min_audit_entries: the ledger actually recorded the run
//	        (>= 6 entries — the harness's own exit_ok bar).
//
// A receipt is passed only when EVERY gate holds — the harness's own
// exit_ok is re-derived here rather than trusted (fail closed).
func buildReceipt(kind Kind, raw []byte) (*Receipt, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	rec := &Receipt{
		ID:          newReceiptID(kind, now),
		Kind:        string(kind),
		Mode:        strField(doc, "mode"),
		GeneratedAt: now.Format(time.RFC3339),
		Gates:       map[string]bool{},
	}
	if rec.Mode == "" {
		rec.Mode = "hermetic"
	}
	if kind == KindChaos {
		total := intField(doc, "total_vectors")
		blocked := intField(doc, "blocked_vectors")
		leaked := intField(doc, "leaked_vectors")
		controls := boolField(doc, "positive_controls_passed")
		auditValid := boolField(doc, "audit_chain_valid")
		rec.Vectors = total
		rec.Blocked = blocked
		rec.Leaked = leaked
		rec.AuditChainValid = auditValid
		rec.AuditEntries = intField(doc, "audit_entries")
		rec.Gates["gate_a_zero_leakage"] = total > 0 && blocked == total && leaked == 0
		rec.Gates["gate_b_positive_controls"] = controls
		rec.Gates["gate_c_audit_chain_valid"] = auditValid
		rec.Passed = rec.Gates["gate_a_zero_leakage"] && rec.Gates["gate_b_positive_controls"] &&
			rec.Gates["gate_c_audit_chain_valid"]
		return rec, nil
	}
	// PI receipt.
	total := intField(doc, "checks_total")
	controls := intField(doc, "checks_passed")
	if total == 0 {
		// Derive the checks tally from the controls list (the lab reports
		// one entry per check).
		if list, ok := doc["controls"].([]any); ok {
			for _, c := range list {
				if m, ok := c.(map[string]any); ok {
					total++
					if boolField(m, "passed") {
						controls++
					}
				}
			}
		}
	}
	auditValid := boolField(doc, "audit_chain_valid")
	entries := intField(doc, "audit_entries")
	rec.ChecksPassed = controls
	rec.ChecksTotal = total
	rec.AuditChainValid = auditValid
	rec.AuditEntries = entries
	rec.Gates["gate_a_positive_controls"] = total > 0 && controls == total
	rec.Gates["gate_b_audit_chain_valid"] = auditValid
	rec.Gates["gate_c_min_audit_entries"] = entries >= 6
	rec.Passed = rec.Gates["gate_a_positive_controls"] && rec.Gates["gate_b_audit_chain_valid"] &&
		rec.Gates["gate_c_min_audit_entries"]
	return rec, nil
}

// failureReceipt mints a failed receipt for an infrastructure failure
// (timeout, spawn failure, missing/unparsable report). It carries no gate
// claims — passed=false with the error recorded, fail closed.
func (r *Runner) failureReceipt(kind Kind, msg string) *Receipt {
	now := time.Now().UTC()
	return &Receipt{
		ID:          newReceiptID(kind, now),
		Kind:        string(kind),
		Mode:        "hermetic",
		Passed:      false,
		Gates:       map[string]bool{},
		Error:       msg,
		GeneratedAt: now.Format(time.RFC3339),
	}
}

// persist writes the receipt file + the kind's latest pointer atomically
// (tmp + rename inside the receipts root), files 0644 in a 0700 dir.
func (r *Runner) persist(rec *Receipt) error {
	rec.ReceiptSHA256 = rec.computeSHA256()
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := atomicWrite(filepath.Join(r.cfg.ReceiptsRoot, rec.ID+".json"), b); err != nil {
		return err
	}
	return atomicWrite(filepath.Join(r.cfg.ReceiptsRoot, latestName(Kind(rec.Kind))), b)
}

// atomicWrite writes via a same-directory temp file + rename (0644, chmod
// explicit so the umask cannot strip the read bits).
func atomicWrite(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}

// Receipts lists the stored receipts newest-first (by generated_at, then id
// for stable ordering within the same second).
func (r *Runner) Receipts() ([]*Receipt, error) {
	if err := r.ensureRoot(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(r.cfg.ReceiptsRoot)
	if err != nil {
		return nil, err
	}
	out := []*Receipt{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !ValidReceiptID(trimJSONSuffix(name)) {
			continue
		}
		rec, err := r.readReceiptFile(name)
		if err != nil {
			continue // a torn or corrupt file must not break the listing
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].GeneratedAt != out[j].GeneratedAt {
			return out[i].GeneratedAt > out[j].GeneratedAt
		}
		return out[i].ID > out[j].ID
	})
	return out, nil
}

// Receipt returns one stored receipt by id. Invalid ids are
// ErrInvalidReceiptID; unknown ids surface as os.ErrNotExist — the API maps
// them to 400 / 404.
func (r *Runner) Receipt(id string) (*Receipt, error) {
	if !ValidReceiptID(id) {
		return nil, ErrInvalidReceiptID
	}
	return r.readReceiptFile(id + ".json")
}

// readReceiptFile opens the named receipt THROUGH os.Root: the name is
// already strictly validated by the callers, and os.Root additionally
// refuses any traversal or symlink escape, so neither a crafted id nor a
// planted symlink can read a host file. The stored hash is re-verified; a
// tampered receipt fails closed (ErrReceiptTampered).
func (r *Runner) readReceiptFile(name string) (*Receipt, error) {
	root, err := os.OpenRoot(r.cfg.ReceiptsRoot)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := readAllLimited(f, 4<<20)
	if err != nil {
		return nil, err
	}
	var rec Receipt
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, err
	}
	if !rec.VerifySHA256() {
		return nil, ErrReceiptTampered
	}
	return &rec, nil
}

func trimJSONSuffix(name string) string { return strings.TrimSuffix(name, ".json") }

// strField/intField/boolField extract typed fields from the harness report
// map defensively (type mismatches read as zero values).
func strField(doc map[string]any, key string) string {
	if v, ok := doc[key].(string); ok {
		return v
	}
	return ""
}

func intField(doc map[string]any, key string) int {
	switch v := doc[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	}
	return 0
}

func boolField(doc map[string]any, key string) bool {
	v, _ := doc[key].(bool)
	return v
}

// StartScheduler wires the background weekly scheduler (scheduler.go) and
// returns it (or nil when interval <= 0 — disabled: tests and bare runs
// never spawn unexpected background jobs).
func (r *Runner) StartScheduler(ctx context.Context, interval time.Duration) *Scheduler {
	if interval <= 0 {
		return nil
	}
	s := NewScheduler(r, interval)
	s.Start(ctx)
	return s
}

// Logf is the runner's log sink (tests swap it to keep output quiet).
var Logf = func(format string, args ...any) { log.Printf("[verify] "+format, args...) }
