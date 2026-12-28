package sandbox

// PR3 tests for the canonical CompiledScopeManifest builder. The golden test
// runs the actual vendored Python contract (pep/rhodawk/contracts/scope.py)
// and requires byte-for-byte hash equality with Go, plus a 1-byte tamper
// failing loudly in BOTH implementations.

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// pepGoldenManifestSource is the vendored pep/ directory, relative to this
// package's directory (go test runs with CWD = sandbox/).
const pepGoldenManifestSource = "../pep"

// manifestInputGolden mirrors the smoke fixture geometry so the golden test
// exercises exactly the fields the PEP ships with. Note the mixed case:
// Python's _normalize_patterns never lower-cases or rewrites patterns — they
// pass through trimmed, deduped and sorted, verbatim — so the Go builder
// must preserve "*.Inscope.Example" exactly as written.
func manifestInputGolden() ScopeManifestInput {
	return ScopeManifestInput{
		Handle:           "  SmokeProgram ",
		ProgramName:      "Stage 1 Phase A smoke scope (golden)",
		Sources:          []string{"platform-stage1-phaseA-smoke"},
		ScopeDomains:     []string{"*.Inscope.Example", "  api.inscope.example  ", "", "*.cloudflare.com"},
		DenyRules:        []DenyRule{{Kind: "exact_domain", Pattern: "excluded.inscope.example"}, {Kind: "exact_ip", Pattern: "10.0.0.5"}},
		MaxRPS:           5,
		GeneratedAt:      "2026-12-16T15:45:20Z",
		MandatoryHeaders: map[string]string{"X-Platform-Scope": "smoke"},
	}
}

func TestBuildCompiledScopeManifestNormalizesLikePython(t *testing.T) {
	m, err := BuildCompiledScopeManifest(manifestInputGolden())
	if err != nil {
		t.Fatal(err)
	}
	// Handle is trimmed and lower-cased (scope.py __post_init__).
	if m.ProgramHandle != "smokeprogram" {
		t.Fatalf("program_handle = %q, want %q", m.ProgramHandle, "smokeprogram")
	}
	// Patterns: trimmed, deduped, sorted; case and native "*." verbatim.
	wantAllow := []string{"*.Inscope.Example", "*.cloudflare.com", "api.inscope.example"}
	if !slicesEqual(m.AllowPatterns, wantAllow) {
		t.Fatalf("allow_patterns = %v, want %v", m.AllowPatterns, wantAllow)
	}
	// Denylist wins; the IP deny rule has no manifest form (it stays enforced
	// by the egress proxy policy in front of the PEP).
	wantExclude := []string{"excluded.inscope.example"}
	if !slicesEqual(m.ExcludePatterns, wantExclude) {
		t.Fatalf("exclude_patterns = %v, want %v", m.ExcludePatterns, wantExclude)
	}
	if m.SchemaVersion != "1.0" || m.AuthMode != "keyless_public" {
		t.Fatalf("schema/auth = %q/%q, want 1.0/keyless_public", m.SchemaVersion, m.AuthMode)
	}
	if m.GeneratedAt != "2026-12-16T15:45:20Z" {
		t.Fatalf("generated_at = %q, want the pinned UTC value", m.GeneratedAt)
	}
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestCompiledScopeManifestFloatRenderingMatchesPython(t *testing.T) {
	cases := map[float64]string{
		5:    "5.0",
		2.5:  "2.5",
		0.1:  "0.1",
		0:    "0.0",
		123:  "123.0",
		1e-4: "0.0001",
		1e-5: "1e-05",
		1e16: "1e+16",
		1e15: "1000000000000000.0",
	}
	for in, want := range cases {
		raw, err := canonicalJSON(map[string]any{"v": pyFloat(in)})
		if err != nil {
			t.Fatalf("pyFloat(%v): %v", in, err)
		}
		if got := string(raw); got != `{"v":`+want+`}` {
			t.Errorf("pyFloat(%v) rendered %s, want %s", in, got, want)
		}
	}
}

func TestBuildCompiledScopeManifestIsDeterministic(t *testing.T) {
	a, err := BuildCompiledScopeManifest(manifestInputGolden())
	if err != nil {
		t.Fatal(err)
	}
	b, err := BuildCompiledScopeManifest(manifestInputGolden())
	if err != nil {
		t.Fatal(err)
	}
	if a.ManifestSHA256 == "" || a.ManifestSHA256 != b.ManifestSHA256 {
		t.Fatalf("same input produced different hashes: %s vs %s", a.ManifestSHA256, b.ManifestSHA256)
	}
	changed := manifestInputGolden()
	changed.GeneratedAt = "2026-12-17T00:00:00Z"
	c, err := BuildCompiledScopeManifest(changed)
	if err != nil {
		t.Fatal(err)
	}
	if c.ManifestSHA256 == a.ManifestSHA256 {
		t.Fatal("a changed generated_at must change the hash (it is hashed content)")
	}
}

// runPythonScopeCheck invokes the vendored Python contract against a staged
// manifest: load(path, require_valid_hash=True) + instance integrity, prints
// the manifest_sha256. Skipped only when python3 is genuinely unavailable.
func runPythonScopeCheck(t *testing.T, manifestPath string) (string, error) {
	t.Helper()
	script := `
import sys, json
sys.path.insert(0, sys.argv[1])
from rhodawk.contracts.scope import CompiledScopeManifest
m = CompiledScopeManifest.load(sys.argv[2], require_valid_hash=True)
if not m.verify_integrity():
    raise SystemExit("reconstructed instance failed integrity (normalization is not stable)")
print(m.manifest_sha256)
`
	cmd := exec.Command("python3", "-I", "-c", script, pepGoldenManifestSource, manifestPath)
	var out, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errBuf
	if err := cmd.Run(); err != nil {
		if _, lookErr := exec.LookPath("python3"); lookErr != nil {
			t.Skip("python3 not available for the Go<->Python golden test")
		}
		return "", errors.New("python check failed: " + err.Error() + ": " + errBuf.String())
	}
	return strings.TrimSpace(out.String()), nil
}

func TestPEPManifestGoldenGoPythonHashEquality(t *testing.T) {
	m, err := BuildCompiledScopeManifest(manifestInputGolden())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), PEPManifestFile)
	if err := WriteManifestFile(path, m); err != nil {
		t.Fatal(err)
	}
	// Go's own verifier (the same derivation Python's load() does) agrees.
	goSHA, err := VerifyManifestFile(path)
	if err != nil {
		t.Fatalf("Go verification of the staged manifest: %v", err)
	}
	if goSHA != m.ManifestSHA256 {
		t.Fatalf("Go re-derived hash %s != built %s", goSHA, m.ManifestSHA256)
	}
	// The real contract: the vendored Python loads it with the same hash,
	// byte-for-byte, with require_valid_hash=True.
	pySHA, err := runPythonScopeCheck(t, path)
	if err != nil {
		t.Fatalf("python CompiledScopeManifest.load rejected the Go manifest: %v", err)
	}
	if pySHA != m.ManifestSHA256 {
		t.Fatalf("python manifest_sha256 %s != go %s (canonical JSON is not byte-compatible)", pySHA, m.ManifestSHA256)
	}
}

func TestPEPManifestOneByteTamperFailsBothImplementations(t *testing.T) {
	m, err := BuildCompiledScopeManifest(manifestInputGolden())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), PEPManifestFile)
	if err := WriteManifestFile(path, m); err != nil {
		t.Fatal(err)
	}
	// One byte: 'e' -> 'E' inside program_handle, BOOT->B00T style. Same
	// length, same JSON validity, different content.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(raw, []byte("smokeprogram"), []byte("smokEprogram"), 1)
	if bytes.Equal(tampered, raw) {
		t.Fatal("tamper did not change the file")
	}
	if err := os.WriteFile(path, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyManifestFile(path); err == nil {
		t.Fatal("Go verification accepted a 1-byte tampered manifest")
	} else if !strings.Contains(err.Error(), "manifest_sha256 mismatch") {
		t.Fatalf("tamper error should name the mismatch, got: %v", err)
	}
	// Python must refuse too (require_valid_hash=True raises ValueError).
	if _, err := runPythonScopeCheck(t, path); err == nil {
		t.Fatal("python load accepted a 1-byte tampered manifest")
	}
}

func TestVerifyManifestFileRefusesMissingHashField(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nohash.json")
	if err := os.WriteFile(path, []byte(`{"schema_version":"1.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyManifestFile(path); err == nil {
		t.Fatal("a manifest without manifest_sha256 must not verify")
	}
}

// TestStageTaskPEPManifestReuseStableHash: identical scope reuses the staged
// manifest (stable hash across execs), a changed scope regenerates, and a
// tampered staging is regenerated, never reused.
func TestStageTaskPEPManifestReuseStableHash(t *testing.T) {
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root})
	sha1, err := b.stageTaskPEPManifest("42", []string{"xxx.com"}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	sha2, err := b.stageTaskPEPManifest("42", []string{"xxx.com"}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sha1 != sha2 {
		t.Fatalf("unchanged scope regenerated the manifest: %s != %s", sha1, sha2)
	}
	manifestPath := filepath.Join(b.localPEPDir("42"), PEPManifestFile)
	fi, err := os.Stat(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("staged manifest mode = %v, want 0644 (container-readable)", fi.Mode().Perm())
	}
	sha3, err := b.stageTaskPEPManifest("42", []string{"yyy.com"}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sha3 == sha1 {
		t.Fatal("a changed scope must regenerate the manifest (new hash)")
	}
	// A tampered staging is regenerated (fail closed, never reused).
	if err := os.WriteFile(manifestPath, []byte("{\"tampered\":true}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sha4, err := b.stageTaskPEPManifest("42", []string{"yyy.com"}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sha4 != sha3 {
		t.Fatalf("tampered staging was not regenerated: %s != %s", sha4, sha3)
	}
}

// ── PR9: bound compiled manifests ───────────────────────────────────────────

// sealedTestManifest builds a deterministic compiled manifest (pinned
// generated_at) and returns its canonical staged bytes + SHA-256, the exact
// shape POST /api/scope/compile persists and a task binds to.
func sealedTestManifest(t *testing.T, handle string, allow []string, excludes ...string) ([]byte, string) {
	t.Helper()
	patterns := append([]string{}, allow...)
	deny := make([]DenyRule, 0, len(excludes))
	for _, e := range excludes {
		deny = append(deny, DenyRule{Kind: "exact_domain", Pattern: e})
	}
	m, err := BuildCompiledScopeManifest(ScopeManifestInput{
		Handle:       handle,
		AuthMode:     "keyless_public",
		Sources:      []string{"scope-compiler-test"},
		ScopeDomains: patterns,
		DenyRules:    deny,
		MaxRPS:       5,
		GeneratedAt:  "2026-12-24T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := m.MarshalCompact()
	if err != nil {
		t.Fatal(err)
	}
	return raw, m.ManifestSHA256
}

// TestStageTaskPEPManifestSealedVerbatimPreservesHash: staging a bound
// manifest with no extra overlay exclusions writes the sealed bytes VERBATIM
// (byte-identical, same manifest_sha256) and the vendored Python contract
// loads the staged file with require_valid_hash=True.
func TestStageTaskPEPManifestSealedVerbatimPreservesHash(t *testing.T) {
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root})
	raw, boundSHA := sealedTestManifest(t, "acme-corp", []string{"*.acme.example", "api.acme.example"}, "vault.acme.example")
	sha, err := b.stageTaskPEPManifest("9", []string{"*.acme.example"}, nil, nil, &SealedScopeManifest{Bytes: raw, SHA256: boundSHA})
	if err != nil {
		t.Fatalf("stage sealed manifest: %v", err)
	}
	if sha != boundSHA {
		t.Fatalf("staged hash %s != bound hash %s (verbatim staging must preserve it)", sha, boundSHA)
	}
	staged, err := os.ReadFile(filepath.Join(b.localPEPDir("9"), PEPManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(staged, raw) {
		t.Fatal("verbatim staging changed the sealed bytes")
	}
	if fi, err := os.Stat(filepath.Join(b.localPEPDir("9"), PEPManifestFile)); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("staged manifest mode = %v, want 0644", fi.Mode().Perm())
	}
	// Reuse: the same binding restages nothing (stable hash).
	sha2, err := b.stageTaskPEPManifest("9", []string{"*.acme.example"}, nil, nil, &SealedScopeManifest{Bytes: raw, SHA256: boundSHA})
	if err != nil || sha2 != boundSHA {
		t.Fatalf("reuse restaged or changed the hash: sha2=%s err=%v", sha2, err)
	}
	// The vendored Python contract accepts the staged file, byte-for-byte.
	pySHA, err := runPythonScopeCheck(t, filepath.Join(b.localPEPDir("9"), PEPManifestFile))
	if err != nil {
		t.Fatalf("python CompiledScopeManifest.load rejected the sealed manifest: %v", err)
	}
	if pySHA != boundSHA {
		t.Fatalf("python hash %s != bound %s", pySHA, boundSHA)
	}
}

// TestStageTaskPEPManifestSealedTamperFailsClosed: one flipped byte in the
// sealed bytes, or a hash field that disagrees with the bytes, must refuse to
// stage anything — the PEP/worker never start (fail closed, no fallback).
func TestStageTaskPEPManifestSealedTamperFailsClosed(t *testing.T) {
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root})
	raw, boundSHA := sealedTestManifest(t, "acme-corp", []string{"*.acme.example"})

	tampered := append([]byte{}, raw...)
	tampered[len(tampered)/2] ^= 0x20
	if _, err := b.stageTaskPEPManifest("t1", []string{"*.acme.example"}, nil, nil, &SealedScopeManifest{Bytes: tampered, SHA256: boundSHA}); err == nil {
		t.Fatal("a one-byte tampered sealed manifest must fail closed")
	}
	// Structurally valid bytes, wrong expected hash.
	if _, err := b.stageTaskPEPManifest("t2", []string{"*.acme.example"}, nil, nil, &SealedScopeManifest{Bytes: raw, SHA256: strings.Repeat("0", 64)}); err == nil {
		t.Fatal("sealed bytes that do not hash to the expected SHA-256 must fail closed")
	}
	// Nothing was staged for either task.
	for _, id := range []string{"t1", "t2"} {
		if _, err := os.Stat(filepath.Join(b.localPEPDir(id), PEPManifestFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("task %s staged an artifact despite the tamper", id)
		}
	}
}

// TestStageTaskPEPManifestSealedOverlayMerge: task-level deny rules add
// exclusions the compiled manifest does not have. Denylist wins: the merged
// manifest re-seals deterministically (every other field preserved), the
// excluded host is removed from allow_patterns, the vendored Python policy
// engine blocks it at Gate 1 with EXPLICIT_SCOPE_EXCLUSION, and the audit
// ledger entry for the block verifies.
func TestStageTaskPEPManifestSealedOverlayMerge(t *testing.T) {
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root})
	raw, boundSHA := sealedTestManifest(t, "acme-corp", []string{"*.acme.example", "api.acme.example"}, "vault.acme.example")

	overlay := DenyRule{Kind: "exact_domain", Pattern: "api.acme.example"}
	sha, err := b.stageTaskPEPManifest("77", []string{"*.acme.example"}, nil, []DenyRule{overlay}, &SealedScopeManifest{Bytes: raw, SHA256: boundSHA})
	if err != nil {
		t.Fatalf("stage merged manifest: %v", err)
	}
	if sha == boundSHA {
		t.Fatal("an overlay exclusion must re-seal the manifest (new hash)")
	}
	stagedPath := filepath.Join(b.localPEPDir("77"), PEPManifestFile)
	staged, err := os.ReadFile(stagedPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(staged, &doc); err != nil {
		t.Fatal(err)
	}
	excludes, _ := doc["exclude_patterns"].([]any)
	want := map[string]bool{"vault.acme.example": false, "api.acme.example": false}
	for _, e := range excludes {
		if s, ok := e.(string); ok {
			want[s] = true
		}
	}
	for k, hit := range want {
		if !hit {
			t.Fatalf("exclude_patterns = %v, missing merged exclusion %q", excludes, k)
		}
	}
	allows, _ := doc["allow_patterns"].([]any)
	for _, a := range allows {
		if a == "api.acme.example" {
			t.Fatalf("denylist must win: %q still in allow_patterns %v", a, allows)
		}
	}
	// Deterministic: the same binding + overlay re-seals to the same hash.
	sha2, err := b.stageTaskPEPManifest("77", []string{"*.acme.example"}, nil, []DenyRule{overlay}, &SealedScopeManifest{Bytes: raw, SHA256: boundSHA})
	if err != nil || sha2 != sha {
		t.Fatalf("merged staging was not reused deterministically: sha2=%s err=%v", sha2, err)
	}
	// Rebinding the task to a different manifest must regenerate.
	raw2, bound2 := sealedTestManifest(t, "acme-corp", []string{"*.acme.example", "api.acme.example"}, "vault.acme.example", "extra.acme.example")
	sha3, err := b.stageTaskPEPManifest("77", []string{"*.acme.example"}, nil, []DenyRule{overlay}, &SealedScopeManifest{Bytes: raw2, SHA256: bound2})
	if err != nil {
		t.Fatalf("restage after rebind: %v", err)
	}
	if sha3 == sha {
		t.Fatal("a rebound manifest must regenerate the staging (new hash)")
	}

	// The vendored Python policy engine enforces the merge at Gate 1 and the
	// block lands in a hash-chained audit ledger that verifies.
	auditPath := filepath.Join(b.localPEPDir("77"), "audit", "audit_chain.jsonl")
	script := `
import sys, json, os
sys.path.insert(0, sys.argv[1])
from pathlib import Path
from rhodawk.proxy.config import ProxyConfig
from rhodawk.proxy.policy import ProxyPolicyEngine
from rhodawk.proxy.audit import AuditChainWriter
manifest_path = sys.argv[2]
audit_path = sys.argv[3]
cfg = ProxyConfig(manifest_path=Path(manifest_path), audit_log_path=Path(audit_path),
                  fsync_audit=False)
policy = ProxyPolicyEngine(cfg)
d = policy.evaluate_l4_connect("api.acme.example", 443)
print(json.dumps({"allowed": d.allowed, "reason": d.reason, "matched_rule": d.extra.get("matched_rule", "")}))
w = AuditChainWriter(audit_path, manifest_sha256=policy.manifest.manifest_sha256,
                     program_handle=policy.manifest.program_handle, fsync=False)
entry = w.write("BLOCK", d.reason, plane="l4", host="api.acme.example",
                method="", path="")
print(json.dumps(entry.get("curr_hash", "")))
`
	cmd := exec.Command("python3", "-I", "-c", script, pepGoldenManifestSource, stagedPath, auditPath)
	var out, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errBuf
	if err := cmd.Run(); err != nil {
		if _, lookErr := exec.LookPath("python3"); lookErr != nil {
			t.Skip("python3 not available for the Go<->Python policy test")
		}
		t.Fatalf("python policy check failed: %v: %s", err, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("unexpected python output: %q (%s)", out.String(), errBuf.String())
	}
	var decision struct {
		Allowed     bool   `json:"allowed"`
		Reason      string `json:"reason"`
		MatchedRule string `json:"matched_rule"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &decision); err != nil {
		t.Fatalf("decision is not JSON: %v", err)
	}
	if decision.Allowed || !strings.HasPrefix(decision.Reason, "EXPLICIT_SCOPE_EXCLUSION:") ||
		decision.MatchedRule != "api.acme.example" {
		t.Fatalf("overlay-excluded host was not blocked at Gate 1: %+v", decision)
	}
	result, err := VerifyAuditChainFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Valid {
		t.Fatalf("audit ledger failed verification: %+v", result)
	}
	if result.Counts["BLOCK"] != 1 {
		t.Fatalf("audit ledger BLOCK count = %d, want 1 (%+v)", result.Counts["BLOCK"], result)
	}
}

// TestPEPManifestAuditLedgerHashParity is the L5 contract: the audit ledger's
// manifest_sha256 is byte-for-byte the canonical hash Postgres
// scope_manifests records, and the optional manifest_file_sha256 second field
// chains through both runtimes identically.
func TestPEPManifestAuditLedgerHashParity(t *testing.T) {
	m, err := BuildCompiledScopeManifest(manifestInputGolden())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), PEPManifestFile)
	if err := WriteManifestFile(path, m); err != nil {
		t.Fatal(err)
	}
	goSHA, err := VerifyManifestFile(path)
	if err != nil {
		t.Fatalf("Go verification of the staged manifest: %v", err)
	}
	fileBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fileSum := fmt.Sprintf("%x", sha256.Sum256(fileBytes))

	ledger := filepath.Join(t.TempDir(), "audit_chain.jsonl")
	script := `
import sys, hashlib
sys.path.insert(0, sys.argv[1])
from rhodawk.contracts.scope import CompiledScopeManifest
from rhodawk.proxy.audit import AuditChainWriter
m = CompiledScopeManifest.load(sys.argv[2], require_valid_hash=True)
if m.manifest_sha256 != sys.argv[4]:
    raise SystemExit("python canonical hash %s != go hash %s" % (m.manifest_sha256, sys.argv[4]))
w = AuditChainWriter(sys.argv[3], manifest_sha256=m.manifest_sha256,
                     program_handle=m.program_handle,
                     manifest_file_sha256=m.manifest_file_sha256)
w.write("ALLOW", "parity probe", client_ip="127.0.0.1",
        method="GET", scheme="https", host="in.scope.example",
        port=443, path="/x", plane="http")
w.write("BLOCK", "parity probe 2", client_ip="127.0.0.1",
        method="GET", scheme="https", host="out.scope.example",
        port=443, path="/y", plane="http")
print(m.manifest_file_sha256)
`
	cmd := exec.Command("python3", "-I", "-c", script, pepGoldenManifestSource, path, ledger, goSHA)
	var out, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errBuf
	if err := cmd.Run(); err != nil {
		if _, lookErr := exec.LookPath("python3"); lookErr != nil {
			t.Skip("python3 not available for the Go<->Python audit parity test")
		}
		t.Fatalf("python audit-ledger parity run failed: %v: %s", err, errBuf.String())
	}
	pyFileSHA := strings.TrimSpace(out.String())
	if pyFileSHA != fileSum {
		t.Fatalf("python manifest_file_sha256 %s != raw staged byte hash %s", pyFileSHA, fileSum)
	}

	result, err := VerifyAuditChainFile(ledger)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Valid {
		t.Fatalf("Go verifier rejected the python-written ledger: %+v", result)
	}
	if len(result.ManifestSHA256s) != 1 || result.ManifestSHA256s[0] != goSHA {
		t.Fatalf("ledger manifest_sha256s = %v, want exactly [%s]", result.ManifestSHA256s, goSHA)
	}
	// The second field rode the chain through both runtimes: every entry
	// carries the raw staged byte hash.
	data, err := os.ReadFile(ledger)
	if err != nil {
		t.Fatal(err)
	}
	entries := 0
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var e map[string]any
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		entries++
		if got, _ := e["manifest_file_sha256"].(string); got != fileSum {
			t.Fatalf("entry manifest_file_sha256 = %q, want %q", got, fileSum)
		}
	}
	if entries != 2 {
		t.Fatalf("ledger has %d entries, want 2", entries)
	}
}

// TestPEPManifestLoadRejectsNonCanonicalContent pins the L5 fail-closed
// addition: a manifest whose embedded hash is consistent with its raw content
// but not with the canonical (normalized) form — i.e. exactly the file that
// would make audit_chain.jsonl's manifest_sha256 diverge from the platform's
// scope_manifests row — is refused by load(require_valid_hash=True).
func TestPEPManifestLoadRejectsNonCanonicalContent(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	// Canonical base: build + write through Go, then strip to raw JSON.
	m, err := BuildCompiledScopeManifest(manifestInputGolden())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, PEPManifestFile)
	if err := WriteManifestFile(path, m); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	// Un-sort the allow patterns (reverse them) and re-embed a hash consistent
	// with the raw content — the divergence the unification forbids.
	allows, _ := doc["allow_patterns"].([]any)
	if len(allows) < 2 {
		t.Fatalf("golden manifest needs >= 2 allow patterns, got %v", allows)
	}
	for i, j := 0, len(allows)-1; i < j; i, j = i+1, j-1 {
		allows[i], allows[j] = allows[j], allows[i]
	}
	doc["allow_patterns"] = allows
	delete(doc, "manifest_sha256")
	canon, err := json.Marshal(doc) // sorted keys, content as staged
	if err != nil {
		t.Fatal(err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(canon))
	// Assemble the forged file: canonical JSON + embedded raw-content hash.
	var doc2 map[string]any
	if err := json.Unmarshal(canon, &doc2); err != nil {
		t.Fatal(err)
	}
	doc2["manifest_sha256"] = sum
	out, err := json.MarshalIndent(doc2, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, '\n')
	forgedPath := filepath.Join(dir, "forged_"+PEPManifestFile)
	if err := os.WriteFile(forgedPath, out, 0o644); err != nil {
		t.Fatal(err)
	}
	script := `
import sys
sys.path.insert(0, sys.argv[1])
from rhodawk.contracts.scope import CompiledScopeManifest
try:
    CompiledScopeManifest.load(sys.argv[2], require_valid_hash=True)
except ValueError as exc:
    print("REJECTED:", str(exc)[:120])
    raise SystemExit(0)
print("ACCEPTED")
raise SystemExit(1)
`
	cmd := exec.Command("python3", "-I", "-c", script, pepGoldenManifestSource, forgedPath)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &outBuf, &errBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("python must reject the non-canonical manifest: %v: %s %s", err, outBuf.String(), errBuf.String())
	}
	if !strings.Contains(outBuf.String(), "REJECTED") {
		t.Fatalf("expected an explicit rejection, got: %s", outBuf.String())
	}
}
