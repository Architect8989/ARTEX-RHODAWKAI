package server

// scope_compile.go — POST /api/scope/compile (Stage 2, PR7).
//
// One-shot compilation of a bug-bounty program scope into the hash-sealed
// CompiledScopeManifest (pep/rhodawk/contracts/scope.py), via the vendored
// python compiler pep/rhodawk/tools/scope_compiler.py invoked as
//
//      python3 -m rhodawk.tools.scope_compiler <handle|--patterns ...> --output <staging> --json
//
// The endpoint owns the §2.1 security contract end to end:
//
//   - strict input validation (400): empty requests, shell metacharacters,
//     path traversal, NUL bytes and control characters in handle/platform are
//     rejected before any process is spawned; a 64 KiB MaxBytesReader caps
//     the request body like the other JSON handlers;
//   - subprocess execution invariants: argv-list exec only (never `sh -c`),
//     a REDACTED environment built from scratch (never os.Environ() — server
//     secrets such as the JWT key, ARTEX_PG_DSN, ARTEX_RUNNER_TOKEN or LLM
//     API keys are structurally absent), stdin = /dev/null, and
//     process-group teardown (Setpgid + killpg, scope_compile_unix.go) on
//     timeout or client cancellation;
//   - fail-closed verification: the compiler's stdout summary is parsed, the
//     manifest file is located inside the per-compile 0700 staging directory
//     (os.Root containment — a summary pointing anywhere else is tampering),
//     re-hashed with the canonical Go verifier sandbox.VerifyManifestFile,
//     and compared against BOTH the manifest's embedded manifest_sha256 and
//     the compiler's stdout summary hash (the CLI prints a 16-char prefix of
//     it, so the comparison is a prefix match on the Go-computed digest). Any
//     missing file, invalid JSON, verifier mismatch or disagreement answers
//     502 {"code": "SCOPE_COMPILER_TAMPERED"} — never an unverified fallback;
//   - no host filesystem leakage: error bodies carry fixed text plus the
//     compiler's own redacted reason (absolute paths stripped); success
//     reports the manifest as a staging-relative safe ID only.
//
// PR7 boundary: DB-free and self-contained (mirrors audit_verify.go) — no
// scope_manifests migration and no createTask/patchTask binding (PR8).
// Unwired deployments (zero-value ScopeCompilerConfig) answer 503.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Rhodawk-AI/platform/db"
	"github.com/Rhodawk-AI/platform/sandbox"
)

// scopeCompilerErrorCodes — the machine-readable "code" field of error
// bodies. SCOPE_COMPILER_TAMPERED is the §2.1 fail-closed signal: something
// between the compiler and this handler disagrees about the artifact bytes.
const (
	scopeCodeTampered    = "SCOPE_COMPILER_TAMPERED"
	scopeCodeFailed      = "SCOPE_COMPILER_FAILED"
	scopeCodeTimeout     = "SCOPE_COMPILER_TIMEOUT"
	scopeCodeUnavailable = "SCOPE_COMPILER_UNAVAILABLE"
)

const (
	// scopeCompilerDefaultTimeout bounds one compile (platform fetches are
	// the slow part; the module's own HTTP timeout is 20s per request).
	scopeCompilerDefaultTimeout = 90 * time.Second
	// scopeCompileMaxBodyBytes matches the JSON-body caps of the other
	// handlers (chatbridge_api.go, llm_policy_preview.go use 64 KiB).
	scopeCompileMaxBodyBytes = 64 << 10
	scopeCompileMaxHandleLen = 512
	// scopeCompileMaxPatternLen covers host, wildcard, host:port, CIDR and
	// host/path-prefix forms with headroom; 200 entries is far above any
	// real program's structured scope.
	scopeCompileMaxPatternLen = 256
	scopeCompileMaxPatterns   = 200
	// The staged manifest is a small JSON document; anything larger is not
	// a compiler output we are willing to parse.
	scopeManifestMaxBytes = 8 << 20
)

// ScopeCompilerConfig wires POST /api/scope/compile. The zero value keeps the
// endpoint disabled (503) so a deployment without the pep/ bundle never
// spawns processes. Applied with WithScopeCompiler.
type ScopeCompilerConfig struct {
	// PepRoot is the directory CONTAINING the vendored rhodawk/ python
	// package (the repo's pep/ directory). It becomes PYTHONPATH for the
	// child and is the only module source trusted for compilation.
	PepRoot string
	// StageRoot is the manifest staging root; every compile gets its own
	// os.MkdirTemp directory under it (0700, removed on failure).
	StageRoot string
	// PythonBin overrides the interpreter (tests inject hermetic fixture
	// runners). Empty = "python3" from PATH.
	PythonBin string
	// Timeout bounds one compile; <= 0 uses scopeCompilerDefaultTimeout.
	Timeout time.Duration
	// Runner executes the compiler subprocess. Nil = execScopeRunner (the
	// production argv-list/killpg runner). Tests inject capturing,
	// tampering or slow runners through this seam.
	Runner scopeCompilerRunner
}

// scopeCompilerRunner abstracts the subprocess execution so unit tests can
// inject stubs or drive the real vendored python module without live
// internet. Implementations must honor the §2.1 invariants (argv-list only,
// /dev/null stdin, process-group teardown) — the production one enforces
// them; injected ones are trusted test fixtures.
type scopeCompilerRunner interface {
	runCompile(ctx context.Context, dir string, env []string, argv []string) (stdout []byte, stderr []byte, runErr error)
}

// WithScopeCompiler wires the scope-compile endpoint (Stage 2, PR7).
func WithScopeCompiler(cfg ScopeCompilerConfig) Option {
	return func(s *Server) { s.scopeCompiler = cfg }
}

// scopeCompileRequest is the §2.1 request body. Unknown fields are rejected
// (strict decode) so a client cannot smuggle config past validation.
type scopeCompileRequest struct {
	Handle   string   `json:"handle"`
	Patterns []string `json:"patterns"`
	Excludes []string `json:"excludes"`
	Platform string   `json:"platform"`
}

// scopeCompilerSummary mirrors the compiler's stdout summary (the exact JSON
// compile_and_save / compile_from_patterns print). Only the fields this
// endpoint consumes are declared; the full set has extras (sources,
// max_rps, ...) that decoding may ignore.
type scopeCompilerSummary struct {
	ProgramHandle      string `json:"program_handle"`
	ProgramName        string `json:"program_name"`
	AuthMode           string `json:"auth_mode"`
	Manifest           string `json:"manifest"`
	Mirror             string `json:"mirror"`
	ManifestSHA256     string `json:"manifest_sha256"`
	AllowCount         int    `json:"allow_patterns"`
	ExcludeCount       int    `json:"exclude_patterns"`
	DriftCount         int    `json:"drift_count"`
	AuthFallbackReason string `json:"auth_fallback_reason"`
}

// scopeCompilePlatformAllowlist — request platforms this endpoint accepts.
// The compiler itself auto-detects the platform from the handle/URL; the
// request field is validated, echoed back and (for bare handles) documents
// the caller's intent. "manual" is the pattern-mode platform.
var scopeCompilePlatformAllowlist = map[string]struct{}{
	"hackerone": {}, "bugcrowd": {}, "intigriti": {}, "yeswehack": {}, "manual": {},
}

// scopeHandleCharset allows exactly the safe forms: bare handles
// ([A-Za-z0-9][A-Za-z0-9_-]*) and absolute platform program URLs
// (scheme://host/handle). Everything outside — shell metacharacters, NUL,
// control characters, whitespace, backslash, quotes, globs, @, &, |, ; — is
// structurally rejected. A leading dash can never become an argv flag; ".."
// is rejected separately below (path traversal).
var scopeHandleCharset = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]*$`)
var scopeBareHandleForm = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)
var scopePatternCharset = regexp.MustCompile(`^[A-Za-z0-9.*_:/-]+$`)
var scopeAbsolutePathRe = regexp.MustCompile(`(?:^|[\s'"=])/(?:[^\s'"|;&<>]*)/?`)

// scopeCompile handles POST /api/scope/compile.
func (s *Server) scopeCompile(w http.ResponseWriter, r *http.Request) {
	cfg := s.scopeCompiler
	if cfg.PepRoot == "" || cfg.StageRoot == "" {
		// Not wired up in this deployment: fail closed, spawn nothing.
		writeScopeCompileErr(w, http.StatusServiceUnavailable, scopeCodeUnavailable,
			"scope compiler is not configured on this deployment")
		return
	}
	runner := cfg.Runner
	if runner == nil {
		runner = execScopeRunner{}
	}
	pythonBin := cfg.PythonBin
	if pythonBin == "" {
		pythonBin = "python3"
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = scopeCompilerDefaultTimeout
	}

	req, ok := decodeScopeCompileRequest(w, r)
	if !ok {
		return
	}
	if !validateScopeCompileRequest(w, req) {
		return
	}

	// PR8: a fresh deployment may not have the staging root yet (data/
	// scope-staging is created by compose, but a bare binary is not) —
	// create it 0700 before MkdirTemp instead of failing with 500 ENOENT.
	if err := os.MkdirAll(cfg.StageRoot, 0o700); err != nil {
		writeScopeCompileErr(w, http.StatusInternalServerError, scopeCodeFailed,
			"cannot create the manifest staging root")
		return
	}
	if err := os.Chmod(cfg.StageRoot, 0o700); err != nil {
		writeScopeCompileErr(w, http.StatusInternalServerError, scopeCodeFailed,
			"cannot seal the manifest staging root")
		return
	}
	// Isolated per-compile output directory — 0700 enforced explicitly
	// (os.MkdirTemp's mode is umask-dependent; the staging contract is not).
	staging, err := os.MkdirTemp(cfg.StageRoot, "compile-")
	if err != nil {
		writeScopeCompileErr(w, http.StatusInternalServerError, scopeCodeFailed,
			"cannot create the manifest staging directory")
		return
	}
	if err := os.Chmod(staging, 0o700); err != nil {
		os.RemoveAll(staging)
		writeScopeCompileErr(w, http.StatusInternalServerError, scopeCodeFailed,
			"cannot seal the manifest staging directory")
		return
	}
	failed := true
	defer func() {
		if failed {
			os.RemoveAll(staging)
		}
	}()
	tmpDir := filepath.Join(staging, "tmp")
	if err := os.Mkdir(tmpDir, 0o700); err != nil {
		writeScopeCompileErr(w, http.StatusInternalServerError, scopeCodeFailed,
			"cannot prepare the manifest staging directory")
		return
	}

	outPath := filepath.Join(staging, sandbox.PEPManifestFile)
	argv := scopeCompilerArgv(pythonBin, req, outPath)
	env := scopeCompilerEnv(os.Getenv("PATH"), cfg.PepRoot, staging, tmpDir)

	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	stdout, stderr, runErr := runner.runCompile(ctx, staging, env, argv)
	if runErr != nil {
		if ctx.Err() != nil {
			// Cancelled client or deadline: the runner already tore down
			// the whole process group; nothing leaks.
			writeScopeCompileErr(w, http.StatusGatewayTimeout, scopeCodeTimeout,
				"scope compiler did not finish in time")
			return
		}
		writeScopeCompileFailure(w, stdout, stderr, runErr)
		return
	}

	summary, err := parseScopeCompilerSummary(stdout)
	if err != nil {
		// Fail closed: an unparsable summary cannot be verified, so it is
		// treated as tampering — never as a best-effort success.
		writeScopeCompileErr(w, http.StatusBadGateway, scopeCodeTampered,
			"scope compiler summary could not be verified")
		return
	}

	manifestPath, raw, verified := locateStagedManifest(w, cfg.StageRoot, staging, summary)
	if !verified {
		return
	}
	goHash, ok := verifyStagedManifest(w, manifestPath, raw, summary)
	if !ok {
		return
	}
	// Stage the artifact PEP-style: 0644 file inside the 0700 staging dir
	// (content hash is mode-independent; verification already passed).
	if err := os.Chmod(manifestPath.path, 0o644); err != nil {
		writeScopeCompileErr(w, http.StatusBadGateway, scopeCodeTampered,
			"compiled manifest could not be staged")
		return
	}

	failed = false
	// PR8: a verified manifest becomes an authority record. The row lands
	// only after the fail-closed verification above, so every
	// scope_manifests row carries a staged artifact whose SHA-256 the Go
	// verifier re-derived. DB-free deployments (and unit tests) skip this.
	manifestID := ""
	if s.m != nil && s.m.pg != nil {
		id, err := s.m.pg.CreateScopeManifest(r.Context(), db.ScopeManifest{
			ProgramHandle:  summary.ProgramHandle,
			Platform:       scopeCompilePlatform(req),
			AuthMode:       summary.AuthMode,
			ManifestSHA256: goHash,
			Path:           manifestPath.relID,
			AllowCount:     summary.AllowCount,
			ExcludeCount:   summary.ExcludeCount,
			DriftCount:     summary.DriftCount,
			CompiledBy:     s.approver(r),
		})
		if err != nil {
			// The artifact is verified but unrecorded: fail the request so a
			// client never binds to a manifest that has no authority row.
			writeScopeCompileErr(w, http.StatusInternalServerError, scopeCodeFailed,
				"compiled manifest could not be recorded")
			return
		}
		manifestID = id
	}
	resp := map[string]any{
		"program_handle":       summary.ProgramHandle,
		"platform":             scopeCompilePlatform(req),
		"auth_mode":            summary.AuthMode,
		"manifest_sha256":      goHash,
		"allow_count":          summary.AllowCount,
		"exclude_count":        summary.ExcludeCount,
		"drift_count":          summary.DriftCount,
		"auth_fallback_reason": summary.AuthFallbackReason,
		"manifest_path":        manifestPath.relID,
		"compiled_at":          time.Now().UTC().Format(time.RFC3339),
	}
	if manifestID != "" {
		resp["id"] = manifestID
	}
	writeJSON(w, http.StatusOK, resp)
}

// listScopeManifests handles GET /api/scope/manifests (PR8): the compiled
// manifests, newest first, without leaking raw host filesystem paths — the
// stored path is the staging-relative safe ID the compile response already
// reports. ?limit= caps the page (default 100, max 500).
func (s *Server) listScopeManifests(w http.ResponseWriter, r *http.Request) {
	pg, dbErr := s.scopeAuthorityDB()
	if dbErr != nil {
		writeScopeAuthorityErr(w, dbErr)
		return
	}
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 || n > 500 {
			writeScopeCompileErr(w, http.StatusBadRequest, scopeCodeFailed,
				"limit must be an integer between 1 and 500")
			return
		}
		limit = n
	}
	rows, err := pg.ListScopeManifests(r.Context(), limit)
	if err != nil {
		writeScopeCompileErr(w, http.StatusInternalServerError, scopeCodeFailed,
			"scope manifests could not be read")
		return
	}
	if rows == nil {
		rows = []db.ScopeManifest{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"manifests": rows, "count": len(rows)})
}

// decodeScopeCompileRequest applies the body size cap and the strict JSON
// decode. Every failure answers 400 (413 for the size cap) with a fixed body.
func decodeScopeCompileRequest(w http.ResponseWriter, r *http.Request) (*scopeCompileRequest, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, scopeCompileMaxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req scopeCompileRequest
	if err := dec.Decode(&req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeScopeCompileErr(w, http.StatusRequestEntityTooLarge, scopeCodeFailed,
				"request body too large")
			return nil, false
		}
		writeScopeCompileErr(w, http.StatusBadRequest, scopeCodeFailed,
			"invalid JSON request body")
		return nil, false
	}
	return &req, true
}

// validateScopeCompileRequest enforces the §2.1 input rules. Every rejection
// is 400 with a fixed message — no input echo, no host paths.
func validateScopeCompileRequest(w http.ResponseWriter, req *scopeCompileRequest) bool {
	bad := func(msg string) bool {
		writeScopeCompileErr(w, http.StatusBadRequest, scopeCodeFailed, msg)
		return false
	}
	req.Handle = strings.TrimSpace(req.Handle)
	req.Platform = strings.TrimSpace(strings.ToLower(req.Platform))
	if req.Handle == "" && len(req.Patterns) == 0 {
		return bad("empty request: pass a program handle or at least one allow pattern")
	}
	if len(req.Excludes) > 0 && len(req.Patterns) == 0 {
		return bad("exclude patterns require at least one allow pattern")
	}
	if err := validateScopeHandle(req.Handle); err != nil {
		return bad(err.Error())
	}
	if _, ok := scopeCompilePlatformAllowlist[req.Platform]; req.Platform != "" && !ok {
		return bad("unsupported platform")
	}
	if len(req.Patterns) > scopeCompileMaxPatterns || len(req.Excludes) > scopeCompileMaxPatterns {
		return bad("too many patterns")
	}
	for _, p := range append(append([]string{}, req.Patterns...), req.Excludes...) {
		if err := validateScopePattern(p); err != nil {
			return bad(err.Error())
		}
	}
	return true
}

// validateScopeHandle rejects shell metacharacters, path traversal, NUL
// bytes, control characters and flag-shaped handles with a fixed error.
func validateScopeHandle(handle string) error {
	if handle == "" {
		return nil // optional; pattern mode derives the handle
	}
	if len(handle) > scopeCompileMaxHandleLen {
		return errors.New("invalid program handle")
	}
	if !scopeHandleCharset.MatchString(handle) {
		return errors.New("invalid program handle")
	}
	if strings.Contains(handle, "..") {
		return errors.New("invalid program handle")
	}
	if strings.Contains(handle, "://") {
		u, err := url.Parse(handle)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") ||
			u.Host == "" || u.User != nil {
			return errors.New("invalid program handle")
		}
		return nil
	}
	// Bare handle form: a single token the python compiler accepts
	// (normalize_handle lower-cases before its own check).
	if !scopeBareHandleForm.MatchString(handle) {
		return errors.New("invalid program handle")
	}
	return nil
}

// validateScopePattern applies the same fail-closed charset discipline to
// allow/exclude patterns (wildcards, CIDR "/" and host:port ":" included).
func validateScopePattern(pattern string) error {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return errors.New("empty scope pattern")
	}
	if len(pattern) > scopeCompileMaxPatternLen {
		return errors.New("invalid scope pattern")
	}
	if !scopePatternCharset.MatchString(pattern) {
		return errors.New("invalid scope pattern")
	}
	if strings.Contains(pattern, "..") || strings.HasPrefix(pattern, "-") ||
		strings.HasPrefix(pattern, ".") {
		return errors.New("invalid scope pattern")
	}
	return nil
}

// scopeCompilerArgv builds the argv list. Positional data only — never a
// shell string — so no metacharacter can change the command shape.
func scopeCompilerArgv(pythonBin string, req *scopeCompileRequest, outPath string) []string {
	argv := []string{pythonBin, "-m", "rhodawk.tools.scope_compiler"}
	if len(req.Patterns) > 0 {
		for _, p := range req.Patterns {
			argv = append(argv, "--patterns", p)
		}
		for _, e := range req.Excludes {
			argv = append(argv, "--exclude", e)
		}
		if req.Handle != "" {
			argv = append(argv, "--handle", req.Handle)
		}
	} else {
		argv = append(argv, req.Handle)
	}
	return append(argv, "--output", outPath, "--json")
}

// scopeCompilerEnv builds the REDACTED child environment from scratch —
// never os.Environ(): server secrets (JWT key, ARTEX_PG_DSN,
// ARTEX_RUNNER_TOKEN, LLM API keys, ...) are structurally absent, and the
// safe_scanner_env discipline is a fixed allowlist:
//
//	PATH                    resolve tools inside the child
//	HOME / TMPDIR           anchored INSIDE the 0700 staging dir
//	RHODAWK_HOME            compiler data home (mirror writes stay in staging)
//	PYTHONPATH              the vendored pep module root
//	PYTHONNOUSERSITE=1      no user site-packages (no import games)
//	PYTHONDONTWRITEBYTECODE no __pycache__ writes into the vendored tree
//	LC_ALL / LANG           deterministic, locale-stable output
func scopeCompilerEnv(path, pepRoot, staging, tmpDir string) []string {
	return []string{
		"PATH=" + path,
		"HOME=" + staging,
		"TMPDIR=" + tmpDir,
		"RHODAWK_HOME=" + staging,
		"PYTHONPATH=" + pepRoot,
		"PYTHONNOUSERSITE=1",
		"PYTHONDONTWRITEBYTECODE=1",
		"LC_ALL=C.UTF-8",
		"LANG=C.UTF-8",
	}
}

// parseScopeCompilerSummary parses the compiler's stdout JSON summary. A
// summary missing any verification-critical field is an error (the caller
// answers 502 TAMPERED — fail closed).
func parseScopeCompilerSummary(stdout []byte) (*scopeCompilerSummary, error) {
	trimmed := bytes.TrimSpace(stdout)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("scope compiler did not print a JSON summary")
	}
	var summary scopeCompilerSummary
	if err := json.Unmarshal(trimmed, &summary); err != nil {
		return nil, err
	}
	if summary.ProgramHandle == "" || summary.AuthMode == "" ||
		summary.Manifest == "" || summary.ManifestSHA256 == "" {
		return nil, errors.New("scope compiler summary is missing required fields")
	}
	return &summary, nil
}

// stagedManifest is the os.Root-verified artifact handle: the absolute path
// (for the canonical verifier) plus the staging-relative safe ID (for the
// response — never a host path).
type stagedManifest struct {
	path  string
	relID string
}

// locateStagedManifest resolves the summary's manifest path INSIDE the
// per-compile staging directory with os.Root containment, and reports it to
// the client as a safe ID relative to the configured staging root (the
// random per-compile directory name + file name — never a host path). A
// summary pointing outside staging, a missing/oversized/non-regular file,
// or an unreadable artifact is tampering: 502 SCOPE_COMPILER_TAMPERED, no
// fallback.
func locateStagedManifest(w http.ResponseWriter, stageRoot, staging string, summary *scopeCompilerSummary) (stagedManifest, []byte, bool) {
	tampered := func(msg string) (stagedManifest, []byte, bool) {
		writeScopeCompileErr(w, http.StatusBadGateway, scopeCodeTampered, msg)
		return stagedManifest{}, nil, false
	}
	reported := strings.TrimSpace(summary.Manifest)
	if reported == "" {
		return tampered("compiler did not report a manifest path")
	}
	rel, err := filepath.Rel(staging, reported)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) ||
		filepath.Clean(rel) != rel {
		return tampered("compiler reported a manifest outside the staging directory")
	}
	rootHandle, err := os.OpenRoot(staging)
	if err != nil {
		return tampered("compiled manifest could not be located")
	}
	defer rootHandle.Close()
	f, err := rootHandle.Open(rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return tampered("compiled manifest is missing")
		}
		return tampered("compiled manifest could not be read")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 || st.Size() > scopeManifestMaxBytes {
		return tampered("compiled manifest is not a readable regular file")
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return tampered("compiled manifest could not be read")
	}
	manifest := stagedManifest{path: filepath.Join(staging, rel), relID: rel}
	// The client-facing safe ID anchors at the CONFIGURED staging root
	// (compile-<random>/compiled_scope.json); fall back to the staging-dir
	// relative name when the root math cannot describe it.
	if rootRel, rerr := filepath.Rel(stageRoot, manifest.path); rerr == nil &&
		!strings.HasPrefix(rootRel, "..") {
		manifest.relID = rootRel
	}
	return manifest, raw, true
}

// verifyStagedManifest is the fail-closed §2.1 core: parse the manifest JSON,
// re-hash the FILE with the canonical verifier sandbox.VerifyManifestFile,
// and require agreement across all three sources of truth —
//
//  1. the Go-computed SHA-256 of the file bytes,
//  2. the manifest's embedded manifest_sha256,
//  3. the compiler's stdout summary hash (a 16-char prefix, as printed).
//
// Any missing piece or disagreement is 502 SCOPE_COMPILER_TAMPERED. The
// verified digest is returned for the response body.
func verifyStagedManifest(w http.ResponseWriter, manifest stagedManifest, raw []byte, summary *scopeCompilerSummary) (string, bool) {
	tampered := func(msg string) (string, bool) {
		writeScopeCompileErr(w, http.StatusBadGateway, scopeCodeTampered, msg)
		return "", false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return tampered("compiled manifest is not valid JSON")
	}
	embedded, _ := doc["manifest_sha256"].(string)
	if !isScopeHexDigest(embedded) {
		return tampered("compiled manifest has no valid manifest_sha256")
	}
	// Canonical re-verification of the file bytes (sandbox/pep_manifest.go) —
	// this is the byte-for-byte Go↔Python parity check.
	goHash, err := sandbox.VerifyManifestFile(manifest.path)
	if err != nil {
		return tampered("compiled manifest failed hash verification")
	}
	// Belt and braces: the verifier compares embedded vs computed
	// internally; the explicit comparison keeps the §2.1 invariant visible.
	if goHash != embedded {
		return tampered("compiled manifest hash disagrees with its embedded digest")
	}
	// The compiler's stdout summary carries the first 16 hex chars of the
	// same digest (compile_and_save prints manifest_sha256[:16]). PR8:
	// require a well-formed prefix (>= 16 chars, all hex) BEFORE the
	// comparison, so a short or non-hex summary can never prefix-match a
	// hash it was never derived from.
	summaryHash := strings.ToLower(summary.ManifestSHA256)
	if len(summaryHash) < 16 || !isScopeHexString(summaryHash) {
		return tampered("scope compiler summary hash is malformed")
	}
	if !strings.HasPrefix(goHash, summaryHash) {
		return tampered("compiled manifest hash disagrees with the compiler summary")
	}
	return goHash, true
}

func isScopeHexDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	return isScopeHexString(s)
}

// isScopeHexString reports whether s is a non-empty all-hex string (used for
// the >= 16-char compiler summary prefix and the 64-char embedded digest).
func isScopeHexString(s string) bool {
	if s == "" {
		return false
	}
	_, err := hex.DecodeString(strings.ToLower(s))
	return err == nil
}

// scopeCompilePlatform resolves the response "platform": the validated
// request echo when given, "manual" for pattern mode, else the platform the
// compiler auto-detects from the URL host (mirrors detect_platform's
// _PLATFORM_URL_HOSTS, defaulting to hackerone for bare handles).
func scopeCompilePlatform(req *scopeCompileRequest) string {
	if req.Platform != "" {
		return req.Platform
	}
	if len(req.Patterns) > 0 {
		return "manual"
	}
	host := ""
	if strings.Contains(req.Handle, "://") {
		if u, err := url.Parse(req.Handle); err == nil {
			host = strings.ToLower(u.Hostname())
		}
	}
	switch host {
	case "www.hackerone.com":
		return "hackerone"
	case "bugcrowd.com", "www.bugcrowd.com":
		return "bugcrowd"
	case "intigriti.com", "app.intigriti.com":
		return "intigriti"
	case "yeswehack.com", "app.yeswehack.com":
		return "yeswehack"
	default:
		return "hackerone"
	}
}

// writeScopeCompileErr emits {"error": ..., "code": ...} with fixed text.
func writeScopeCompileErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": msg, "code": code})
}

// writeScopeCompileFailure answers for a non-zero compiler exit (or a child
// that could not start): 502 SCOPE_COMPILER_FAILED. The compiler's own
// reason (its stdout {"error": ...} or stderr tail) is surfaced only after
// redaction — one line, no absolute host paths, no newlines.
func writeScopeCompileFailure(w http.ResponseWriter, stdout, stderr []byte, runErr error) {
	reason := "scope compiler could not be started"
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		reason = fmt.Sprintf("scope compiler exited with status %d", exitErr.ExitCode())
		var errDoc struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bytes.TrimSpace(stdout), &errDoc) == nil && errDoc.Error != "" {
			reason = redactScopeCompilerText(errDoc.Error)
		} else if tail := redactScopeCompilerText(string(stderr)); tail != "" {
			reason += ": " + tail
		}
	}
	writeScopeCompileErr(w, http.StatusBadGateway, scopeCodeFailed, reason)
}

// redactScopeCompilerText strips absolute host paths, control characters and
// overlong noise from compiler diagnostics before they reach a client.
func redactScopeCompilerText(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	s = scopeAbsolutePathRe.ReplaceAllString(s, " <path> ")
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}
