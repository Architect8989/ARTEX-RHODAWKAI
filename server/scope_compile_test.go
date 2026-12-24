package server

// scope_compile_test.go — HTTP contract tests for POST /api/scope/compile
// (Stage 2, PR7). The route is exercised through the real apiRoutes-style
// registration with the standard requirePerm middleware; authentication is
// provided by injecting a Principal (the same seam the middleware itself
// uses), so the endpoint's subprocess + filesystem logic is tested without
// a session store and without a database (mirrors audit_verify_test.go).
//
// The Go↔Python fixture cases run the REAL vendored compiler
// (pep/rhodawk/tools/scope_compiler.py) as a subprocess — no skip, no stub
// for the compiler itself. Live internet is never needed: the hermetic
// runner (testdata/scope_compile/hermetic_runner.py) replaces only the
// HTTP transport with a local hackerone.com fixture program, which is the
// subprocess equivalent of the rest_fn/graphql_fn injection upstream tests
// use. The pattern-mode cases run the production python3 invocation with
// zero network by construction (CLI patterns never touch the platform).

import (
        "bytes"
        "context"
        "encoding/json"
        "fmt"
        "net/http"
        "net/http/httptest"
        "os"
        "os/exec"
        "path/filepath"
        "runtime"
        "strings"
        "testing"
        "time"

        "github.com/Rhodawk-AI/platform/sandbox"
        "github.com/Rhodawk-AI/platform/server/perm"
)

// scopeCompilePepRoot returns the absolute path of the vendored pep module
// (the directory containing rhodawk/).
func scopeCompilePepRoot(t *testing.T) string {
        t.Helper()
        pepRoot, err := filepath.Abs("../pep")
        if err != nil {
                t.Fatal(err)
        }
        if _, err := os.Stat(filepath.Join(pepRoot, "rhodawk", "tools", "scope_compiler.py")); err != nil {
                t.Fatalf("vendored pep module not found: %v", err)
        }
        return pepRoot
}

// scopeFixtureScript copies a testdata runner script into a per-test temp
// directory (so a run can never mutate the repo tree) and returns its path.
func scopeFixtureScript(t *testing.T, name string) string {
        t.Helper()
        src, err := os.ReadFile(filepath.Join("testdata", "scope_compile", name))
        if err != nil {
                t.Fatalf("fixture script %s: %v", name, err)
        }
        path := filepath.Join(t.TempDir(), name)
        if err := os.WriteFile(path, src, 0o700); err != nil {
                t.Fatal(err)
        }
        if err := os.Chmod(path, 0o755); err != nil {
                t.Fatal(err)
        }
        return path
}

// newScopeCompileTestServer builds POST /api/scope/compile behind the REAL
// requirePerm middleware with the exact production route registration. The
// Server is constructed directly (the scopeCompile handler and the
// permission middleware touch no store), so these tests run without a
// database. python3 is REQUIRED here on purpose: the fixture cases prove
// the real Go↔Python compile path, and a missing interpreter is a broken
// contract, not a reason to skip.
func newScopeCompileTestServer(t *testing.T, mutate func(*ScopeCompilerConfig)) (http.Handler, string) {
        t.Helper()
        pepRoot := scopeCompilePepRoot(t)
        if _, err := exec.LookPath("python3"); err != nil {
                t.Fatal("python3 not on PATH: scope-compile contract tests run the real vendored compiler")
        }
        stageRoot := t.TempDir()
        cfg := ScopeCompilerConfig{
                PepRoot:   pepRoot,
                StageRoot: stageRoot,
                Timeout:   60 * time.Second,
        }
        if mutate != nil {
                mutate(&cfg)
        }
        s := &Server{scopeCompiler: cfg, ctx: t.Context()}
        mux := newAPIMux()
        s.handle(mux, "POST /api/scope/compile", perm.Authenticated, s.scopeCompile)
        return s.requirePerm(mux), stageRoot
}

// scopeDo issues an authenticated POST /api/scope/compile (principal
// injected, the same seam requirePerm itself reads) and returns the
// recorder.
func scopeDo(t *testing.T, h http.Handler, body any) *httptest.ResponseRecorder {
        t.Helper()
        var buf bytes.Buffer
        if body != nil {
                if err := json.NewEncoder(&buf).Encode(body); err != nil {
                        t.Fatal(err)
                }
        }
        req := httptest.NewRequest(http.MethodPost, "/api/scope/compile", &buf)
        req.Header.Set("Content-Type", "application/json")
        rec := httptest.NewRecorder()
        h.ServeHTTP(rec, withPrincipal(req, Principal{UserID: 7, Username: "scope-tester"}))
        return rec
}

// scopeDecodeErrBody decodes an error-shaped response body and asserts the
// fixed two-key contract ({"error", "code"}) — a tampered/failed response
// must never carry success fields (zero fallback).
func scopeDecodeErrBody(t *testing.T, rec *httptest.ResponseRecorder) (string, string) {
        t.Helper()
        var body map[string]any
        if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
                t.Fatalf("body is not JSON: %v (%s)", err, rec.Body.String())
        }
        if len(body) != 2 {
                t.Fatalf("error body must carry exactly error+code, got %v", body)
        }
        msg, _ := body["error"].(string)
        code, _ := body["code"].(string)
        if msg == "" || code == "" {
                t.Fatalf("error body missing error/code: %v", body)
        }
        return msg, code
}

// scopeArgvOutput extracts the --output value from a compiler argv (used by
// the tampering runners to locate the manifest after the real run).
func scopeArgvOutput(argv []string) string {
        for i, a := range argv {
                if a == "--output" && i+1 < len(argv) {
                        return argv[i+1]
                }
        }
        return ""
}

// scopeTamperRunner flips one byte of the compiled manifest after the real
// compiler finished successfully — the §2.1 tamper test: the Go verifier
// must catch it and answer 502 SCOPE_COMPILER_TAMPERED with zero fallback.
type scopeTamperRunner struct{ inner scopeCompilerRunner }

func (r scopeTamperRunner) runCompile(ctx context.Context, dir string, env []string, argv []string) ([]byte, []byte, error) {
        stdout, stderr, err := r.inner.runCompile(ctx, dir, env, argv)
        if err != nil {
                return stdout, stderr, err
        }
        out := scopeArgvOutput(argv)
        if out == "" {
                return stdout, stderr, fmt.Errorf("tamper runner: no --output in argv")
        }
        raw, err := os.ReadFile(out)
        if err != nil {
                return stdout, stderr, err
        }
        raw[len(raw)/2] ^= 0x20 // one byte, right in the middle
        if err := os.WriteFile(out, raw, 0o644); err != nil {
                return stdout, stderr, err
        }
        return stdout, stderr, nil
}

// scopeResealRunner replaces the manifest with a DIFFERENT but internally
// consistent manifest (rebuilt with the Go builder, so
// sandbox.VerifyManifestFile passes on it): file verification succeeds but
// the compiler's stdout summary hash no longer agrees — the third leg of
// the fail-closed contract.
type scopeResealRunner struct{ inner scopeCompilerRunner }

func (r scopeResealRunner) runCompile(ctx context.Context, dir string, env []string, argv []string) ([]byte, []byte, error) {
        stdout, stderr, err := r.inner.runCompile(ctx, dir, env, argv)
        if err != nil {
                return stdout, stderr, err
        }
        out := scopeArgvOutput(argv)
        if out == "" {
                return stdout, stderr, fmt.Errorf("reseal runner: no --output in argv")
        }
        m, merr := sandbox.BuildCompiledScopeManifest(sandbox.ScopeManifestInput{
                Handle:       "acme-corp",
                ProgramName:  "Tampered After Compile",
                AuthMode:     "keyless_public",
                Sources:      []string{"tampered"},
                ScopeDomains: []string{"evil.example"},
        })
        if merr != nil {
                return stdout, stderr, merr
        }
        if werr := sandbox.WriteManifestFile(out, m); werr != nil {
                return stdout, stderr, werr
        }
        return stdout, stderr, nil
}

// TestScopeCompileHermeticFixture compiles the local hackerone.com fixture
// program through the REAL vendored python compiler (offline, hermetic) and
// asserts HTTP 200 plus the byte-for-byte hash contract: the Go-recomputed
// SHA-256 (sandbox.VerifyManifestFile) matches the manifest's embedded
// manifest_sha256 AND the response digest.
func TestScopeCompileHermeticFixture(t *testing.T) {
        runnerScript := scopeFixtureScript(t, "hermetic_runner.py")
        h, stageRoot := newScopeCompileTestServer(t, func(c *ScopeCompilerConfig) {
                c.PythonBin = runnerScript
        })

        var stageAbs string
        stageAbs, _ = filepath.Abs(stageRoot)
        rec := scopeDo(t, h, map[string]any{
                "handle": "https://hackerone.com/acme-corp",
        })
        if rec.Code != http.StatusOK {
                t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
        }
        var body map[string]any
        if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
                t.Fatalf("body is not JSON: %v (%s)", err, rec.Body.String())
        }
        for key, want := range map[string]any{
                "program_handle": "acme-corp",
                "platform":       "hackerone",
                "auth_mode":      "keyless_public",
                "allow_count":    float64(2), // *.acme.example + api.acme.example
                "exclude_count":  float64(1), // vault.acme.example
        } {
                if body[key] != want {
                        t.Fatalf("%s = %v, want %v (body: %s)", key, body[key], want, rec.Body.String())
                }
        }
        if _, ok := body["compiled_at"].(string); !ok || body["compiled_at"] == "" {
                t.Fatalf("compiled_at missing: %v", body)
        }

        // The response digest is a full 64-char hex SHA-256.
        goHash, _ := body["manifest_sha256"].(string)
        if len(goHash) != 64 {
                t.Fatalf("manifest_sha256 = %q, want a 64-char digest", goHash)
        }

        // manifest_path is a staging-root-relative safe ID
        // (compile-<random>/compiled_scope.json) — never a host path.
        relID, _ := body["manifest_path"].(string)
        if filepath.IsAbs(relID) || strings.Contains(relID, "..") ||
                !strings.HasPrefix(relID, "compile-") ||
                !strings.HasSuffix(relID, "/compiled_scope.json") {
                t.Fatalf("manifest_path = %q, want compile-*/compiled_scope.json", relID)
        }
        if strings.Contains(rec.Body.String(), stageAbs) || strings.Contains(rec.Body.String(), "/tmp/") {
                t.Fatalf("200 body leaks host paths: %s", rec.Body.String())
        }

        // Byte-for-byte: re-derive the hash from the FILE with the canonical
        // Go verifier and compare against the response and the manifest's own
        // embedded digest.
        manifestPath := filepath.Join(stageRoot, relID)
        fileHash, err := sandbox.VerifyManifestFile(manifestPath)
        if err != nil {
                t.Fatalf("VerifyManifestFile: %v", err)
        }
        if fileHash != goHash {
                t.Fatalf("Go-recomputed SHA-256 %s != response %s", fileHash, goHash)
        }
        raw, err := os.ReadFile(manifestPath)
        if err != nil {
                t.Fatal(err)
        }
        var manifest map[string]any
        if err := json.Unmarshal(raw, &manifest); err != nil {
                t.Fatalf("manifest is not JSON: %v", err)
        }
        if embedded, _ := manifest["manifest_sha256"].(string); embedded != fileHash {
                t.Fatalf("embedded manifest_sha256 %q != Go-recomputed %q", embedded, fileHash)
        }
        // PEP staging layout: 0700 per-compile dir, 0644 manifest file.
        if st, err := os.Stat(filepath.Dir(manifestPath)); err != nil || st.Mode().Perm() != 0o700 {
                t.Fatalf("per-compile staging dir mode = %v, want 0700", st.Mode().Perm())
        }
        if st, err := os.Stat(manifestPath); err != nil || st.Mode().Perm() != 0o644 {
                t.Fatalf("manifest mode = %v, want 0644", st.Mode().Perm())
        }
        // The compiler authenticated keylessly and reported no REST fallback.
        if reason, _ := body["auth_fallback_reason"].(string); reason != "" {
                t.Fatalf("auth_fallback_reason = %q, want empty for a clean keyless run", reason)
        }
        // The manifest carries the deterministic policy-compiler output —
        // including Python's float form of max_rps ("30.0" in the file
        // bytes; the exact repr the canonical hash is computed over).
        if !bytes.Contains(raw, []byte(`"max_rps": 30.0`)) {
                t.Fatalf("max_rps = %s, want the Python float form 30.0", raw)
        }
        if classes, _ := manifest["excluded_classes"].([]any); len(classes) != 1 ||
                classes[0] != "clickjacking" {
                t.Fatalf("excluded_classes = %v, want [clickjacking]", manifest["excluded_classes"])
        }
}

// TestScopeCompilePatternModeRealCompiler runs the EXACT production
// invocation (default execScopeRunner + plain python3) in pattern mode —
// fully offline by construction — and re-verifies the artifact in Go.
func TestScopeCompilePatternModeRealCompiler(t *testing.T) {
        h, stageRoot := newScopeCompileTestServer(t, nil) // production runner
        rec := scopeDo(t, h, map[string]any{
                "patterns": []string{"*.inscope.example", "api.inscope.example"},
                "excludes": []string{"excluded.inscope.example"},
                "platform": "manual",
        })
        if rec.Code != http.StatusOK {
                t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
        }
        var body map[string]any
        if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
                t.Fatalf("body is not JSON: %v", err)
        }
        for key, want := range map[string]any{
                "auth_mode":     "cli_flags",
                "platform":      "manual",
                "allow_count":   float64(2),
                "exclude_count": float64(1),
                "drift_count":   float64(0),
        } {
                if body[key] != want {
                        t.Fatalf("%s = %v, want %v (body: %s)", key, body[key], want, rec.Body.String())
                }
        }
        manifestPath := filepath.Join(stageRoot, body["manifest_path"].(string))
        fileHash, err := sandbox.VerifyManifestFile(manifestPath)
        if err != nil {
                t.Fatalf("VerifyManifestFile: %v", err)
        }
        if body["manifest_sha256"] != fileHash {
                t.Fatalf("manifest_sha256 = %v, want the Go-recomputed %s", body["manifest_sha256"], fileHash)
        }
}

// TestScopeCompileTamperDetected mutates one byte of the compiled manifest
// after the real compiler finishes: 502 SCOPE_COMPILER_TAMPERED, zero
// fallback, no host path leak, staging directory cleaned up.
func TestScopeCompileTamperDetected(t *testing.T) {
        runnerScript := scopeFixtureScript(t, "hermetic_runner.py")
        h, stageRoot := newScopeCompileTestServer(t, func(c *ScopeCompilerConfig) {
                c.PythonBin = runnerScript
                c.Runner = scopeTamperRunner{inner: execScopeRunner{}}
        })
        rec := scopeDo(t, h, map[string]any{"handle": "https://hackerone.com/acme-corp"})
        if rec.Code != http.StatusBadGateway {
                t.Fatalf("status = %d, want 502 (body: %s)", rec.Code, rec.Body.String())
        }
        _, code := scopeDecodeErrBody(t, rec)
        if code != "SCOPE_COMPILER_TAMPERED" {
                t.Fatalf("code = %q, want SCOPE_COMPILER_TAMPERED", code)
        }
        stageAbs, _ := filepath.Abs(stageRoot)
        if strings.Contains(rec.Body.String(), stageAbs) || strings.Contains(rec.Body.String(), "/tmp/") {
                t.Fatalf("502 body leaks host paths: %s", rec.Body.String())
        }
        // Fail closed: the staging tree (including the tampered artifact) is
        // removed, and nothing verifiable is handed back.
        entries, err := os.ReadDir(stageRoot)
        if err != nil {
                t.Fatal(err)
        }
        if len(entries) != 0 {
                t.Fatalf("staging root not cleaned after tamper: %d entries remain", len(entries))
        }
}

// TestScopeCompileSummaryHashDisagreement re-seals the manifest file after
// compile (internally valid, different scope): the file passes
// sandbox.VerifyManifestFile but disagrees with the compiler's stdout
// summary hash — the endpoint must still answer 502 TAMPERED. Never trust
// stdout alone; never fall back to unverified output.
func TestScopeCompileSummaryHashDisagreement(t *testing.T) {
        runnerScript := scopeFixtureScript(t, "hermetic_runner.py")
        h, _ := newScopeCompileTestServer(t, func(c *ScopeCompilerConfig) {
                c.PythonBin = runnerScript
                c.Runner = scopeResealRunner{inner: execScopeRunner{}}
        })
        rec := scopeDo(t, h, map[string]any{"handle": "https://hackerone.com/acme-corp"})
        if rec.Code != http.StatusBadGateway {
                t.Fatalf("status = %d, want 502 (body: %s)", rec.Code, rec.Body.String())
        }
        _, code := scopeDecodeErrBody(t, rec)
        if code != "SCOPE_COMPILER_TAMPERED" {
                t.Fatalf("code = %q, want SCOPE_COMPILER_TAMPERED", code)
        }
}

// TestScopeCompileSecurityContract walks the validation, auth and failure
// contract: 401 unauthenticated, 400 on every malformed input, 413 on an
// oversized body, 503 when not wired up, 502 on a real compiler failure.
func TestScopeCompileSecurityContract(t *testing.T) {
        runnerScript := scopeFixtureScript(t, "hermetic_runner.py")
        h, stageRoot := newScopeCompileTestServer(t, func(c *ScopeCompilerConfig) {
                c.PythonBin = runnerScript
        })

        t.Run("unauthenticated 401", func(t *testing.T) {
                h2, _ := newScopeCompileTestServer(t, func(c *ScopeCompilerConfig) {
                        c.PythonBin = runnerScript
                })
                req := httptest.NewRequest(http.MethodPost, "/api/scope/compile", strings.NewReader("{}"))
                rec := httptest.NewRecorder()
                // No principal injected: the middleware must authenticate and fail
                // closed with 401 before the handler (and any subprocess) is reached.
                h2.ServeHTTP(rec, req)
                if rec.Code != http.StatusUnauthorized {
                        t.Fatalf("status = %d, want 401 (body: %s)", rec.Code, rec.Body.String())
                }
        })

        t.Run("malformed handles are 400", func(t *testing.T) {
                for _, bad := range []string{
                        "../etc/passwd", "acme/../../etc", "https://hackerone.com/../../etc",
                        "acme\x00corp", "--foo", "-x", "acme corp", "acme;rm-rf", "acme|id",
                        "acme&whoami", "acme$HOME", "acme`id`", "acme\bx", "acme\ncorp",
                        "$(id)", "${HOME}", "https://user:pass@hackerone.com/acme",
                        "https://hackerone.com/acme?type=team", "acme%2Fcorp",
                        strings.Repeat("a", 513),
                } {
                        rec := scopeDo(t, h, map[string]any{"handle": bad})
                        if rec.Code != http.StatusBadRequest {
                                t.Fatalf("handle %q: status = %d, want 400 (body: %s)", bad, rec.Code, rec.Body.String())
                        }
                        msg, code := scopeDecodeErrBody(t, rec)
                        if code != "SCOPE_COMPILER_FAILED" || msg != "invalid program handle" {
                                t.Fatalf("handle %q: body %q", bad, rec.Body.String())
                        }
                }
        })

        t.Run("malformed platforms are 400", func(t *testing.T) {
                for _, bad := range []string{
                        "not-a-platform", "hackerone;rm-rf", "hackerone|id", "hackerone\x00",
                        "H1\x00", "manual;id", strings.Repeat("h", 300),
                } {
                        rec := scopeDo(t, h, map[string]any{
                                "patterns": []string{"*.inscope.example"}, "platform": bad,
                        })
                        if rec.Code != http.StatusBadRequest {
                                t.Fatalf("platform %q: status = %d, want 400 (body: %s)", bad, rec.Code, rec.Body.String())
                        }
                        if _, code := scopeDecodeErrBody(t, rec); code != "SCOPE_COMPILER_FAILED" {
                                t.Fatalf("platform %q: code %q", bad, code)
                        }
                }
        })

        t.Run("malformed patterns are 400", func(t *testing.T) {
                // NUL byte, traversal, flag shape, control char, oversize, and too
                // many entries.
                rec := scopeDo(t, h, map[string]any{"patterns": []string{"*.x\x00y.com"}})
                if rec.Code != http.StatusBadRequest {
                        t.Fatalf("NUL pattern: status = %d, want 400", rec.Code)
                }
                rec = scopeDo(t, h, map[string]any{"patterns": []string{".."}})
                if rec.Code != http.StatusBadRequest {
                        t.Fatalf(".. pattern: status = %d, want 400", rec.Code)
                }
                rec = scopeDo(t, h, map[string]any{"patterns": []string{"-flag"}})
                if rec.Code != http.StatusBadRequest {
                        t.Fatalf("flag pattern: status = %d, want 400", rec.Code)
                }
                rec = scopeDo(t, h, map[string]any{"patterns": []string{"a;rm-rf"}})
                if rec.Code != http.StatusBadRequest {
                        t.Fatalf("metachar pattern: status = %d, want 400", rec.Code)
                }
                rec = scopeDo(t, h, map[string]any{"patterns": []string{strings.Repeat("a", 257)}})
                if rec.Code != http.StatusBadRequest {
                        t.Fatalf("oversize pattern: status = %d, want 400", rec.Code)
                }
                many := make([]string, scopeCompileMaxPatterns+1)
                for i := range many {
                        many[i] = fmt.Sprintf("host-%d.example", i)
                }
                rec = scopeDo(t, h, map[string]any{"patterns": many})
                if rec.Code != http.StatusBadRequest {
                        t.Fatalf("too many patterns: status = %d, want 400", rec.Code)
                }
        })

        t.Run("empty and incoherent requests are 400", func(t *testing.T) {
                rec := scopeDo(t, h, map[string]any{})
                if rec.Code != http.StatusBadRequest {
                        t.Fatalf("empty request: status = %d, want 400 (body: %s)", rec.Code, rec.Body.String())
                }
                rec = scopeDo(t, h, map[string]any{"excludes": []string{"evil.example"}})
                if rec.Code != http.StatusBadRequest {
                        t.Fatalf("excludes-only: status = %d, want 400", rec.Code)
                }
                rec = scopeDo(t, h, nil) // empty body
                if rec.Code != http.StatusBadRequest {
                        t.Fatalf("nil body: status = %d, want 400", rec.Code)
                }
                rec = scopeDo(t, h, map[string]any{"handle": "acme", "bogus": true})
                if rec.Code != http.StatusBadRequest {
                        t.Fatalf("unknown field: status = %d, want 400", rec.Code)
                }
                // Raw malformed JSON (bypasses the encoder).
                req := httptest.NewRequest(http.MethodPost, "/api/scope/compile", strings.NewReader("{not-json"))
                req.Header.Set("Content-Type", "application/json")
                rec2 := httptest.NewRecorder()
                h.ServeHTTP(rec2, withPrincipal(req, Principal{UserID: 7, Username: "scope-tester"}))
                if rec2.Code != http.StatusBadRequest {
                        t.Fatalf("malformed JSON: status = %d, want 400", rec2.Code)
                }
        })

        t.Run("oversized body 413", func(t *testing.T) {
                huge := map[string]any{"patterns": []string{strings.Repeat("a", 70_000)}}
                rec := scopeDo(t, h, huge)
                if rec.Code != http.StatusRequestEntityTooLarge {
                        t.Fatalf("status = %d, want 413 (body: %s)", rec.Code, rec.Body.String())
                }
        })

        t.Run("not configured 503", func(t *testing.T) {
                s := &Server{ctx: t.Context()}
                mux := newAPIMux()
                s.handle(mux, "POST /api/scope/compile", perm.Authenticated, s.scopeCompile)
                rec := scopeDo(t, s.requirePerm(mux), map[string]any{"handle": "acme"})
                if rec.Code != http.StatusServiceUnavailable {
                        t.Fatalf("status = %d, want 503 (body: %s)", rec.Code, rec.Body.String())
                }
                if _, code := scopeDecodeErrBody(t, rec); code != "SCOPE_COMPILER_UNAVAILABLE" {
                        t.Fatalf("code = %q, want SCOPE_COMPILER_UNAVAILABLE", code)
                }
        })

        t.Run("unknown program 502 failed", func(t *testing.T) {
                rec := scopeDo(t, h, map[string]any{"handle": "https://hackerone.com/no-such-program-xyz"})
                if rec.Code != http.StatusBadGateway {
                        t.Fatalf("status = %d, want 502 (body: %s)", rec.Code, rec.Body.String())
                }
                msg, code := scopeDecodeErrBody(t, rec)
                if code != "SCOPE_COMPILER_FAILED" {
                        t.Fatalf("code = %q, want SCOPE_COMPILER_FAILED", code)
                }
                // The compiler's own redacted reason (stdout {"error": ...}) is
                // surfaced — informative, and path-free.
                if !strings.Contains(msg, "not found") {
                        t.Fatalf("error = %q, want the compiler's redacted reason", msg)
                }
                stageAbs, _ := filepath.Abs(stageRoot)
                if strings.Contains(rec.Body.String(), stageAbs) || strings.Contains(rec.Body.String(), "/tmp/") {
                        t.Fatalf("502 body leaks host paths: %s", rec.Body.String())
                }
        })
}

// TestScopeCompileEnvRedaction runs the PRODUCTION runner against a capture
// script and asserts the redacted-environment discipline end to end: the
// child process must see the safe allowlist and must NOT see any server
// secret, even when the parent's environment carries them. It also asserts
// argv discipline (argv-list, module invocation, --json, no shell) and the
// /dev/null stdin invariant.
func TestScopeCompileEnvRedaction(t *testing.T) {
        runnerScript := scopeFixtureScript(t, "env_dump_runner.py")
        t.Setenv("ARTEX_RUNNER_TOKEN", "super-secret-runner-token")
        t.Setenv("OPENAI_API_KEY", "sk-super-secret-openai-key")
        t.Setenv("ANTHROPIC_API_KEY", "sk-ant-super-secret")
        t.Setenv("ARTEX_PG_DSN", "postgres://artex:super-secret@127.0.0.1/artex")
        t.Setenv("JWT_SECRET", "super-secret-jwt-material")
        t.Setenv("AWS_ACCESS_KEY_ID", "AKIASUPERSECRET")
        t.Setenv("AWS_SECRET_ACCESS_KEY", "aws-secret-key-material")

        h, stageRoot := newScopeCompileTestServer(t, func(c *ScopeCompilerConfig) {
                c.PythonBin = runnerScript
                c.Timeout = 30 * time.Second
        })
        rec := scopeDo(t, h, map[string]any{"handle": "https://hackerone.com/acme-corp"})
        // The capture script prints an unverifiable summary: the endpoint must
        // fail closed (502 TAMPERED) — proving garbage stdout never succeeds.
        if rec.Code != http.StatusBadGateway {
                t.Fatalf("status = %d, want 502 (body: %s)", rec.Code, rec.Body.String())
        }
        if _, code := scopeDecodeErrBody(t, rec); code != "SCOPE_COMPILER_TAMPERED" {
                t.Fatalf("code = %q, want SCOPE_COMPILER_TAMPERED", code)
        }

        // The child's own view of its environment, argv and stdin.
        raw, err := os.ReadFile(filepath.Join(filepath.Dir(runnerScript), "child_capture.json"))
        if err != nil {
                t.Fatalf("child capture file missing: %v (did the runner even run?)", err)
        }
        var capture struct {
                Env   map[string]string `json:"env"`
                Argv  []string          `json:"argv"`
                Stdin string            `json:"stdin"`
        }
        if err := json.Unmarshal(raw, &capture); err != nil {
                t.Fatalf("capture is not JSON: %v", err)
        }

        // 1. Redaction: none of the secrets reach the child — as keys or as values.
        for _, secret := range []string{
                "ARTEX_RUNNER_TOKEN", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
                "ARTEX_PG_DSN", "JWT_SECRET", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
        } {
                if _, ok := capture.Env[secret]; ok {
                        t.Fatalf("child env exposes %s", secret)
                }
        }
        for key, value := range capture.Env {
                for _, material := range []string{
                        "super-secret-runner-token", "sk-super-secret-openai-key",
                        "sk-ant-super-secret", "aws-secret-key-material", "AKIASUPERSECRET",
                } {
                        if strings.Contains(value, material) {
                                t.Fatalf("child env %s leaks secret material %q", key, material)
                        }
                }
        }

        // 2. The safe allowlist is present and anchored inside the staging dir.
        if capture.Env["PYTHONNOUSERSITE"] != "1" {
                t.Fatalf("PYTHONNOUSERSITE = %q, want 1", capture.Env["PYTHONNOUSERSITE"])
        }
        if capture.Env["PYTHONDONTWRITEBYTECODE"] != "1" {
                t.Fatalf("PYTHONDONTWRITEBYTECODE = %q, want 1", capture.Env["PYTHONDONTWRITEBYTECODE"])
        }
        pepRoot := scopeCompilePepRoot(t)
        if capture.Env["PYTHONPATH"] != pepRoot {
                t.Fatalf("PYTHONPATH = %q, want %q", capture.Env["PYTHONPATH"], pepRoot)
        }
        if capture.Env["RHODAWK_HOME"] != stageRoot &&
                !strings.HasPrefix(capture.Env["RHODAWK_HOME"], stageRoot+string(filepath.Separator)) {
                t.Fatalf("RHODAWK_HOME = %q, want inside the staging root %q", capture.Env["RHODAWK_HOME"], stageRoot)
        }
        if !strings.HasPrefix(capture.Env["TMPDIR"], stageRoot) {
                t.Fatalf("TMPDIR = %q, want inside the staging root", capture.Env["TMPDIR"])
        }
        if capture.Env["HOME"] != stageRoot &&
                !strings.HasPrefix(capture.Env["HOME"], stageRoot+string(filepath.Separator)) {
                t.Fatalf("HOME = %q, want inside the staging root", capture.Env["HOME"])
        }
        if capture.Env["PATH"] == "" {
                t.Fatal("PATH missing from the child env")
        }

        // 3. argv discipline: argv-list invocation, never a shell, --json present.
        joined := strings.Join(capture.Argv, "\x00")
        for _, forbidden := range []string{"sh\x00-c", "bash", "/bin/sh"} {
                if strings.Contains(joined, forbidden) {
                        t.Fatalf("argv uses a shell: %q", capture.Argv)
                }
        }
        if len(capture.Argv) < 4 || capture.Argv[1] != "-m" ||
                capture.Argv[2] != "rhodawk.tools.scope_compiler" {
                t.Fatalf("argv is not the module invocation: %q", capture.Argv)
        }
        if !strings.Contains(joined, "--json") || !strings.Contains(joined, "--output") {
                t.Fatalf("argv lacks the contract flags: %q", capture.Argv)
        }
        if !strings.Contains(joined, "https://hackerone.com/acme-corp") {
                t.Fatalf("argv lacks the request handle: %q", capture.Argv)
        }

        // 4. stdin is the null device: an immediate EOF, not a blocking pipe.
        if capture.Stdin != "b''" {
                t.Fatalf("stdin read = %s, want b'' (null device)", capture.Stdin)
        }
}

// TestScopeCompileTimeoutKillsProcessGroup gives the compiler a script that
// spawns a grandchild, lets the deadline fire, and asserts the handler
// answers 504 while BOTH processes are gone — the process-group teardown
// took the whole subtree down (linux-only: needs /proc).
func TestScopeCompileTimeoutKillsProcessGroup(t *testing.T) {
        if runtime.GOOS != "linux" {
                t.Skip("process-group teardown assertion needs /proc (linux)")
        }
        runnerScript := scopeFixtureScript(t, "slow_child_runner.py")
        h, _ := newScopeCompileTestServer(t, func(c *ScopeCompilerConfig) {
                c.PythonBin = runnerScript
                c.Timeout = 1500 * time.Millisecond
        })
        rec := scopeDo(t, h, map[string]any{"patterns": []string{"*.inscope.example"}})
        if rec.Code != http.StatusGatewayTimeout {
                t.Fatalf("status = %d, want 504 (body: %s)", rec.Code, rec.Body.String())
        }
        if _, code := scopeDecodeErrBody(t, rec); code != "SCOPE_COMPILER_TIMEOUT" {
                t.Fatalf("code = %q, want SCOPE_COMPILER_TIMEOUT", code)
        }

        // Both the runner and its sleep grandchild must be dead. A /proc entry
        // alone is NOT proof of survival on a busy host (pids are reused by the
        // surrounding suite's subprocesses): the process only counts as alive
        // when its /proc/<pid>/cmdline still identifies the expected command.
        var pids struct {
                Self  int `json:"self"`
                Child int `json:"child"`
        }
        deadline := time.Now().Add(10 * time.Second)
        pidFile := filepath.Join(filepath.Dir(runnerScript), "slow_pids.json")
        for {
                raw, err := os.ReadFile(pidFile)
                if err == nil && json.Unmarshal(raw, &pids) == nil && pids.Self != 0 {
                        break
                }
                if time.Now().After(deadline) {
                        t.Fatalf("slow runner never recorded its pids (%v)", err)
                }
                time.Sleep(50 * time.Millisecond)
        }
        // procAliveAs reports whether /proc/<pid>/ belongs to a process whose
        // cmdline contains want — identity-checked liveness.
        procAliveAs := func(pid int, want string) bool {
                raw, err := os.ReadFile(filepath.Join("/proc", fmt.Sprint(pid), "cmdline"))
                if err != nil {
                        return false // gone (killed + reaped) or pid reused by someone else
                }
                return strings.Contains(strings.ReplaceAll(string(raw), "\x00", " "), want)
        }
        deadline = time.Now().Add(15 * time.Second)
        for _, want := range []struct {
                pid  int
                name string
        }{{pids.Self, "slow_child_runner"}, {pids.Child, "sleep"}} {
                for procAliveAs(want.pid, want.name) {
                        if time.Now().After(deadline) {
                                t.Fatalf("pid %d (%s) is still alive after the compile timeout: the process group survived", want.pid, want.name)
                        }
                        time.Sleep(100 * time.Millisecond)
                }
        }
}

// TestScopeCompileRouteRegistered pins the §6 invariant: POST /api/scope/compile
// is registered with perm.Authenticated in the production route table, so
// TestEveryRouteHasPermission stays green.
func TestScopeCompileRouteRegistered(t *testing.T) {
        s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
        mux := s.apiRoutes()
        p, ok := mux.perms["POST /api/scope/compile"]
        if !ok {
                t.Fatal("POST /api/scope/compile is not registered in apiRoutes")
        }
        if p != perm.Authenticated {
                t.Fatalf("permission = %v, want perm.Authenticated", p)
        }
}

// ── PR8: PR7 polish ─────────────────────────────────────────────────────────

// scopeSummaryHashRunner rewrites the compiler's stdout summary hash after a
// successful real compile, simulating a summary whose manifest_sha256 is
// short or non-hex. The FILE stays intact (the embedded digest verifies), so
// only the new summary sanity check can catch it.
type scopeSummaryHashRunner struct {
        inner scopeCompilerRunner
        hash  string
}

func (r scopeSummaryHashRunner) runCompile(ctx context.Context, dir string, env []string, argv []string) ([]byte, []byte, error) {
        stdout, stderr, err := r.inner.runCompile(ctx, dir, env, argv)
        if err != nil {
                return stdout, stderr, err
        }
        var summary map[string]any
        if err := json.Unmarshal(bytes.TrimSpace(stdout), &summary); err != nil {
                return stdout, stderr, err
        }
        summary["manifest_sha256"] = r.hash
        out, merr := json.Marshal(summary)
        return out, nil, merr
}

// TestScopeCompileCreatesMissingStageRoot: a fresh deployment without a
// pre-created data/scope-staging directory must not fail with 500 ENOENT —
// the handler creates the staging root 0700 and the compile succeeds.
func TestScopeCompileCreatesMissingStageRoot(t *testing.T) {
        runnerScript := scopeFixtureScript(t, "hermetic_runner.py")
        outer := t.TempDir()
        missing := filepath.Join(outer, "data", "scope-staging") // does not exist
        h, _ := newScopeCompileTestServer(t, func(c *ScopeCompilerConfig) {
                c.PythonBin = runnerScript
                c.StageRoot = missing
        })
        rec := scopeDo(t, h, map[string]any{"patterns": []string{"*.inscope.example"}})
        if rec.Code != http.StatusOK {
                t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
        }
        st, err := os.Stat(missing)
        if err != nil {
                t.Fatalf("staging root was not created: %v", err)
        }
        if !st.IsDir() || st.Mode().Perm() != 0o700 {
                t.Fatalf("created staging root mode = %v, want a 0700 directory", st.Mode().Perm())
        }
}

// TestScopeCompileRejectsMalformedSummaryHashPrefix: a summary hash shorter
// than 16 chars, or non-hex, must be rejected with 502
// SCOPE_COMPILER_TAMPERED — it can never prefix-match a hash it was not
// derived from (PR8 hardening of verifyStagedManifest).
func TestScopeCompileRejectsMalformedSummaryHashPrefix(t *testing.T) {
        runnerScript := scopeFixtureScript(t, "hermetic_runner.py")
        for _, bad := range []string{"a", "zzzzzzzzzzzzzzzz", "1234567890abcde", ""} {
                h, _ := newScopeCompileTestServer(t, func(c *ScopeCompilerConfig) {
                        c.PythonBin = runnerScript
                        c.Runner = scopeSummaryHashRunner{inner: execScopeRunner{}, hash: bad}
                })
                rec := scopeDo(t, h, map[string]any{"patterns": []string{"*.inscope.example"}})
                if rec.Code != http.StatusBadGateway {
                        t.Fatalf("summary hash %q: status = %d, want 502 (body: %s)", bad, rec.Code, rec.Body.String())
                }
                _, code := scopeDecodeErrBody(t, rec)
                if code != "SCOPE_COMPILER_TAMPERED" {
                        t.Fatalf("summary hash %q: code = %q, want SCOPE_COMPILER_TAMPERED", bad, code)
                }
        }
}
