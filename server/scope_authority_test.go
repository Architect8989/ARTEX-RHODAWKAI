package server

// scope_authority_test.go — PR8 HTTP-contract tests for the task scope
// authority: manifest persistence + listing, the 422 SCOPE_REQUIRED creation
// gate, binding verification (404 unknown / 502 tampered), opt-out recording
// and the PATCH fragment. The handler seams are driven directly (the same
// withPrincipal injection the requirePerm middleware reads), so no session
// store is involved; PostgreSQL-backed cases skip cleanly without a DSN.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Rhodawk-AI/platform/db"
	"github.com/Rhodawk-AI/platform/sandbox"
	"github.com/Rhodawk-AI/platform/server/perm"
)

// scopeAuthorityFixture is the PG-backed fixture for the authority tests.
type scopeAuthorityFixture struct {
	t         *testing.T
	m         *Manager
	s         *Server
	pg        *db.DB
	stageRoot string
}

func newScopeAuthorityFixture(t *testing.T) *scopeAuthorityFixture {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	stageRoot := t.TempDir()
	// The engine backs resolvedTaskStatus in the PATCH DTO; a bare NewEngine
	// records no runs, which is exactly what these tests need.
	s := &Server{m: m, engine: NewEngine(m), ctx: t.Context(), scopeCompiler: ScopeCompilerConfig{StageRoot: stageRoot}}
	return &scopeAuthorityFixture{t: t, m: m, s: s, pg: m.pg, stageRoot: stageRoot}
}

// stageCompiledManifest writes a verified-looking compiled manifest into the
// fixture staging root and records it. Tampering is done by the tests.
func (f *scopeAuthorityFixture) stageCompiledManifest(handle string, allow []string, excludes ...string) *db.ScopeManifest {
	f.t.Helper()
	patterns := append([]string{}, allow...)
	deny := make([]sandbox.DenyRule, 0, len(excludes))
	for _, e := range excludes {
		deny = append(deny, sandbox.DenyRule{Kind: "exact_domain", Pattern: e})
	}
	m, err := sandbox.BuildCompiledScopeManifest(sandbox.ScopeManifestInput{
		Handle:       handle,
		AuthMode:     "keyless_public",
		Sources:      []string{"scope-authority-test"},
		ScopeDomains: patterns,
		DenyRules:    deny,
		MaxRPS:       5,
		GeneratedAt:  "2026-12-24T00:00:00Z",
	})
	if err != nil {
		f.t.Fatal(err)
	}
	rel := filepath.Join("compile-fixture", sandbox.PEPManifestFile)
	abs := filepath.Join(f.stageRoot, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		f.t.Fatal(err)
	}
	if err := sandbox.WriteManifestFile(abs, m); err != nil {
		f.t.Fatal(err)
	}
	id, err := f.pg.CreateScopeManifest(context.Background(), db.ScopeManifest{
		ProgramHandle:  handle,
		Platform:       "manual",
		AuthMode:       "keyless_public",
		ManifestSHA256: m.ManifestSHA256,
		Path:           rel,
		AllowCount:     len(m.AllowPatterns),
		ExcludeCount:   len(m.ExcludePatterns),
		CompiledBy:     "tester",
	})
	if err != nil {
		f.t.Fatal(err)
	}
	row, err := f.pg.GetScopeManifest(id)
	if err != nil || row == nil {
		f.t.Fatalf("GetScopeManifest after create: %+v %v", row, err)
	}
	return row
}

// scopeAuthDo issues an authenticated handler call with a principal injected.
func scopeAuthDo(t *testing.T, h http.HandlerFunc, method, target string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, target, &buf)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h(rec, withPrincipal(req, Principal{UserID: 7, Username: "scope-tester"}))
	return rec
}

func scopeAuthErrBody(t *testing.T, rec *httptest.ResponseRecorder) (string, string) {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body is not JSON: %v (%s)", err, rec.Body.String())
	}
	msg, _ := body["error"].(string)
	code, _ := body["code"].(string)
	if msg == "" || code == "" {
		t.Fatalf("error body missing error/code: %v", body)
	}
	return msg, code
}

// TestScopeManifestsRouteRegistered pins the PR8 invariant: the list endpoint
// is registered with perm.Authenticated so TestEveryRouteHasPermission stays
// green.
func TestScopeManifestsRouteRegistered(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	mux := s.apiRoutes()
	p, ok := mux.perms["GET /api/scope/manifests"]
	if !ok {
		t.Fatal("GET /api/scope/manifests is not registered in apiRoutes")
	}
	if p != perm.Authenticated {
		t.Fatalf("permission = %v, want perm.Authenticated", p)
	}
}

// TestScopeCompilePersistsAndListsManifests walks the PR8 persistence: a
// successful compile (real vendored compiler, hermetic fixture) records a
// scope_manifests row and returns its id; the list endpoint serves it newest
// first and never leaks a host path.
func TestScopeCompilePersistsAndListsManifests(t *testing.T) {
	f := newScopeAuthorityFixture(t)
	runnerScript := scopeFixtureScript(t, "hermetic_runner.py")
	if _, err := exec.LookPath("python3"); err != nil {
		t.Fatal("python3 not on PATH: the compile test runs the real vendored compiler")
	}
	f.s.scopeCompiler = ScopeCompilerConfig{
		PepRoot:   scopeCompilePepRoot(t),
		StageRoot: f.stageRoot,
		PythonBin: runnerScript,
	}
	rec := scopeAuthDo(t, f.s.scopeCompile, http.MethodPost, "/api/scope/compile",
		map[string]any{"patterns": []string{"*.inscope.example", "api.inscope.example"}, "excludes": []string{"excluded.inscope.example"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("compile status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("compile body is not JSON: %v", err)
	}
	id, _ := body["id"].(string)
	if len(id) != 32 {
		t.Fatalf("compile response id = %q, want the persisted manifest id", id)
	}
	relPath, _ := body["manifest_path"].(string)
	goHash, _ := body["manifest_sha256"].(string)

	rec = scopeAuthDo(t, f.s.listScopeManifests, http.MethodGet, "/api/scope/manifests?limit=10", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var list struct {
		Manifests []db.ScopeManifest `json:"manifests"`
		Count     int                `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("list body is not JSON: %v", err)
	}
	// The shared test database may hold rows from earlier runs; ours must be
	// the newest (first) and appear exactly once.
	if len(list.Manifests) == 0 || list.Manifests[0].ID != id {
		t.Fatalf("list first row = %+v, want the freshly compiled manifest %s", list.Manifests, id)
	}
	row := list.Manifests[0]
	if row.ManifestSHA256 != goHash || row.Path != relPath ||
		row.AllowCount != 2 || row.ExcludeCount != 1 || row.CompiledBy != "scope-tester" {
		t.Fatalf("listed row mismatch: %+v (want id %s hash %s path %s)", row, id, goHash, relPath)
	}
	seen := 0
	for _, m := range list.Manifests {
		if m.ID == id {
			seen++
		}
	}
	if seen != 1 {
		t.Fatalf("our manifest id appears %d times, want exactly 1", seen)
	}
	// No host filesystem leak: neither the stage root nor any absolute path.
	stageAbs, _ := filepath.Abs(f.stageRoot)
	if strings.Contains(rec.Body.String(), stageAbs) || strings.Contains(rec.Body.String(), "/tmp/") {
		t.Fatalf("list leaks host paths: %s", rec.Body.String())
	}
}

// TestTaskCreateScopeAuthorityGate walks the PR8 authority decisions a task
// create request can hit.
func TestTaskCreateScopeAuthorityGate(t *testing.T) {
	f := newScopeAuthorityFixture(t)
	row := f.stageCompiledManifest("acme-corp", []string{"*.acme.example"}, "vault.acme.example")

	// Valid binding resolves to the row id.
	okRec := httptest.NewRecorder()
	okReq := withPrincipal(httptest.NewRequest(http.MethodPost, "/api/tasks", nil), Principal{UserID: 7, Username: "scope-tester"})
	auth, ok := f.s.createScopeAuthority(okRec, okReq, &createTaskReq{ScopeManifestID: row.ID})
	if !ok || auth.ManifestID != row.ID || auth.OptOut {
		t.Fatalf("valid binding must resolve to the row (ok=%v auth=%+v)", ok, auth)
	}

	// The store persists the binding and the sandbox run info carries it.
	task, err := f.pg.CreateTaskWithOptions("bound-task", "goal", db.TaskCreateOptions{
		ScopeAuthority: db.TaskScopeAuthority{ManifestID: row.ID},
	})
	if err != nil {
		t.Fatalf("create bound task: %v", err)
	}
	f.t.Cleanup(func() { _ = f.pg.DeleteTask(task.ID) })
	info, infoErr := taskSandboxRunInfoChecked(f.pg, f.t.TempDir(), strconv.FormatInt(task.ID, 10), f.stageRoot)
	if infoErr != nil {
		t.Fatalf("run info with binding: %v", infoErr)
	}
	if info.ScopeManifestSHA256 != row.ManifestSHA256 || len(info.ScopeManifestBytes) == 0 {
		t.Fatalf("run info missing the sealed manifest: sha=%q bytes=%d", info.ScopeManifestSHA256, len(info.ScopeManifestBytes))
	}
	if sha, err := sandbox.VerifyManifestBytes(info.ScopeManifestBytes); err != nil || !strings.EqualFold(sha, row.ManifestSHA256) {
		t.Fatalf("sealed bytes do not verify: sha=%s err=%v", sha, err)
	}

	// Tampering with the staged artifact fails closed everywhere.
	stagedAbs := filepath.Join(f.stageRoot, row.Path)
	raw, err := os.ReadFile(stagedAbs)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)/2] ^= 0x20
	if err := os.WriteFile(stagedAbs, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := taskSandboxRunInfoChecked(f.pg, f.t.TempDir(), strconv.FormatInt(task.ID, 10), f.stageRoot); err == nil {
		t.Fatal("a tampered bound manifest must fail the sandbox run info read")
	} else if !strings.Contains(err.Error(), "fail closed") && !strings.Contains(err.Error(), "mismatch") && !strings.Contains(err.Error(), "verification") {
		t.Fatalf("tamper error should name the verification failure: %v", err)
	}
	tamperReq := &createTaskReq{ScopeManifestID: row.ID}
	tamperRec := httptest.NewRecorder()
	if _, ok := f.s.createScopeAuthority(tamperRec, withPrincipal(httptest.NewRequest(http.MethodPost, "/api/tasks", nil), Principal{UserID: 7, Username: "scope-tester"}), tamperReq); ok {
		t.Fatal("binding to a tampered manifest must refuse")
	}
	if tamperRec.Code != http.StatusBadGateway {
		t.Fatalf("tampered binding status = %d, want 502 (body: %s)", tamperRec.Code, tamperRec.Body.String())
	}
	if _, code := scopeAuthErrBody(t, tamperRec); code != "SCOPE_COMPILER_TAMPERED" {
		t.Fatalf("tampered binding code = %q, want SCOPE_COMPILER_TAMPERED", code)
	}

	// Unknown id → 404.
	unknownRec := httptest.NewRecorder()
	if _, ok := f.s.createScopeAuthority(unknownRec, withPrincipal(httptest.NewRequest(http.MethodPost, "/api/tasks", nil), Principal{UserID: 7, Username: "scope-tester"}), &createTaskReq{ScopeManifestID: "no-such-manifest"}); ok {
		t.Fatal("unknown manifest id must refuse")
	}
	if unknownRec.Code != http.StatusNotFound {
		t.Fatalf("unknown manifest status = %d, want 404", unknownRec.Code)
	}

	// Opt-out recording and validation.
	optRec := httptest.NewRecorder()
	optAuth, optOK := f.s.createScopeAuthority(optRec, withPrincipal(httptest.NewRequest(http.MethodPost, "/api/tasks", nil), Principal{UserID: 7, Username: "scope-tester"}), &createTaskReq{ScopeOptOut: true, ScopeOptOutReason: "local lab only"})
	if !optOK || !optAuth.OptOut || optAuth.Reason != "local lab only" {
		t.Fatalf("opt-out with a reason must resolve (ok=%v auth=%+v)", optOK, optAuth)
	}
	noReasonRec := httptest.NewRecorder()
	if _, ok := f.s.createScopeAuthority(noReasonRec, withPrincipal(httptest.NewRequest(http.MethodPost, "/api/tasks", nil), Principal{UserID: 7, Username: "scope-tester"}), &createTaskReq{ScopeOptOut: true}); ok {
		t.Fatal("opt-out without a reason must refuse")
	}
	if noReasonRec.Code != http.StatusBadRequest {
		t.Fatalf("opt-out without reason status = %d, want 400", noReasonRec.Code)
	}
	conflictRec := httptest.NewRecorder()
	if _, ok := f.s.createScopeAuthority(conflictRec, withPrincipal(httptest.NewRequest(http.MethodPost, "/api/tasks", nil), Principal{UserID: 7, Username: "scope-tester"}), &createTaskReq{ScopeManifestID: row.ID, ScopeOptOut: true, ScopeOptOutReason: "x"}); ok {
		t.Fatal("binding + opt-out must refuse")
	}
	if conflictRec.Code != http.StatusBadRequest {
		t.Fatalf("binding + opt-out status = %d, want 400", conflictRec.Code)
	}

	// The gate: requireScopeManifest + no authority → 422 SCOPE_REQUIRED.
	f.s.requireScopeManifest = true
	gateRec := httptest.NewRecorder()
	if _, ok := f.s.createScopeAuthority(gateRec, withPrincipal(httptest.NewRequest(http.MethodPost, "/api/tasks", nil), Principal{UserID: 7, Username: "scope-tester"}), &createTaskReq{}); ok {
		t.Fatal("the creation gate must refuse an unscoped task")
	}
	if gateRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("gate status = %d, want 422 (body: %s)", gateRec.Code, gateRec.Body.String())
	}
	msg, code := scopeAuthErrBody(t, gateRec)
	if code != "SCOPE_REQUIRED" {
		t.Fatalf("gate code = %q, want SCOPE_REQUIRED", code)
	}
	if msg == "" {
		t.Fatal("gate error must carry a message")
	}
	// ...but a recorded opt-out satisfies it.
	optOKRec := httptest.NewRecorder()
	var gateOK bool
	_, gateOK = f.s.createScopeAuthority(optOKRec, withPrincipal(httptest.NewRequest(http.MethodPost, "/api/tasks", nil), Principal{UserID: 7, Username: "scope-tester"}), &createTaskReq{ScopeOptOut: true, ScopeOptOutReason: "approved by ops"})
	if !gateOK {
		t.Fatal("the gate must accept a recorded opt-out")
	}
}

// TestTaskScopeAuthorityPatch walks the PATCH /api/tasks/{id} scope fragment.
func TestTaskScopeAuthorityPatch(t *testing.T) {
	f := newScopeAuthorityFixture(t)
	row := f.stageCompiledManifest("patch-program", []string{"*.patch.example"})
	task, err := f.m.CreateTaskWithOptions("patch-scope-task", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}

	patchCall := func(body map[string]any) *httptest.ResponseRecorder {
		f.t.Helper()
		var buf bytes.Buffer
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			f.t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPatch, "/api/tasks/"+task.ID, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.SetPathValue("id", task.ID)
		rec := httptest.NewRecorder()
		f.s.updateTaskMetadata(rec, withPrincipal(req, Principal{UserID: 7, Username: "scope-tester"}))
		return rec
	}

	// Bind a valid manifest.
	rec := patchCall(map[string]any{"scope_manifest_id": row.ID})
	if rec.Code != http.StatusOK {
		t.Fatalf("patch bind status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var dto map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
		t.Fatalf("patch body is not JSON: %v", err)
	}
	// scope_opt_out carries omitempty: false renders as absent.
	if optOut, present := dto["scope_opt_out"].(bool); present && optOut {
		t.Fatalf("bound task must not report scope_opt_out: %v", dto)
	}
	if dto["scope_manifest_id"] != row.ID {
		t.Fatalf("patched task scope mismatch: %v", dto)
	}
	// The binding persists and reaches the sandbox run info.
	info, infoErr := taskSandboxRunInfoChecked(f.pg, f.t.TempDir(), task.ID, f.stageRoot)
	if infoErr != nil || info.ScopeManifestSHA256 != row.ManifestSHA256 {
		t.Fatalf("run info after patch bind: sha=%q err=%v", info.ScopeManifestSHA256, infoErr)
	}

	// Record an opt-out (replaces the binding).
	rec = patchCall(map[string]any{"scope_opt_out": true, "scope_opt_out_reason": "operator decision"})
	if rec.Code != http.StatusOK {
		t.Fatalf("patch opt-out status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	taskNum, _ := strconv.ParseInt(task.ID, 10, 64)
	got, err := f.pg.GetTask(taskNum)
	if err != nil || got == nil {
		t.Fatalf("GetTask after opt-out: %+v %v", got, err)
	}
	if !got.ScopeOptOut || got.ScopeOptOutReason != "operator decision" || got.ScopeOptOutBy != "scope-tester" || got.ScopeOptOutAt == nil {
		t.Fatalf("opt-out not recorded by patch: %+v", got)
	}
	if got.ScopeManifestID != "" {
		t.Fatalf("opt-out patch must clear the binding, got %q", got.ScopeManifestID)
	}

	// Invalid shapes are 400; unknown manifest 404; tampered staged file 502.
	for _, tc := range []struct {
		name string
		body map[string]any
		want int
		code string
	}{{"opt-out without reason", map[string]any{"scope_opt_out": true}, http.StatusBadRequest, ""},
		{"binding + opt-out", map[string]any{"scope_manifest_id": row.ID, "scope_opt_out": true, "scope_opt_out_reason": "x"}, http.StatusBadRequest, ""},
		{"unknown manifest", map[string]any{"scope_manifest_id": "no-such-manifest"}, http.StatusNotFound, ""},
		{"bare opt-out false", map[string]any{"scope_opt_out": false}, http.StatusBadRequest, ""}} {
		rec := patchCall(tc.body)
		if rec.Code != tc.want {
			t.Fatalf("%s: status = %d, want %d (body: %s)", tc.name, rec.Code, tc.want, rec.Body.String())
		}
	}

	// Tamper the staged artifact, then rebinding must fail closed 502.
	stagedAbs := filepath.Join(f.stageRoot, row.Path)
	raw, err := os.ReadFile(stagedAbs)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 0x20
	if err := os.WriteFile(stagedAbs, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	rec = patchCall(map[string]any{"scope_manifest_id": row.ID})
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("tampered patch bind status = %d, want 502 (body: %s)", rec.Code, rec.Body.String())
	}
	if _, code := scopeAuthErrBody(t, rec); code != "SCOPE_COMPILER_TAMPERED" {
		t.Fatalf("tampered patch bind code = %q, want SCOPE_COMPILER_TAMPERED", code)
	}
}

// TestSandboxRunInfoUnboundTaskNoManifest pins the no-binding path: a task
// without scope_manifest_id carries no manifest bytes and no error, even with
// the staging root wired.
func TestSandboxRunInfoUnboundTaskNoManifest(t *testing.T) {
	f := newScopeAuthorityFixture(t)
	task, err := f.pg.CreateTaskWithOptions("unbound-task", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	f.t.Cleanup(func() { _ = f.pg.DeleteTask(task.ID) })
	info, infoErr := taskSandboxRunInfoChecked(f.pg, f.t.TempDir(), strconv.FormatInt(task.ID, 10), f.stageRoot)
	if infoErr != nil {
		t.Fatalf("unbound run info: %v", infoErr)
	}
	if info.ScopeManifestSHA256 != "" || len(info.ScopeManifestBytes) != 0 {
		t.Fatalf("unbound task must not carry manifest bytes")
	}
}

// TestTaskCreateTargetOutsideManifest is the L3 split-brain guard contract:
// a task bound to a compiled manifest must refuse — with 422
// TARGET_OUTSIDE_MANIFEST, before any row is persisted — when any of its
// seeded targets (goal host, whitelisted intercept rule, credential domain)
// sits outside the manifest, while in-manifest targets bind as before.
func TestTaskCreateTargetOutsideManifest(t *testing.T) {
	f := newScopeAuthorityFixture(t)
	// NOTE: the fixture stages every manifest under one fixed staging path,
	// so a second stageCompiledManifest overwrites the first staged bytes.
	// Everything that touches the acme manifest below must therefore run
	// before "other-corp" is staged.
	row := f.stageCompiledManifest("acme-corp", []string{"*.acme.example"}, "vault.acme.example")

	// In-manifest goal target: the binding resolves as before.
	okRec := httptest.NewRecorder()
	auth, ok := f.s.createScopeAuthority(okRec, withPrincipal(httptest.NewRequest(http.MethodPost, "/api/tasks", nil), Principal{UserID: 7, Username: "scope-tester"}),
		&createTaskReq{ScopeManifestID: row.ID, Goal: "scan api.acme.example for vulnerabilities"})
	if !ok || auth.ManifestID != row.ID {
		t.Fatalf("in-manifest goal must bind (ok=%v auth=%+v body=%s)", ok, auth, okRec.Body.String())
	}

	refuse := func(req *createTaskReq) *httptest.ResponseRecorder {
		f.t.Helper()
		rec := httptest.NewRecorder()
		if _, ok := f.s.createScopeAuthority(rec, withPrincipal(httptest.NewRequest(http.MethodPost, "/api/tasks", nil), Principal{UserID: 7, Username: "scope-tester"}), req); ok {
			f.t.Fatalf("request must refuse: %+v", req)
		}
		if rec.Code != http.StatusUnprocessableEntity {
			f.t.Fatalf("status = %d, want 422 (body: %s)", rec.Code, rec.Body.String())
		}
		msg, code := scopeAuthErrBody(f.t, rec)
		if code != "TARGET_OUTSIDE_MANIFEST" {
			f.t.Fatalf("code = %q, want TARGET_OUTSIDE_MANIFEST", code)
		}
		if msg == "" {
			f.t.Fatal("the 422 must name the offending seeded target")
		}
		return rec
	}

	// Goal target outside the manifest.
	refuse(&createTaskReq{ScopeManifestID: row.ID, Goal: "attack evil.example"})
	// Goal target excluded by the manifest (wildcard allow covers it, exclusion wins).
	refuse(&createTaskReq{ScopeManifestID: row.ID, Goal: "scan vault.acme.example and report"})
	// Whitelisted intercept rule outside the manifest; block rules never widen
	// the scope and are not validated.
	refuse(&createTaskReq{ScopeManifestID: row.ID,
		InterceptRules: []taskInterceptRuleReq{{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "secret.other.example"}}})
	okBlock := httptest.NewRecorder()
	if _, ok := f.s.createScopeAuthority(okBlock, withPrincipal(httptest.NewRequest(http.MethodPost, "/api/tasks", nil), Principal{UserID: 7, Username: "scope-tester"}),
		&createTaskReq{ScopeManifestID: row.ID, Goal: "scan api.acme.example",
			InterceptRules: []taskInterceptRuleReq{{Enabled: true, Action: "block", Kind: "exact_domain", Pattern: "totally.unrelated.example"}}}); !ok {
		t.Fatalf("a block rule naming an out-of-manifest host must not refuse (body: %s)", okBlock.Body.String())
	}
	// Credential domain outside the manifest.
	refuse(&createTaskReq{ScopeManifestID: row.ID, Goal: "scan api.acme.example",
		Credentials: []taskCredentialReq{{Domain: "vpn.other.example", Username: "u", Password: "p"}}})
	// A rule the manifest cannot cover entirely (suffix over the excluded apex
	// base) is the same split-brain.
	refuse(&createTaskReq{ScopeManifestID: row.ID, Goal: "scan api.acme.example",
		InterceptRules: []taskInterceptRuleReq{{Enabled: true, Action: "allow", Kind: "domain_suffix", Pattern: "*.other.example"}}})

	// Without a binding there is no authority to compare against: unchanged.
	freeRec := httptest.NewRecorder()
	if _, ok := f.s.createScopeAuthority(freeRec, withPrincipal(httptest.NewRequest(http.MethodPost, "/api/tasks", nil), Principal{UserID: 7, Username: "scope-tester"}),
		&createTaskReq{Goal: "attack evil.example"}); !ok {
		t.Fatal("an unbound task must not hit the target guard")
	}

	// PATCH rebind: a task whose goal target sits outside the NEW manifest is
	// refused; an in-manifest task rebinds as before.
	outTask, err := f.m.CreateTaskWithOptions("rebind-out", "attack evil.example", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	outNum, _ := strconv.ParseInt(outTask.ID, 10, 64)
	f.t.Cleanup(func() { _ = f.pg.DeleteTask(outNum) })
	inTask, err := f.m.CreateTaskWithOptions("rebind-in", "scan api.acme.example for vulnerabilities", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	inNum, _ := strconv.ParseInt(inTask.ID, 10, 64)
	f.t.Cleanup(func() { _ = f.pg.DeleteTask(inNum) })

	patchCall := func(taskID, manifest string) *httptest.ResponseRecorder {
		f.t.Helper()
		var buf bytes.Buffer
		if err := json.NewEncoder(&buf).Encode(map[string]any{"scope_manifest_id": manifest}); err != nil {
			f.t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPatch, "/api/tasks/"+taskID, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.SetPathValue("id", taskID)
		rec := httptest.NewRecorder()
		f.s.updateTaskMetadata(rec, withPrincipal(req, Principal{UserID: 7, Username: "scope-tester"}))
		return rec
	}
	rec := patchCall(outTask.ID, row.ID)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("rebind of an out-of-manifest task = %d, want 422 (body: %s)", rec.Code, rec.Body.String())
	}
	if _, code := scopeAuthErrBody(t, rec); code != "TARGET_OUTSIDE_MANIFEST" {
		t.Fatalf("rebind code = %q, want TARGET_OUTSIDE_MANIFEST", code)
	}
	if rec = patchCall(inTask.ID, row.ID); rec.Code != http.StatusOK {
		t.Fatalf("rebind of an in-manifest task = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	// And an in-manifest task cannot rebind to a manifest that does not cover
	// it. Staged last: it overwrites the acme bytes in the shared staging path.
	other := f.stageCompiledManifest("other-corp", []string{"*.other.example"})
	if rec = patchCall(inTask.ID, other.ID); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("rebind to a non-covering manifest = %d, want 422 (body: %s)", rec.Code, rec.Body.String())
	}
}
