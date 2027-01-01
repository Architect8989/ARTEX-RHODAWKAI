package server

// finding_validation_test.go — the PR16 contract suite. Route registration,
// the verdict parser, the finding-JSON builder, the redacted environment and
// the fail-closed subprocess paths run WITHOUT PostgreSQL (zero skips); the
// endpoint flows through the REAL vendored validate_core.py are live-PG tests
// that skip cleanly without ARTEX_PG_DSN and run green with it (python3 is
// expected on PATH — the same interpreter the production runtime uses).

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rhodawk-AI/platform/db"
	"github.com/Rhodawk-AI/platform/sandbox"
	"github.com/Rhodawk-AI/platform/server/perm"
)

// ---- non-PG: route registration + pure helpers ----

func TestFindingValidationRoutesRegisteredAuthenticated(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	mux := s.apiRoutes()
	p, ok := mux.perms["POST /api/exploration/findings/{id}/validate"]
	if !ok {
		t.Fatal("POST /api/exploration/findings/{id}/validate is not registered in apiRoutes")
	}
	if p != perm.Authenticated {
		t.Fatalf("validate permission = %v, want perm.Authenticated", p)
	}
}

func TestParseValidatorVerdict(t *testing.T) {
	full := `{"status":"validated_finding","gate_verdict":"pass","technically_confirmed":true,
                "chain_required_unproven":false,"scope_enforced":true,"evidence_linked":true,
                "rejection_reasons":[],"verifier_trace":[{"method":"GET","url":"http://x/","status":200}],
                "vuln_class":"ssrf","evidence_id":"ev-1","generated_at":"2026-01-01T00:00:00",
                "validation":{"status":"validated_finding"}}`
	pv, err := parseValidatorVerdict([]byte(full))
	if err != nil {
		t.Fatalf("full verdict rejected: %v", err)
	}
	if pv.Status != db.PlatformValidationValidated || !pv.ScopeEnforced || !pv.EvidenceLinked || !pv.IsReportReady() {
		t.Fatalf("parsed verdict = %+v", pv)
	}
	if len(pv.VerifierTrace) != 1 || pv.VerifierTrace[0]["url"] != "http://x/" {
		t.Fatalf("verifier_trace = %+v", pv.VerifierTrace)
	}

	// Missing verification-critical fields → fail closed.
	for name, body := range map[string]string{
		"no status":          `{"gate_verdict":"pass","technically_confirmed":true,"chain_required_unproven":false,"scope_enforced":true,"evidence_linked":true}`,
		"no gate_verdict":    `{"status":"validated_finding","technically_confirmed":true,"chain_required_unproven":false,"scope_enforced":true,"evidence_linked":true}`,
		"no scope_enforced":  `{"status":"validated_finding","gate_verdict":"pass","technically_confirmed":true,"chain_required_unproven":false,"evidence_linked":true}`,
		"no evidence_linked": `{"status":"validated_finding","gate_verdict":"pass","technically_confirmed":true,"chain_required_unproven":false,"scope_enforced":true}`,
		"garbage":            `not json at all`,
		"array":              `[1,2,3]`,
		"empty":              ``,
	} {
		if _, err := parseValidatorVerdict([]byte(body)); err == nil {
			t.Errorf("%s verdict must be rejected, was accepted", name)
		}
	}
}

func TestFindingValidatorEnvRedaction(t *testing.T) {
	// Everything the server process carries must be structurally absent.
	t.Setenv("ARTEX_RUNNER_TOKEN", "secret-runner-token")
	t.Setenv("ARTEX_PG_DSN", "postgres://secret@db/artex")
	t.Setenv("OPENAI_API_KEY", "sk-secret")
	t.Setenv("JWT_SECRET", "jwt-secret")
	env := findingValidatorEnv("/usr/bin:/bin", "/opt/validation", "/sessions/v1", "/sessions/v1/tmp", map[string]string{
		"PLAYWRIGHT_BROWSERS_PATH": "/opt/ms-playwright",
		"ARTEX_VALIDATOR_TIMEOUT":  "60",
	})
	joined := "\x00" + strings.Join(env, "\x00") + "\x00"
	for _, secret := range []string{"ARTEX_RUNNER_TOKEN", "ARTEX_PG_DSN", "OPENAI_API_KEY", "JWT_SECRET", "secret-runner-token", "sk-secret", "postgres://secret"} {
		if strings.Contains(joined, secret) {
			t.Errorf("redacted env leaks %q: %v", secret, env)
		}
	}
	want := []string{
		"PATH=/usr/bin:/bin", "HOME=/sessions/v1", "TMPDIR=/sessions/v1/tmp",
		"XDG_CACHE_HOME=/sessions/v1/tmp", "PYTHONPATH=/opt/validation",
		"PYTHONNOUSERSITE=1", "PYTHONDONTWRITEBYTECODE=1",
		"LC_ALL=C.UTF-8", "LANG=C.UTF-8",
		// The two forwarded image-provided infrastructure values.
		"PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright", "ARTEX_VALIDATOR_TIMEOUT=60",
	}
	if len(env) != len(want) {
		t.Fatalf("env = %v, want exactly %v", env, want)
	}
	for i, w := range want {
		if env[i] != w {
			t.Errorf("env[%d] = %q, want %q", i, env[i], w)
		}
	}
}

func TestBuildValidatorFindingJSON(t *testing.T) {
	// Structured input cannot override identity; CORS acao/acac come only
	// from the bound proof head.
	f := &db.DBFinding{ID: 7, VulnClass: "CORS", Name: "n", Severity: "high",
		Summary: "s", Evidence: `{"platform_verifier":{"acao":"https://evil","acac":"true","oob_payloads":{"x":1}}}`}
	body, err := buildValidatorFindingJSON(f, "https://api.target.com/x", extractPlatformVerifierInput(f.Evidence), corsProofInput{hasProof: true, acao: "*", acacTrue: false}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	if m["acao"] != "*" {
		t.Errorf("acao = %v, want the proof-head value *", m["acao"])
	}
	if _, ok := m["acac"]; ok {
		t.Error("acac must be absent when the proof head lacks a true value")
	}
	if m["vuln_class"] != "CORS" || m["severity"] != "high" {
		t.Errorf("identity fields = %v/%v, want the row's own values", m["vuln_class"], m["severity"])
	}
	if _, ok := m["oob_payloads"]; !ok {
		t.Error("structured verifier input must pass through")
	}
	// Without any bound proof, a CORS finding must present NO acao at all
	// (Gate A kills on acao=None — fail closed, no reporter claim can change it).
	body, err = buildValidatorFindingJSON(f, "", nil, corsProofInput{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	m = map[string]any{}
	_ = json.Unmarshal(body, &m)
	if _, ok := m["acao"]; ok {
		t.Errorf("unproven CORS finding must not carry acao, got %v", m["acao"])
	}
	if _, ok := m["acac"]; ok {
		t.Errorf("unproven CORS finding must not carry acac, got %v", m["acac"])
	}
}

func TestFindingValidatorEnvOmitsUnsetForwardedValues(t *testing.T) {
	// A deployment without the image-provided values (bare metal, no browser
	// install) forwards nothing: the validator env stays the fixed nine-entry
	// allowlist and never carries empty PLAYWRIGHT_BROWSERS_PATH/ARTEX_...
	// entries that would confuse the child.
	env := findingValidatorEnv("/usr/bin:/bin", "/opt/validation", "/sessions/v1", "/sessions/v1/tmp", map[string]string{
		"PLAYWRIGHT_BROWSERS_PATH": "   ",
		"ARTEX_VALIDATOR_TIMEOUT":  "",
	})
	for _, key := range []string{"PLAYWRIGHT_BROWSERS_PATH=", "ARTEX_VALIDATOR_TIMEOUT="} {
		for _, kv := range env {
			if strings.HasPrefix(kv, key) {
				t.Errorf("blank forwarded value must be omitted, got %q in %v", kv, env)
			}
		}
	}
	// Unknown or secret-named keys in the forward map are structurally
	// impossible: the allowlist iterates a fixed key list.
	env = findingValidatorEnv("/usr/bin:/bin", "/opt/validation", "/sessions/v1", "/sessions/v1/tmp", map[string]string{
		"OPENAI_API_KEY": "sk-secret",
	})
	if strings.Contains(strings.Join(env, "\x00"), "sk-secret") {
		t.Fatalf("forward map leaked a non-allowlisted key: %v", env)
	}
}

func TestBuildValidatorFindingJSONTrafficBindings(t *testing.T) {
	// A DOM-XSS finding with bound traffic rows forwards metadata-only
	// references (id/snapshot_id/role/position) — never request/response
	// heads, which can carry credentials (§2.5 redaction contract).
	f := &db.DBFinding{ID: 42, VulnClass: "XSS", Name: "DOM XSS via fragment",
		Severity: "high", Summary: "s", Evidence: "reflected"}
	bindings := []map[string]any{
		{"id": int64(7), "snapshot_id": "abc123", "role": "proof", "position": 0},
		{"id": int64(9), "snapshot_id": "def456", "role": "repro", "position": 1},
	}
	body, err := buildValidatorFindingJSON(f, "https://target.example/#name=x", nil, corsProofInput{}, bindings)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	tb, ok := m["traffic_bindings"].([]any)
	if !ok || len(tb) != 2 {
		t.Fatalf("traffic_bindings = %v, want 2 metadata rows", m["traffic_bindings"])
	}
	first := tb[0].(map[string]any)
	if first["id"] != float64(7) || first["snapshot_id"] != "abc123" || first["role"] != "proof" {
		t.Errorf("binding row = %v, want the metadata fields", first)
	}
	for _, forbidden := range []string{"req_head", "resp_head", "request", "response", "headers"} {
		if _, ok := first[forbidden]; ok {
			t.Errorf("binding row carries %q — snapshot content must stay in Postgres", forbidden)
		}
	}
	// A finding with no bound rows carries no traffic_bindings key at all.
	body, err = buildValidatorFindingJSON(f, "https://target.example/#name=x", nil, corsProofInput{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	m = map[string]any{}
	_ = json.Unmarshal(body, &m)
	if _, ok := m["traffic_bindings"]; ok {
		t.Error("traffic_bindings must be absent when the finding has no bound rows")
	}
}

func TestCorsHeadValues(t *testing.T) {
	acao, acac := corsHeadValues("HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true\nX-Other: 1\n")
	if acao != "*" || !acac {
		t.Fatalf("acao/acac = %q/%v, want */true", acao, acac)
	}
	if acao, acac := corsHeadValues("HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: *\n"); acao != "*" || acac {
		t.Fatalf("missing ACAC must read false, got %q/%v", acao, acac)
	}
	if acao, acac := corsHeadValues(""); acao != "" || acac {
		t.Fatalf("empty head must read empty, got %q/%v", acao, acac)
	}
	if _, acac := corsHeadValues("HTTP/1.1 200 OK\naccess-control-allow-credentials: TRUE\n"); !acac {
		t.Fatal("case-insensitive true must be accepted")
	}
}

// stubValidatorRunner is the injected test seam for fail-closed paths.
type stubValidatorRunner struct {
	stdout string
	stderr string
	err    error
}

func (r stubValidatorRunner) runValidate(context.Context, string, []string, []string, []byte) ([]byte, []byte, error) {
	return []byte(r.stdout), []byte(r.stderr), r.err
}

func TestFindingValidatorSubprocessTimeoutKillsProcessGroup(t *testing.T) {
	// The child spawns a grandchild and waits for it: if the runner only
	// SIGKILLed the leader, `wait` would keep the session alive for 30s.
	// The killpg discipline must end the whole group within the deadline.
	runner := execFindingValidator{}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, err := runner.runValidate(ctx, t.TempDir(),
		[]string{"PATH=/usr/bin:/bin"}, []string{"/bin/sh", "-c", "sleep 30 & wait"}, nil)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("timeout run must fail")
	}
	if elapsed > 10*time.Second {
		t.Fatalf("run took %v — the process group was not killed on time", elapsed)
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skipf("/bin/sh unavailable: %v", err)
	}
}

// ---- live-PG: endpoint flows through the REAL vendored validator ----

type findingValidationFixture struct {
	t  *testing.T
	m  *Manager
	s  *Server
	pg *db.DB
}

func newFindingValidationFixture(t *testing.T) *findingValidationFixture {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := &Server{m: m, engine: NewEngine(m), ctx: t.Context()}
	// Wire the REAL vendored validator with per-test staging roots. The root
	// must be ABSOLUTE: the validator subprocess runs with cwd = its session
	// directory, so a relative path would resolve against the wrong directory.
	validatorRoot, err := filepath.Abs("../validation")
	if err != nil {
		t.Fatal(err)
	}
	sessions := filepath.Join(t.TempDir(), "validator-sessions")
	s.findingValidator = FindingValidatorConfig{
		ValidatorRoot: validatorRoot,
		SessionRoot:   sessions,
		Timeout:       120 * time.Second,
	}
	if err := os.MkdirAll(sessions, 0o700); err != nil {
		t.Fatal(err)
	}
	s.scopeCompiler.StageRoot = t.TempDir()
	requirePython(t)
	return &findingValidationFixture{t: t, m: m, s: s, pg: m.pg}
}

func requirePython(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not on PATH: %v", err)
	}
}

func (f *findingValidationFixture) do(handler http.HandlerFunc, method, target string, pathID ...string) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequest(method, target, nil)
	if len(pathID) > 0 && pathID[0] != "" {
		req.SetPathValue("id", pathID[0])
	}
	rec := httptest.NewRecorder()
	handler(rec, withPrincipal(req, Principal{UserID: 7, Username: "validation-tester"}))
	return rec
}

// task creates the fixture task and returns (numeric id, string id).
func (f *findingValidationFixture) task() (int64, string) {
	f.t.Helper()
	task, err := f.m.CreateTaskWithOptions("pr16 validation fixture", "goal", db.TaskCreateOptions{})
	if err != nil {
		f.t.Fatal(err)
	}
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		f.t.Fatalf("task id %q: %v", task.ID, err)
	}
	id := tid
	f.t.Cleanup(func() { f.pg.DeleteTaskCascade(id, false, true) })
	return tid, task.ID
}

// finding seeds a standalone findings row (optionally with structured
// platform_verifier JSON as its evidence) and returns its id.
func (f *findingValidationFixture) finding(taskID int64, vulnClass, evidence string) int64 {
	f.t.Helper()
	id, err := f.pg.AddFinding(taskID, 0, vulnClass, "pr16 finding", "high", "PR16 fixture finding", evidence, "tester", nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

// bindSnapshot attaches one evidence snapshot to the finding as a traffic
// binding (the trusted artifact the Gate A CORS inputs derive from). The
// snapshot row is removed on cleanup so the shared database stays clean.
func (f *findingValidationFixture) bindSnapshot(findingID int64, s db.TrafficEvidenceSnapshot, role string) {
	f.t.Helper()
	err := f.pg.WithEvidenceTx(f.t.Context(), func(tx *sql.Tx) error {
		return db.AddFindingTrafficTx(tx, findingID, []db.PreparedTrafficEvidence{{
			Ref:      db.TrafficRef{TrafficID: s.SourceTrafficID, Role: role},
			Snapshot: s,
		}})
	})
	if err != nil {
		f.t.Fatal(err)
	}
	sid := s.ID
	f.t.Cleanup(func() {
		// Bindings first: the snapshot FK would refuse a bare delete while the
		// finding's binding still references the row.
		if _, err := f.pg.Exec(`DELETE FROM finding_traffic_bindings WHERE snapshot_id=$1`, sid); err != nil {
			f.t.Errorf("cleanup binding: %v", err)
		}
		if _, err := f.pg.Exec(`DELETE FROM traffic_evidence_snapshots WHERE id=$1`, sid); err != nil {
			f.t.Errorf("cleanup snapshot: %v", err)
		}
	})
}

// bindScopeManifest builds + seals a real CompiledScopeManifest for the test
// program, stages it under the scope-compile staging root, records the
// scope_manifests row and binds the task to it — the same authority chain
// (compile → verify → bind) the production flow uses.
func (f *findingValidationFixture) bindScopeManifest(taskID int64) {
	f.t.Helper()
	m, err := sandbox.BuildCompiledScopeManifest(sandbox.ScopeManifestInput{
		Handle:       "pr16-test",
		ProgramName:  "PR16 test program",
		ScopeDomains: []string{"127.0.0.1", "*.pr16-target.example", "*.pr16-callback.example"},
	})
	if err != nil {
		f.t.Fatal(err)
	}
	rel := "pr16-test-manifest.json"
	if err := sandbox.WriteManifestFile(filepath.Join(f.s.scopeCompiler.StageRoot, rel), m); err != nil {
		f.t.Fatal(err)
	}
	id, err := f.pg.CreateScopeManifest(f.t.Context(), db.ScopeManifest{
		ProgramHandle:  m.ProgramHandle,
		Platform:       "manual",
		AuthMode:       m.AuthMode,
		ManifestSHA256: m.ManifestSHA256,
		Path:           rel,
		AllowCount:     len(m.AllowPatterns),
		ExcludeCount:   len(m.ExcludePatterns),
	})
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.pg.Exec(`UPDATE tasks SET scope_manifest_id=$2 WHERE id=$1`, taskID, id); err != nil {
		f.t.Fatal(err)
	}
}

func (f *findingValidationFixture) validate(findingID int64) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.do(f.s.validateFinding, "POST", fmt.Sprintf("/api/exploration/findings/%d/validate", findingID), fmt.Sprint(findingID))
}

func decodeValidationResponse(t *testing.T, rec *httptest.ResponseRecorder) findingValidationResponse {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("POST validate = %d: %s", rec.Code, rec.Body.String())
	}
	var resp findingValidationResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("validate body is not JSON: %v (%s)", err, rec.Body.String())
	}
	return resp
}

func TestFindingValidationGateAKillsCORS(t *testing.T) {
	f := newFindingValidationFixture(t)
	tid, _ := f.task()
	findingID := f.finding(tid, "CORS", "CORS misconfiguration on the API origin")

	// Bound proof traffic answers ACAO: * with NO ACAC — Gate A's kill signal.
	s := db.TrafficEvidenceSnapshot{
		SourceTrafficID: fmt.Sprintf("t-pr16-cors-%d", findingID), CapturedAt: 1,
		URL: "https://api.target.com/v1/whoami", Method: "OPTIONS", Status: 200,
		ReqHead:  "OPTIONS /v1/whoami HTTP/1.1\nOrigin: https://evil.example\n",
		RespHead: "HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: *\n",
		ReqHash:  "rh", RespHash: "ph",
	}
	s.ID = db.TrafficSnapshotID(s)
	f.bindSnapshot(findingID, s, "proof")

	rec := f.validate(findingID)
	resp := decodeValidationResponse(t, rec)
	pv := resp.PlatformValidation
	if pv == nil {
		t.Fatal("validation response carries no platform_validation")
	}
	if pv.Status == db.PlatformValidationValidated || resp.ReportReady {
		t.Fatalf("Gate A must reject a credentialed-less CORS finding: %+v", pv)
	}
	if len(pv.RejectionReasons) == 0 || !strings.Contains(strings.Join(pv.RejectionReasons, "; "), "Access-Control-Allow-Credentials") {
		t.Fatalf("rejection_reasons must name the kill signal: %+v", pv.RejectionReasons)
	}
	if pv.GateVerdict != "kill" {
		t.Fatalf("gate_verdict = %q, want kill", pv.GateVerdict)
	}
	if pv.TechnicallyConfirmed {
		t.Fatal("a Gate A kill never runs the verifier (technically_confirmed must stay false)")
	}

	// The verdict is persisted on the finding (detail endpoint reports it).
	var detail struct {
		PlatformValidation *db.PlatformValidation `json:"platform_validation"`
		ReportReady        bool                   `json:"report_ready"`
	}
	rec = f.do(f.s.getFinding, "GET", fmt.Sprintf("/api/exploration/findings/%d", findingID), fmt.Sprint(findingID))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET finding = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.PlatformValidation == nil || detail.PlatformValidation.Status != pv.Status || detail.ReportReady {
		t.Fatalf("detail verdict = %+v ready=%v", detail.PlatformValidation, detail.ReportReady)
	}

	// Specific-finding export failing the gate → 422 REPORT_NOT_READY
	// (with ARTEX_REQUIRE_PLATFORM_VALIDATION on — compose default).
	f.s.requirePlatformValidation = true
	rec = f.do(f.s.findingsExport, "GET", fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d&format=md-single", findingID))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("blocked selected export = %d: %s, want 422 REPORT_NOT_READY", rec.Code, rec.Body.String())
	}
	var body struct {
		Code             string   `json:"code"`
		RejectionReasons []string `json:"rejection_reasons"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("422 body is not JSON: %v (%s)", err, rec.Body.String())
	}
	if body.Code != "REPORT_NOT_READY" || len(body.RejectionReasons) == 0 {
		t.Fatalf("422 body = %+v", body)
	}
}

func TestFindingValidationValidatedFindingExports(t *testing.T) {
	f := newFindingValidationFixture(t)
	tid, _ := f.task()
	f.bindScopeManifest(tid)

	// An SSRF finding whose verifier oracle is the OOB correlation: the
	// payload marker and the recorded interaction match, so the vendored
	// validator confirms WITHOUT any live network traffic.
	marker := "ssrf-" + fmt.Sprintf("%012x", time.Now().UnixNano()%0xffffffffffff) + ".pr16-callback.example"
	block := map[string]any{
		"oob_payloads": map[string]any{
			"ssrf": []map[string]string{{"marker": marker, "payload": "http://" + marker + "/"}},
		},
		"oob_interactions": []map[string]string{
			{"protocol": "dns", "full-id": marker, "unique-id": strings.Split(marker, ".")[0], "ts": "2026-01-01T00:00:00Z"},
		},
	}
	raw, _ := json.Marshal(map[string]any{"platform_verifier": block})
	findingID := f.finding(tid, "ssrf", string(raw))

	rec := f.validate(findingID)
	resp := decodeValidationResponse(t, rec)
	pv := resp.PlatformValidation
	if pv == nil {
		t.Fatal("validation response carries no platform_validation")
	}
	if pv.Status != db.PlatformValidationValidated || !pv.TechnicallyConfirmed ||
		!pv.ScopeEnforced || !pv.EvidenceLinked || !resp.ReportReady || !pv.IsReportReady() {
		t.Fatalf("verified+scoped+evidence-linked finding must validate: %+v (ready %v)", pv, resp.ReportReady)
	}
	if len(pv.VerifierTrace) != 0 || pv.ChainRequiredUnproven {
		t.Fatalf("oob trace is empty and ssrf is chain-free: %+v", pv)
	}
	if resp.FindingID != fmt.Sprint(findingID) {
		t.Fatalf("finding_id = %q, want %d", resp.FindingID, findingID)
	}

	// Evidence landed in the session root (hash-chained evidence store).
	entries, err := os.ReadDir(f.s.findingValidator.SessionRoot)
	if err != nil || len(entries) == 0 {
		t.Fatalf("validator session root empty (err %v)", err)
	}
	var sawEvidence bool
	for _, e := range entries {
		if b, err := os.ReadFile(filepath.Join(f.s.findingValidator.SessionRoot, e.Name(), "evidence.jsonl")); err == nil && len(b) > 0 {
			sawEvidence = true
		}
	}
	if !sawEvidence {
		t.Fatal("no evidence.jsonl written by the validator")
	}

	// Report-ready finding exports fine (specific + batch).
	rec = f.do(f.s.findingsExport, "GET", fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d&format=md-single", findingID))
	if rec.Code != http.StatusOK {
		t.Fatalf("ready selected export = %d: %s, want 200", rec.Code, rec.Body.String())
	}
	rec = f.do(f.s.findingsExport, "GET", "/api/exploration/findings/export?scope=all&format=json")
	if rec.Code != http.StatusOK {
		t.Fatalf("ready batch export = %d: %s, want 200", rec.Code, rec.Body.String())
	}
}

func TestFindingValidationUnknownFindingAndAuth(t *testing.T) {
	f := newFindingValidationFixture(t)
	if rec := f.validate(999999); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown finding validate = %d, want 404", rec.Code)
	}

	// Unconfigured validator → 503, spawns nothing.
	bare := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/1/validate", nil)
	req.SetPathValue("id", "1")
	rec := httptest.NewRecorder()
	bare.validateFinding(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured validate = %d, want 503", rec.Code)
	}

	// The route is perm.Authenticated: requireAuth without a token → 401.
	authed := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	h := authed.requireAuth(http.HandlerFunc(authed.validateFinding))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/exploration/findings/1/validate", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated validate = %d, want 401", rec.Code)
	}
}

func TestFindingValidationFailClosedOnBrokenOutput(t *testing.T) {
	f := newFindingValidationFixture(t)
	tid, _ := f.task()
	findingID := f.finding(tid, "ssrf", "")

	cases := []stubValidatorRunner{
		{stdout: "garbage not json"},
		{stdout: `{"status":"validated_finding"}`}, // incomplete: gate booleans missing
		{stdout: `{"status":"validated_finding","gate_verdict":"pass","technically_confirmed":true,"chain_required_unproven":false,"scope_enforced":true}`}, // evidence_linked missing
		{stderr: "traceback: boom", err: fmt.Errorf("exit status 1")},
	}
	for i, stub := range cases {
		f.s.findingValidator.Runner = stub
		rec := f.validate(findingID)
		if rec.Code != http.StatusBadGateway {
			t.Errorf("case %d (%q): validate = %d %s, want 502 VALIDATION_FAILED", i, stub.stdout, rec.Code, rec.Body.String())
			continue
		}
		var body struct {
			Code string `json:"code"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Code != "VALIDATION_FAILED" {
			t.Errorf("case %d: code = %q (err %v), want VALIDATION_FAILED", i, body.Code, err)
		}
		// Fail closed end to end: nothing may be persisted.
		pv, err := f.pg.GetFindingPlatformValidation(f.t.Context(), findingID)
		if err != nil || pv != nil {
			t.Errorf("case %d: verdict persisted despite failure: %+v", i, pv)
		}
	}
}

func TestReportReadyGateDisabledByDefault(t *testing.T) {
	// Upstream behavior stays byte-identical on a bare &Server{}: no verdict,
	// no gate, export 200.
	f := newFindingValidationFixture(t)
	f.s.requirePlatformValidation = false
	tid, _ := f.task()
	findingID := f.finding(tid, "xss", "reflected payload")

	rec := f.do(f.s.findingsExport, "GET", fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d&format=md-single", findingID))
	if rec.Code != http.StatusOK {
		t.Fatalf("default-gate export = %d: %s, want 200 (lock is opt-in)", rec.Code, rec.Body.String())
	}
}

func TestReportReadyGateBatchExclusionAnd422(t *testing.T) {
	f := newFindingValidationFixture(t)
	f.s.requirePlatformValidation = true
	tid, _ := f.task()
	readyID := f.finding(tid, "ssrf", "confirmed")
	blockedID := f.finding(tid, "CORS", "missing credentials")

	// Mark one finding report-ready directly (the validator flow itself is
	// covered by the real-python tests above).
	raw, _ := json.Marshal(db.PlatformValidation{Status: db.PlatformValidationValidated,
		GateVerdict: "pass", ScopeEnforced: true, EvidenceLinked: true, TechnicallyConfirmed: true})
	if err := f.pg.SetFindingPlatformValidation(f.t.Context(), readyID, raw); err != nil {
		t.Fatal(err)
	}

	// Batch export excludes the blocked finding but stays 200 (scoped to the
	// fixture task — the shared Postgres holds other tests' rows too).
	rec := f.do(f.s.findingsExport, "GET", fmt.Sprintf("/api/exploration/findings/export?scope=filtered&task_id=%d&format=json", tid))
	if rec.Code != http.StatusOK {
		t.Fatalf("mixed batch export = %d: %s, want 200", rec.Code, rec.Body.String())
	}
	var items []struct {
		FindingID   string                 `json:"finding_id"`
		ReportReady bool                   `json:"report_ready"`
		PV          *db.PlatformValidation `json:"platform_validation"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &items); err != nil {
		t.Fatalf("batch body is not JSON: %v", err)
	}
	if len(items) != 1 || items[0].FindingID != fmt.Sprint(readyID) || !items[0].ReportReady {
		t.Fatalf("batch items = %+v, want only the ready finding %d", items, readyID)
	}

	// Selected export of the blocked one → 422 REPORT_NOT_READY.
	rec = f.do(f.s.findingsExport, "GET", fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d&format=md-single", blockedID))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("blocked selected export = %d, want 422", rec.Code)
	}

	// All blocked → 422 with the blocked reasons reported. The shared
	// Postgres holds other tests' findings, so the batch is scoped to this
	// fixture's task (filtered&task_id) to make the "nothing qualifies"
	// assertion deterministic.
	f2 := newFindingValidationFixture(t)
	f2.s.requirePlatformValidation = true
	tid2, _ := f2.task()
	f2.finding(tid2, "CORS", "blocked only")
	rec = f2.do(f2.s.findingsExport, "GET", fmt.Sprintf("/api/exploration/findings/export?scope=filtered&task_id=%d&format=json", tid2))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("all-blocked batch export = %d: %s, want 422", rec.Code, rec.Body.String())
	}
}

func TestFindingValidationAutoTriggerHook(t *testing.T) {
	f := newFindingValidationFixture(t)
	tid, _ := f.task()
	f.bindScopeManifest(tid)
	marker := "ssrf-" + fmt.Sprintf("%012x", time.Now().UnixNano()%0xffffffffffff) + ".pr16-callback.example"
	block := map[string]any{
		"oob_payloads":     map[string]any{"ssrf": []map[string]string{{"marker": marker, "payload": "http://" + marker + "/"}}},
		"oob_interactions": []map[string]string{{"protocol": "dns", "full-id": marker, "unique-id": strings.Split(marker, ".")[0]}},
	}
	raw, _ := json.Marshal(map[string]any{"platform_verifier": block})
	findingID := f.finding(tid, "ssrf", string(raw))

	// The orchestration hook calls this in a goroutine after a finding turns
	// verified; the helper itself is synchronous and best-effort.
	f.s.autoValidateFinding(findingID)
	pv, err := f.pg.GetFindingPlatformValidation(f.t.Context(), findingID)
	if err != nil || pv == nil || !pv.IsReportReady() {
		t.Fatalf("auto-trigger verdict = (%+v, %v), want report-ready", pv, err)
	}
}
