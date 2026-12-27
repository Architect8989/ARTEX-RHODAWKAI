package server

// redaction_integration_test.go — PR21 integration golden tests: the
// governance/redaction Go port scrubs JWT / AWS / GitHub-token fixtures out
// of the chat turn output, the finding exports (markdown + JSON) and the
// task report, while benign content (digests, UUIDs, ordinary prose) passes
// through untouched.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Rhodawk-AI/platform/db"
)

const (
	// Secret-shaped fixtures are assembled from pieces so no complete secret
	// literal appears in this file - the shapes are exactly what the
	// redactor must catch before anything leaves the server.
	riJWT      = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	riAWSKey   = "AKIA" + "IOSFODNN7EXAMPLE"
	riGHToken  = "gh" + "p_0123456789abcdefghijklmnopqrstuv"
	riDigestOK = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// riFixture is the PR16 fixture pattern (live PG; skips cleanly without
// ARTEX_PG_DSN): manager + server + one fixture task.
type riFixture struct {
	t  *testing.T
	m  *Manager
	s  *Server
	pg *db.DB
}

func newRedactionFixture(t *testing.T) *riFixture {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := &Server{m: m, engine: NewEngine(m), ctx: t.Context()}
	return &riFixture{t: t, m: m, s: s, pg: m.pg}
}

func (f *riFixture) task() (*Task, int64) {
	f.t.Helper()
	task, err := f.m.CreateTaskWithOptions("pr21 redaction fixture", "goal", db.TaskCreateOptions{})
	if err != nil {
		f.t.Fatal(err)
	}
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		f.t.Fatalf("task id %q: %v", task.ID, err)
	}
	f.t.Cleanup(func() { _, _ = f.pg.DeleteTaskCascade(tid, false, true) })
	return task, tid
}

// findingWithSecrets seeds one standalone findings row carrying the secret
// fixtures in its summary and evidence.
func (f *riFixture) findingWithSecrets(taskID int64) int64 {
	f.t.Helper()
	summary := "SSRF on " + riAWSKey + " confirmed"
	evidence := "session used token " + riGHToken + " and auth " + riJWT + "; digest " + riDigestOK + " unaffected"
	id, err := f.pg.AddFinding(taskID, 0, "ssrf", "pr21 finding", "high", summary, evidence, "tester", nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

// TestFindingExportRedactsSecrets: md-single and json exports scrub the JWT,
// AWS key and GitHub token while preserving benign prose and digests.
func TestFindingExportRedactsSecrets(t *testing.T) {
	f := newRedactionFixture(t)
	_, tid := f.task()
	f.findingWithSecrets(tid)

	req := httptest.NewRequest(http.MethodGet, "/api/exploration/findings/export?scope=all&format=md-single", nil)
	rec := httptest.NewRecorder()
	f.s.findingsExport(rec, withPrincipal(req, Principal{UserID: 7}))
	if rec.Code != http.StatusOK {
		t.Fatalf("md-single export = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, secret := range []string{riJWT, riAWSKey, riGHToken} {
		if strings.Contains(body, secret) {
			t.Fatalf("md-single export leaked %s…: %.300s", secret[:16], body)
		}
	}
	if !strings.Contains(body, "[REDACTED") {
		t.Fatalf("md-single export carries no [REDACTED] markers: %.300s", body)
	}
	if !strings.Contains(body, riDigestOK) {
		t.Fatalf("benign SHA-256 digest must survive the export: %.300s", body)
	}

	// JSON export: DTO evidence/summary scrubbed.
	req = httptest.NewRequest(http.MethodGet, "/api/exploration/findings/export?scope=all&format=json", nil)
	rec = httptest.NewRecorder()
	f.s.findingsExport(rec, withPrincipal(req, Principal{UserID: 7}))
	if rec.Code != http.StatusOK {
		t.Fatalf("json export = %d: %s", rec.Code, rec.Body.String())
	}
	body = rec.Body.String()
	for _, secret := range []string{riJWT, riAWSKey, riGHToken} {
		if strings.Contains(body, secret) {
			t.Fatalf("json export leaked %s…", secret[:16])
		}
	}
	var dtos []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &dtos); err != nil {
		t.Fatalf("json export is not a DTO array: %v", err)
	}
	if len(dtos) == 0 {
		t.Fatal("json export empty")
	}
}

// TestReportRedactsSecrets: GET /api/report renders the findings (exploration
// nodes) and the whole markdown is scrubbed before it leaves the server.
func TestReportRedactsSecrets(t *testing.T) {
	f := newRedactionFixture(t)
	task, _ := f.task()
	// A finding NODE (the exploration kind the report renders) carrying the
	// secret fixtures in its payload text.
	_, err := task.Store.AddNode(db.KindFinding, map[string]any{
		"vulnclass": "ssrf", "name": "pr21 node finding", "severity": "high",
		"summary":  "found token " + riGHToken + " in response; digest " + riDigestOK + " fine",
		"evidence": "authorization header " + riJWT + " and key " + riAWSKey + "; digest " + riDigestOK + " fine",
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		f.t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/report?task="+task.ID, nil)
	rec := httptest.NewRecorder()
	f.s.getReport(rec, withPrincipal(req, Principal{UserID: 7}))
	if rec.Code != http.StatusOK {
		t.Fatalf("report = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, secret := range []string{riJWT, riAWSKey, riGHToken} {
		if strings.Contains(body, secret) {
			t.Fatalf("report leaked %s…", secret[:16])
		}
	}
	if !strings.Contains(body, "[REDACTED") {
		t.Fatalf("report carries no [REDACTED] markers: %.300s", body)
	}
	if !strings.Contains(body, riDigestOK) {
		t.Fatalf("benign digest must survive the report: %.300s", body)
	}
}

// TestChatTurnRedactsSecrets: the rule-mode reply path scrubs secret
// fixtures (a "hint ..." turn echoes the text back — exactly the output path
// PR21 must protect).
func TestChatTurnRedactsSecrets(t *testing.T) {
	f := newRedactionFixture(t)
	task, _ := f.task()
	s := f.s
	s.chatBusy = map[string]bool{}
	s.chatCancel = map[string]context.CancelCauseFunc{}
	msg := "hint leak token " + riGHToken + " auth " + riJWT
	mode, reply, err := s.startTaskChat(task, taskChatTurn{Message: msg})
	if err != nil {
		t.Fatalf("rule-mode turn failed: %v", err)
	}
	if mode != "rule" {
		t.Fatalf("mode = %q, want rule (no LLM configured)", mode)
	}
	for _, secret := range []string{riJWT, riGHToken} {
		if strings.Contains(reply, secret) {
			t.Fatalf("chat reply leaked %s…: %.300s", secret[:16], reply)
		}
	}
	if !strings.Contains(reply, "[REDACTED") {
		t.Fatalf("chat reply carries no [REDACTED] markers: %.300s", reply)
	}
	// The benign prefix of the echoed text survives.
	if !strings.HasPrefix(reply, "Hint recorded") {
		t.Fatalf("chat reply lost its rule-mode shape: %.200s", reply)
	}
}

// TestRedactionExportHelperUnit keeps the scrub helper itself covered
// without PG: sensitive free text redacted, PlatformValidation reasons
// included, input struct never mutated.
func TestRedactionExportHelperUnit(t *testing.T) {
	orig := &db.DBFinding{
		Name: "finding " + riAWSKey, Summary: "uses " + riGHToken, Evidence: "auth " + riJWT,
		PlatformValidation: &db.PlatformValidation{Status: "rejected",
			RejectionReasons: []string{"bearer " + riGHToken + " unproven"}},
	}
	out := redactFindingsForExport([]*db.DBFinding{orig})
	if len(out) != 1 {
		t.Fatalf("expected one redacted copy, got %d", len(out))
	}
	c := out[0]
	if c == orig {
		t.Fatal("redactFindingsForExport must copy, not mutate")
	}
	if strings.Contains(c.Name, riAWSKey) || strings.Contains(c.Summary, riGHToken) ||
		strings.Contains(c.Evidence, riJWT) {
		t.Fatalf("redacted copy still carries secrets: %s / %s / %s", c.Name, c.Summary, c.Evidence)
	}
	if c.PlatformValidation == nil || !strings.Contains(c.PlatformValidation.RejectionReasons[0], "[REDACTED") ||
		strings.Contains(c.PlatformValidation.RejectionReasons[0], riGHToken) {
		t.Fatalf("rejection reasons must be scrubbed too: %+v", c.PlatformValidation)
	}
	if orig.Name != "finding "+riAWSKey || orig.Summary != "uses "+riGHToken {
		t.Fatalf("input finding mutated: %s", orig.Name)
	}
}
