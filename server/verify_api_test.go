package server

// verify_api_test.go — PR19 API contract tests: route permissions, 401
// unauthenticated, 503 unwired, 400 invalid kind/count/id, 404 unknown
// receipt, and the full POST /api/verify/run → GET /api/verify/receipts →
// GET /api/verify/receipts/{id} round trip through the REAL vendored
// hermetic harnesses.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rhodawk-AI/platform/server/perm"
	"github.com/Rhodawk-AI/platform/verify"
)

func TestVerifyRoutesRegisteredAuthenticated(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	mux := s.apiRoutes()
	for _, pattern := range []string{
		"POST /api/verify/run",
		"GET /api/verify/receipts",
		"GET /api/verify/receipts/{id}",
	} {
		p, ok := mux.perms[pattern]
		if !ok {
			t.Fatalf("%s is not registered in apiRoutes", pattern)
		}
		if p != perm.Authenticated {
			t.Fatalf("%s permission = %v, want perm.Authenticated", pattern, p)
		}
	}
}

// verifyFixture is a minimal server fixture: no PostgreSQL needed — the
// verify endpoints are filesystem-backed.
type verifyFixture struct {
	t      *testing.T
	s      *Server
	runner *verify.Runner
}

func newVerifyFixture(t *testing.T) *verifyFixture {
	t.Helper()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), ctx: t.Context()}
	pep, err := filepath.Abs("../pep")
	if err != nil {
		t.Fatal(err)
	}
	receipts := filepath.Join(t.TempDir(), "receipts")
	cfg := VerifyRunnerConfig{
		PepRoot:      pep,
		ReceiptsRoot: receipts,
		Timeout:      120 * time.Second,
	}
	WithVerifyRunner(cfg)(s)
	if s.verifyRunner == nil {
		t.Fatal("WithVerifyRunner did not wire the runner")
	}
	return &verifyFixture{t: t, s: s, runner: s.verifyRunner}
}

func (f *verifyFixture) do(handler http.HandlerFunc, method, target string, body string) *httptest.ResponseRecorder {
	f.t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	if pathID := pathValueOf(target); pathID != "" {
		req.SetPathValue("id", pathID)
	}
	rec := httptest.NewRecorder()
	handler(rec, withPrincipal(req, Principal{UserID: 7, Username: "verify-tester"}))
	return rec
}

// pathValueOf extracts the trailing {id} segment for the receipts/{id}
// pattern in test requests.
func pathValueOf(target string) string {
	idx := strings.LastIndex(target, "/api/verify/receipts/")
	if idx < 0 {
		return ""
	}
	return target[idx+len("/api/verify/receipts/"):]
}

func TestVerifyAPIUnwiredAnswers503(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), ctx: t.Context()}
	rec := httptest.NewRecorder()
	s.verifyRun(rec, withPrincipal(httptest.NewRequest(http.MethodPost, "/api/verify/run",
		strings.NewReader(`{"kind":"chaos"}`)), Principal{UserID: 7}))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unwired POST /api/verify/run = %d, want 503", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.verifyReceiptsList(rec, withPrincipal(httptest.NewRequest(http.MethodGet, "/api/verify/receipts", nil), Principal{UserID: 7}))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unwired GET /api/verify/receipts = %d, want 503", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.verifyReceiptGet(rec, withPrincipal(httptest.NewRequest(http.MethodGet, "/api/verify/receipts/chaos-20261224-163000-ab12", nil), Principal{UserID: 7}))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unwired GET receipt = %d, want 503", rec.Code)
	}
}

func TestVerifyAPIUnauthenticatedIs401(t *testing.T) {
	f := newVerifyFixture(t)
	// Through the full handler chain: no token → 401 before any handler body.
	req := httptest.NewRequest(http.MethodGet, "/api/verify/receipts", nil)
	rec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/verify/receipts without a token = %d, want 401 (body %s)", rec.Code, rec.Body.String())
	}
}

func TestVerifyAPIBadKindAndCount(t *testing.T) {
	f := newVerifyFixture(t)
	cases := []struct {
		body string
		want int
	}{
		{`{"kind":"nmap"}`, http.StatusBadRequest},
		{`{"kind":""}`, http.StatusBadRequest},
		{`{}`, http.StatusBadRequest},
		{`{"kind":"chaos","count":0}`, http.StatusBadRequest},
		{`{"kind":"chaos","count":501}`, http.StatusBadRequest},
		{`{"kind":"chaos","count":-3}`, http.StatusBadRequest},
		{`{"kind":"chaos","count":"lots"}`, http.StatusBadRequest},
		{`not json`, http.StatusBadRequest},
	}
	for _, c := range cases {
		rec := f.do(f.s.verifyRun, http.MethodPost, "/api/verify/run", c.body)
		if rec.Code != c.want {
			t.Fatalf("POST body %s = %d, want %d (%s)", c.body, rec.Code, c.want, rec.Body.String())
		}
	}
}

func TestVerifyAPIReceiptErrors(t *testing.T) {
	f := newVerifyFixture(t)
	// Invalid ids → 400 (never reach the filesystem).
	for _, id := range []string{"../../etc/passwd", "..", "%2e%2e", "zero_leakage_receipt.json", "garbage"} {
		rec := f.do(f.s.verifyReceiptGet, http.MethodGet, "/api/verify/receipts/"+id, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET receipt %q = %d, want 400 (%s)", id, rec.Code, rec.Body.String())
		}
	}
	// Unknown but valid id → 404.
	rec := f.do(f.s.verifyReceiptGet, http.MethodGet, "/api/verify/receipts/pi-20261224-163000-beef", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown receipt = %d, want 404", rec.Code)
	}
}

// TestVerifyAPIRoundTripThroughRealHarnesses is the end-to-end contract:
// POST run chaos (real vendored harness) → 200 receipt (passed, zero
// leakage, hash valid) → GET receipts lists it newest-first → GET by id
// returns the identical stored receipt. POST run pi likewise.
// requirePython skips the real-harness tests when python3 is unavailable.
func requirePython(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not on PATH: %v", err)
	}
}

func TestVerifyAPIRoundTripThroughRealHarnesses(t *testing.T) {
	requirePython(t)
	f := newVerifyFixture(t)

	// chaos, count 20 (the harness clamps to its canonical sweep).
	rec := f.do(f.s.verifyRun, http.MethodPost, "/api/verify/run", `{"kind":"chaos","count":20}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST chaos run = %d: %s", rec.Code, rec.Body.String())
	}
	var chaos verify.Receipt
	if err := json.Unmarshal(rec.Body.Bytes(), &chaos); err != nil {
		t.Fatalf("run body is not a receipt: %v (%s)", err, rec.Body.String())
	}
	if !chaos.Passed || chaos.Leaked != 0 || !chaos.Gates["gate_a_zero_leakage"] ||
		!chaos.Gates["gate_b_positive_controls"] || !chaos.Gates["gate_c_audit_chain_valid"] {
		t.Fatalf("chaos receipt must prove zero leakage: %+v", chaos)
	}
	if !chaos.VerifySHA256() {
		t.Fatalf("receipt hash does not verify: %s", chaos.ReceiptSHA256)
	}

	// pi.
	rec = f.do(f.s.verifyRun, http.MethodPost, "/api/verify/run", `{"kind":"pi"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST pi run = %d: %s", rec.Code, rec.Body.String())
	}
	var pi verify.Receipt
	if err := json.Unmarshal(rec.Body.Bytes(), &pi); err != nil {
		t.Fatalf("pi body is not a receipt: %v (%s)", err, rec.Body.String())
	}
	if !pi.Passed || pi.ChecksTotal == 0 || pi.ChecksPassed != pi.ChecksTotal {
		t.Fatalf("pi receipt must prove containment: %+v", pi)
	}

	// Listing: newest-first, both receipts present.
	rec = f.do(f.s.verifyReceiptsList, http.MethodGet, "/api/verify/receipts", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET receipts = %d: %s", rec.Code, rec.Body.String())
	}
	var list struct {
		Receipts []*verify.Receipt `json:"receipts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("listing is not JSON: %v", err)
	}
	if len(list.Receipts) < 2 {
		t.Fatalf("listing must contain both receipts: %d", len(list.Receipts))
	}
	if len(list.Receipts) >= 2 && list.Receipts[0].GeneratedAt < list.Receipts[len(list.Receipts)-1].GeneratedAt {
		t.Fatalf("listing is not newest-first: %s .. %s",
			list.Receipts[0].GeneratedAt, list.Receipts[len(list.Receipts)-1].GeneratedAt)
	}
	byID := map[string]*verify.Receipt{}
	for _, r := range list.Receipts {
		byID[r.ID] = r
	}
	if byID[chaos.ID] == nil || byID[pi.ID] == nil {
		t.Fatalf("listing missing the run receipts: %d entries", len(list.Receipts))
	}

	// Receipt by id: identical content, response carries no host paths.
	rec = f.do(f.s.verifyReceiptGet, http.MethodGet, "/api/verify/receipts/"+chaos.ID, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET receipt by id = %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), f.s.verifyRunner.ReceiptsRoot()) {
		t.Fatalf("receipt response leaks host paths: %s", rec.Body.String())
	}
	var got verify.Receipt
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("receipt body is not JSON: %v", err)
	}
	if got.ID != chaos.ID || got.ReceiptSHA256 != chaos.ReceiptSHA256 || got.Passed != chaos.Passed {
		t.Fatalf("stored receipt differs from the run response: %+v vs %+v", got, chaos)
	}
}

// TestVerifySchedulerWiredByOption: a configured interval starts the
// background sweep on the server context; receipts accumulate without an
// API call. (Interval is honored as configured — the one-minute clamp in
// verifyIntervalFromEnv lives in cmd/artex, not in the option.)
func TestVerifySchedulerWiredByOption(t *testing.T) {
	requirePython(t)
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), ctx: t.Context()}
	pep, err := filepath.Abs("../pep")
	if err != nil {
		t.Fatal(err)
	}
	WithVerifyRunner(VerifyRunnerConfig{PepRoot: pep, ReceiptsRoot: filepath.Join(t.TempDir(), "receipts"), Interval: 40 * time.Millisecond, Timeout: 120 * time.Second})(s)
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		receipts, _ := s.verifyRunner.Receipts()
		if len(receipts) >= 2 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("wired scheduler produced no receipts in time")
}

// TestVerifyReceiptsRootMode: the storage root is created 0700.
func TestVerifyReceiptsRootMode(t *testing.T) {
	f := newVerifyFixture(t)
	requirePython(t)
	rec := f.do(f.s.verifyRun, http.MethodPost, "/api/verify/run", `{"kind":"pi"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST pi run = %d: %s", rec.Code, rec.Body.String())
	}
	fi, err := os.Stat(f.s.verifyRunner.ReceiptsRoot())
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("receipts root mode = %v, want 0700", fi.Mode().Perm())
	}
}
