package agent

// pep_test.go — regression tests for panel-side PEP containment (L1, P18-1):
//
//   - WebFetch and wirePolicyDial route every target connection through the
//     task's PEP-chaining HTTP proxy endpoint (a mock PEP here, a CONNECT
//     tunnel per hop), including redirect hops;
//   - a PEP 403 is honored even when the host is inside the mutable
//     task_scope (the sealed manifest is authoritative);
//   - with PEP mode active and no bound endpoint, every dial fails closed
//     with PEP_REQUIRED_UNAVAILABLE and zero direct dials.

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Rhodawk-AI/platform/sandbox"
)

// pepMockProxy is a mock of the task's PEP-chaining endpoint (in production
// the task egress proxy chained to artex-pep-<task>:8080): it accepts one
// HTTP CONNECT per target hop, refuses the hosts on its deny list the way a
// PEP refuses hosts outside the sealed scope manifest, and tunnels the
// allowed ones to a real backing address (the mock's route table stands in
// for the PEP's own DNS guard + manifest).
type pepMockProxy struct {
	server *httptest.Server
	url    string

	mu       sync.Mutex
	connects []string
	route    map[string]string
	deny     map[string]bool
}

func (p *pepMockProxy) connectsMade() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.connects...)
}

func (p *pepMockProxy) record(authority string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.connects = append(p.connects, authority)
}

// testPEPPanelDialToken is the per-task panel-dial token the merged runner
// binds with every PEP-chaining endpoint (the upstream v0.7.3 authenticated
// panel-dial channel): 32 lowercase hex chars.
const testPEPPanelDialToken = "0123456789abcdef0123456789abcdef"

func newPEPMockProxy(t *testing.T, route map[string]string, deny []string) *pepMockProxy {
	t.Helper()
	p := &pepMockProxy{route: route, deny: map[string]bool{}}
	for _, h := range deny {
		p.deny[strings.ToLower(h)] = true
	}
	p.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "PEP mock: only CONNECT", http.StatusMethodNotAllowed)
			return
		}
		// The merged runner's endpoint authenticates every panel CONNECT with
		// the per-task panel-dial token (Proxy-Authorization Basic
		// "panel:<token>", the panel-dial channel scheme) and tags the tool.
		// A dial without them must not exist.
		scheme, enc, ok := strings.Cut(strings.TrimSpace(r.Header.Get("Proxy-Authorization")), " ")
		decoded, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
		user, pass, userOK := "", "", false
		if decErr == nil {
			user, pass, userOK = strings.Cut(string(decoded), ":")
		}
		if !ok || !strings.EqualFold(scheme, "Basic") || !userOK ||
			subtle.ConstantTimeCompare([]byte(user), []byte("panel")) != 1 ||
			subtle.ConstantTimeCompare([]byte(pass), []byte(testPEPPanelDialToken)) != 1 {
			http.Error(w, "PEP mock: unauthenticated panel dial", http.StatusProxyAuthRequired)
			return
		}
		if r.Header.Get(sandbox.PanelDialToolHeader) == "" {
			http.Error(w, "PEP mock: missing panel dial tool tag", http.StatusBadRequest)
			return
		}
		p.record(r.Host)
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			http.Error(w, "PEP mock: bad authority", http.StatusBadRequest)
			return
		}
		host = strings.ToLower(host)
		if p.deny[host] {
			// The PEP's sealed-manifest refusal, relayed verbatim.
			http.Error(w, "denied by the PEP scope manifest", http.StatusForbidden)
			return
		}
		target, ok := p.route[host]
		if !ok {
			http.Error(w, "PEP mock: unrouted host", http.StatusForbidden)
			return
		}
		upstream, err := net.Dial("tcp", target)
		if err != nil {
			http.Error(w, "PEP mock: upstream dial: "+err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = upstream.Close()
			http.Error(w, "PEP mock: no hijack", http.StatusInternalServerError)
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			_ = upstream.Close()
			return
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			_ = conn.Close()
			_ = upstream.Close()
			return
		}
		go func() { _, _ = io.Copy(upstream, conn); _ = upstream.Close() }()
		_, _ = io.Copy(conn, upstream)
		_ = conn.Close()
		_ = upstream.Close()
	}))
	t.Cleanup(p.server.Close)
	p.url = p.server.URL
	return p
}

// targetServer is the origin the mock PEP tunnels to. A hit that bypasses the
// PEP would land here directly, so hits must only ever grow through the mock.
func targetServer(t *testing.T, redirectFrom, redirectTo string) (*httptest.Server, func() int) {
	t.Helper()
	var mu sync.Mutex
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		switch {
		case redirectFrom != "" && r.URL.Path == redirectFrom:
			http.Redirect(w, r, redirectTo, http.StatusFound)
		default:
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "PEP_TUNNELED_BODY "+r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() int {
		mu.Lock()
		defer mu.Unlock()
		return hits
	}
}

// pepCleanup resets the process-global PEP state a test changed.
func pepCleanup(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		sandbox.SetPEPModeEnabled(false)
		sandbox.RecordPanelPEPProxy("9", "", "")
		sandbox.RecordPanelPEPProxy("pep-fetch", "", "")
	})
}

// pepFetchContext is the run context of task "pep-fetch" whose scope covers
// the mock target names (loopback resolver), including denied.example — a
// host deliberately left in the MUTABLE task scope that the PEP still refuses.
func pepFetchContext() context.Context {
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "pep-fetch",
		ScopeDomains: []string{"allowed.example", "www.allowed.example", "denied.example"},
		ScopeCIDRs:   []string{"127.0.0.1/32"},
	})
	return sandbox.WithResolver(ctx, offlineResolver(map[string]string{
		"allowed.example":     "127.0.0.1",
		"www.allowed.example": "127.0.0.1",
		"denied.example":      "127.0.0.1",
	}))
}

// TestSandboxWebFetchRoutesThroughPEPProxy (L1): with a bound PEP-chaining
// endpoint, WebFetch's connection — and every redirect hop — is a CONNECT
// through the PEP mock; the body comes back through the tunnel.
func TestSandboxWebFetchRoutesThroughPEPProxy(t *testing.T) {
	requireSandboxForTest(t)
	pepCleanup(t)
	sandbox.SetPEPModeEnabled(true)

	srv, hits := targetServer(t, "/start", "http://www.allowed.example/next")
	targetAddr := srv.Listener.Addr().String()
	pep := newPEPMockProxy(t, map[string]string{
		"allowed.example":     targetAddr,
		"www.allowed.example": targetAddr,
	}, nil)
	sandbox.RecordPanelPEPProxy("pep-fetch", pep.url, testPEPPanelDialToken)

	body, failed := callWebFetch(t, pepFetchContext(), "", "http://allowed.example/start")
	if failed {
		t.Fatalf("WebFetch through the PEP failed: %s", body)
	}
	if !strings.Contains(body, "PEP_TUNNELED_BODY /next") {
		t.Fatalf("body %q, want the redirect target fetched through the PEP tunnel", body)
	}
	made := pep.connectsMade()
	if len(made) != 2 || !strings.HasPrefix(made[0], "allowed.example:") || !strings.HasPrefix(made[1], "www.allowed.example:") {
		t.Fatalf("PEP CONNECT log = %q, want allowed.example then www.allowed.example (302 must not escape PEP routing)", made)
	}
	if hits() == 0 {
		t.Fatal("the PEP tunnel never reached the target")
	}
}

// TestSandboxWebFetchHonorsPEP403EvenWhenInTaskScope (L1): the PEP's sealed
// manifest is authoritative — a host the mutable task_scope allows but the
// PEP refuses must come back refused, with zero direct dials.
func TestSandboxWebFetchHonorsPEP403EvenWhenInTaskScope(t *testing.T) {
	requireSandboxForTest(t)
	pepCleanup(t)
	sandbox.SetPEPModeEnabled(true)

	srv, hits := targetServer(t, "", "")
	targetAddr := srv.Listener.Addr().String()
	pep := newPEPMockProxy(t, map[string]string{"denied.example": targetAddr}, []string{"denied.example"})
	sandbox.RecordPanelPEPProxy("pep-fetch", pep.url, testPEPPanelDialToken)

	body, failed := callWebFetch(t, pepFetchContext(), "", "http://denied.example/collect")
	if !failed {
		t.Fatalf("WebFetch through a PEP 403 must fail, got body %q", body)
	}
	if !strings.Contains(body, "403") || !strings.Contains(body, "denied.example") {
		t.Fatalf("body %q, want the PEP 403 for denied.example relayed", body)
	}
	if made := pep.connectsMade(); len(made) != 1 {
		t.Fatalf("PEP CONNECT log = %q, want exactly the refused CONNECT", made)
	}
	if hits() != 0 {
		t.Fatalf("the refused target was reached %d time(s)", hits())
	}
}

// TestSandboxWebFetchFailsClosedWhenPEPModeActiveWithoutURL (L1): PEP mode is
// active and the task has no bound PEP-chaining endpoint — WebFetch must fail
// closed with PEP_REQUIRED_UNAVAILABLE and dial nothing at all.
func TestSandboxWebFetchFailsClosedWhenPEPModeActiveWithoutURL(t *testing.T) {
	requireSandboxForTest(t)
	pepCleanup(t)
	sandbox.SetPEPModeEnabled(true)

	srv, hits := targetServer(t, "", "")
	pep := newPEPMockProxy(t, map[string]string{"allowed.example": srv.Listener.Addr().String()}, nil)
	// No RecordPanelPEPProxy: the task has no bound endpoint. The mock PEP is
	// only here to prove even it is never dialed.

	body, failed := callWebFetch(t, pepFetchContext(), "", "http://allowed.example/start")
	if !failed || !strings.Contains(body, "PEP_REQUIRED_UNAVAILABLE") {
		t.Fatalf("want a fail-closed PEP_REQUIRED_UNAVAILABLE refusal, got error=%v body=%q", failed, body)
	}
	if hits() != 0 || len(pep.connectsMade()) != 0 {
		t.Fatalf("a fail-closed dial must send nothing: target hits=%d, PEP CONNECTs=%q", hits(), pep.connectsMade())
	}
}

// TestSandboxWebFetchThroughRecordingProxyStaysPEPChained (L1, recording
// intact): with the recording proxy in front, the pin's upstream leg is a
// CONNECT through the PEP mock — traffic_search and the debriefs keep their
// exchange, and the hop cannot escape the PEP chain.
func TestSandboxWebFetchThroughRecordingProxyStaysPEPChained(t *testing.T) {
	requireSandboxForTest(t)
	pepCleanup(t)
	pinNoiseOff(t)
	sandbox.SetPEPModeEnabled(true)

	tr := registerRealRecordingProxy(t)
	srv, hits := targetServer(t, "", "")
	pep := newPEPMockProxy(t, map[string]string{"allowed.example": srv.Listener.Addr().String()}, nil)
	sandbox.RecordPanelPEPProxy("pep-fetch", pep.url, testPEPPanelDialToken)

	body, failed := callWebFetch(t, pepFetchContext(), tr.ProxyAddr(), "http://allowed.example/start")
	if failed {
		t.Fatalf("WebFetch through recorder+PEP failed: %s (PEP CONNECTs=%q)", body, pep.connectsMade())
	}
	if !strings.Contains(body, "PEP_TUNNELED_BODY /start") {
		t.Fatalf("body %q, want the recorded, PEP-tunneled answer", body)
	}
	if made := pep.connectsMade(); len(made) != 1 || !strings.HasPrefix(made[0], "allowed.example:") {
		t.Fatalf("PEP CONNECT log = %q, want exactly allowed.example through the recording pin", made)
	}
	if hits() == 0 {
		t.Fatal("the recording pin's upstream leg never reached the target")
	}
}

// TestWirePolicyDialRoutesThroughPEPProxy (P18-1): a wire tool dial (RawHTTP)
// opens its connection through the PEP mock, sends the raw request into the
// tunnel and reads the answer from the PEP-tunneled target.
func TestWirePolicyDialRoutesThroughPEPProxy(t *testing.T) {
	requireSandboxForTest(t)
	pepCleanup(t)
	sandbox.SetPEPModeEnabled(true)

	srv, hits := targetServer(t, "", "")
	pep := newPEPMockProxy(t, map[string]string{"allowed.example": srv.Listener.Addr().String()}, nil)
	sandbox.RecordPanelPEPProxy("9", pep.url, testPEPPanelDialToken)

	ctx := wireTestContext("9", []string{"127.0.0.1/32"}, nil)
	ctx = sandbox.WithResolver(ctx, offlineResolver(map[string]string{"allowed.example": "127.0.0.1"}))
	ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{
		TaskID:       "9",
		ScopeDomains: []string{"allowed.example"},
		ScopeCIDRs:   []string{"127.0.0.1/32"},
	})

	dial := wirePolicyDial(ctx, "RawHTTP")
	conn, err := dial(ctx, "tcp", net.JoinHostPort("allowed.example", "80"))
	if err != nil {
		t.Fatalf("wire dial through the PEP failed: %v", err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "GET /probe HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write through the PEP tunnel: %v", err)
	}
	raw, _ := io.ReadAll(io.LimitReader(conn, 4096))
	if !strings.Contains(string(raw), "PEP_TUNNELED_BODY /probe") {
		t.Fatalf("tunnel answer %q, want the PEP-tunneled body", raw)
	}
	if made := pep.connectsMade(); len(made) != 1 || !strings.HasPrefix(made[0], "allowed.example:") {
		t.Fatalf("PEP CONNECT log = %q, want exactly allowed.example:80", made)
	}
	if hits() == 0 {
		t.Fatal("the PEP tunnel never reached the target")
	}
}

// TestWirePolicyDialHonorsPEP403EvenWhenInTaskScope (P18-1): the same
// authority rule as WebFetch — a PEP 403 wins over the mutable task_scope,
// with zero direct dials.
func TestWirePolicyDialHonorsPEP403EvenWhenInTaskScope(t *testing.T) {
	requireSandboxForTest(t)
	pepCleanup(t)
	sandbox.SetPEPModeEnabled(true)

	srv, hits := targetServer(t, "", "")
	pep := newPEPMockProxy(t, map[string]string{"denied.example": srv.Listener.Addr().String()}, []string{"denied.example"})
	sandbox.RecordPanelPEPProxy("9", pep.url, testPEPPanelDialToken)

	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "9",
		ScopeDomains: []string{"denied.example"},
		ScopeCIDRs:   []string{"127.0.0.1/32"},
	})
	ctx = sandbox.WithResolver(ctx, offlineResolver(map[string]string{"denied.example": "127.0.0.1"}))

	_, err := wirePolicyDial(ctx, "batch_probe")(ctx, "tcp", "denied.example:80")
	if err == nil {
		t.Fatal("a PEP 403 must fail the wire dial")
	}
	if !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "denied.example") {
		t.Fatalf("err=%v, want the PEP 403 for denied.example relayed", err)
	}
	if hits() != 0 {
		t.Fatalf("the refused target was reached %d time(s)", hits())
	}
}

// TestWirePolicyDialFailsClosedWhenPEPModeActiveWithoutURL (P18-1): no bound
// endpoint under active PEP mode — the dial is refused before anything is
// dialed, with zero direct dials.
func TestWirePolicyDialFailsClosedWhenPEPModeActiveWithoutURL(t *testing.T) {
	requireSandboxForTest(t)
	pepCleanup(t)
	sandbox.SetPEPModeEnabled(true)

	srv, hits := targetServer(t, "", "")
	pep := newPEPMockProxy(t, map[string]string{"allowed.example": srv.Listener.Addr().String()}, nil)

	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "9",
		ScopeDomains: []string{"allowed.example"},
		ScopeCIDRs:   []string{"127.0.0.1/32"},
	})
	ctx = sandbox.WithResolver(ctx, offlineResolver(map[string]string{"allowed.example": "127.0.0.1"}))

	_, err := wirePolicyDial(ctx, "RawHTTP")(ctx, "tcp", "allowed.example:80")
	if err == nil || !strings.Contains(err.Error(), "PEP_REQUIRED_UNAVAILABLE") {
		t.Fatalf("want a fail-closed PEP_REQUIRED_UNAVAILABLE error, got %v", err)
	}
	if hits() != 0 || len(pep.connectsMade()) != 0 {
		t.Fatalf("a fail-closed dial must send nothing: target hits=%d, PEP CONNECTs=%q", hits(), pep.connectsMade())
	}
}

// TestPEPProxyConnectTunnelCarriesHostName proves the CONNECT through the
// PEP carries the ORIGINAL host name (the PEP's DNS guard and sealed manifest
// decide on the name an operator sealed, not a panel-resolved address).
func TestPEPProxyConnectTunnelCarriesHostName(t *testing.T) {
	srv, _ := targetServer(t, "", "")
	pep := newPEPMockProxy(t, map[string]string{"allowed.example": srv.Listener.Addr().String()}, nil)
	srvAddr := pep.server.Listener.Addr().String()
	conn, err := net.Dial("tcp", srvAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	target := net.JoinHostPort("allowed.example", "80")
	auth := base64.StdEncoding.EncodeToString([]byte("panel:" + testPEPPanelDialToken))
	head := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target +
		"\r\nProxy-Authorization: Basic " + auth +
		"\r\n" + sandbox.PanelDialToolHeader + ": webfetch\r\n\r\n"
	if _, err := io.WriteString(conn, head); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	if !strings.Contains(string(buf[:n]), "200") {
		t.Fatalf("CONNECT answer %q, want 200 Connection Established", buf[:n])
	}
	made := pep.connectsMade()
	if len(made) != 1 || made[0] != target {
		t.Fatalf("PEP CONNECT log = %q, want the original host name %q", made, target)
	}
}

// ensureRunner is a SandboxRunner fake whose Ensure stands in for the
// runner's /ensure provisioning endpoint: it records the request and reports
// the PEP-chaining endpoint of a mock PEP the test spins up — or fails, for
// the fail-closed case. Exec is never expected on the cold-start path.
type ensureRunner struct {
	mu       sync.Mutex
	ensures  int
	execs    int
	lastReq  sandbox.EnsureRequest
	endpoint string
	failWith error
}

func (f *ensureRunner) Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.execs++
	return sandbox.ExecResponse{}, errors.New("the cold-start path must not run a command")
}

func (f *ensureRunner) CancelExec(ctx context.Context, taskID, execID string) error { return nil }

func (f *ensureRunner) Ensure(ctx context.Context, taskID string, req sandbox.EnsureRequest) (sandbox.ExecResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ensures++
	f.lastReq = req
	if f.failWith != nil {
		return sandbox.ExecResponse{}, f.failWith
	}
	return sandbox.ExecResponse{ExitCode: 0, PEPEnabled: true, PEPProxyURL: f.endpoint, PEPProxyToken: testPEPPanelDialToken}, nil
}

func (f *ensureRunner) ensureCalls() (int, sandbox.EnsureRequest) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ensures, f.lastReq
}

// execCancelOnlyRunner implements the pre-ensure SandboxRunner surface only:
// a runner client without the ensure capability must leave the dialers
// fail-closed, never bypass them.
type execCancelOnlyRunner struct{}

func (execCancelOnlyRunner) Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return sandbox.ExecResponse{}, errors.New("no exec expected")
}

func (execCancelOnlyRunner) CancelExec(ctx context.Context, taskID, execID string) error { return nil }

// TestWebFetchColdStartProvisionsPEPEndpoint (Bug fix regression): PEP mode
// is active, no Bash command has run, no endpoint is bound — the first
// WebFetch triggers lazy provisioning through the runner's ensure path,
// records the reported endpoint, and routes through the mock PEP with zero
// command executions.
func TestWebFetchColdStartProvisionsPEPEndpoint(t *testing.T) {
	requireSandboxForTest(t)
	pepCleanup(t)
	sandbox.SetPEPModeEnabled(true)

	srv, hits := targetServer(t, "", "")
	pep := newPEPMockProxy(t, map[string]string{"allowed.example": srv.Listener.Addr().String()}, nil)
	runner := &ensureRunner{endpoint: pep.url}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	// No RecordPanelPEPProxy: the cold-start state the fix addresses.

	body, failed := callWebFetch(t, pepFetchContext(), "", "http://allowed.example/start")
	if failed {
		t.Fatalf("cold-start WebFetch failed: %s", body)
	}
	if !strings.Contains(body, "PEP_TUNNELED_BODY /start") {
		t.Fatalf("body %q, want the PEP-tunneled answer", body)
	}
	ensures, req := runner.ensureCalls()
	if ensures != 1 {
		t.Fatalf("ensure calls = %d, want exactly 1", ensures)
	}
	if !slicesContains(req.ScopeDomains, "allowed.example") {
		t.Fatalf("ensure scope_domains = %q, want the task's scope (allowed.example)", req.ScopeDomains)
	}
	if req.Capture != nil {
		t.Fatalf("ensure capture state = %+v, want nil while capture is off", req.Capture)
	}
	if runner.execs != 0 {
		t.Fatalf("exec calls = %d, want 0 (provisioning runs no command)", runner.execs)
	}
	if made := pep.connectsMade(); len(made) != 1 || !strings.HasPrefix(made[0], "allowed.example:") {
		t.Fatalf("PEP CONNECT log = %q, want exactly the tunneled target hop", made)
	}
	if hits() == 0 {
		t.Fatal("the provisioned PEP chain never reached the target")
	}
	if got := sandbox.PanelPEPProxyURL("pep-fetch"); got != pep.url {
		t.Fatalf("the provisioned endpoint was not recorded: %q, want %q", got, pep.url)
	}
}

// TestWebFetchColdStartFailsClosedWhenEnsureFails (Bug fix regression): a
// failed ensure (runner outage, docker down) must fail the dial closed with
// PEP_REQUIRED_UNAVAILABLE and zero direct dials — provisioning trouble is
// never a bypass.
func TestWebFetchColdStartFailsClosedWhenEnsureFails(t *testing.T) {
	requireSandboxForTest(t)
	pepCleanup(t)
	sandbox.SetPEPModeEnabled(true)

	srv, hits := targetServer(t, "", "")
	pep := newPEPMockProxy(t, map[string]string{"allowed.example": srv.Listener.Addr().String()}, nil)
	runner := &ensureRunner{failWith: errors.New("docker unavailable")}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})

	body, failed := callWebFetch(t, pepFetchContext(), "", "http://allowed.example/start")
	if !failed || !strings.Contains(body, "PEP_REQUIRED_UNAVAILABLE") {
		t.Fatalf("want a fail-closed PEP_REQUIRED_UNAVAILABLE refusal, got error=%v body=%q", failed, body)
	}
	if ensures, _ := runner.ensureCalls(); ensures != 1 {
		t.Fatalf("ensure calls = %d, want exactly 1", ensures)
	}
	if hits() != 0 || len(pep.connectsMade()) != 0 {
		t.Fatalf("a fail-closed cold start must dial nothing: target hits=%d, PEP CONNECTs=%q", hits(), pep.connectsMade())
	}
	if got := sandbox.PanelPEPProxyURL("pep-fetch"); got != "" {
		t.Fatalf("a failed ensure must not bind an endpoint, got %q", got)
	}
}

// TestWebFetchColdStartFailsClosedWithoutEnsureSupport (Bug fix regression):
// a runner client that cannot provision (an older client, a fake) leaves the
// dial fail-closed — the missing capability is the opposite of a bypass.
func TestWebFetchColdStartFailsClosedWithoutEnsureSupport(t *testing.T) {
	requireSandboxForTest(t)
	pepCleanup(t)
	sandbox.SetPEPModeEnabled(true)

	srv, hits := targetServer(t, "", "")
	pep := newPEPMockProxy(t, map[string]string{"allowed.example": srv.Listener.Addr().String()}, nil)
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: execCancelOnlyRunner{}})

	body, failed := callWebFetch(t, pepFetchContext(), "", "http://allowed.example/start")
	if !failed || !strings.Contains(body, "PEP_REQUIRED_UNAVAILABLE") {
		t.Fatalf("want a fail-closed PEP_REQUIRED_UNAVAILABLE refusal, got error=%v body=%q", failed, body)
	}
	if hits() != 0 || len(pep.connectsMade()) != 0 {
		t.Fatalf("a fail-closed cold start must dial nothing: target hits=%d, PEP CONNECTs=%q", hits(), pep.connectsMade())
	}
}

// TestWebFetchColdStartFailsClosedOnEmptyEndpoint (Bug fix regression): an
// ensure that reports PEP mode without an endpoint (an older runner image,
// provisioning that lost the report) fails the dial closed — the gate is
// never weakened by what the panel already believed.
func TestWebFetchColdStartFailsClosedOnEmptyEndpoint(t *testing.T) {
	requireSandboxForTest(t)
	pepCleanup(t)
	sandbox.SetPEPModeEnabled(true)

	srv, hits := targetServer(t, "", "")
	pep := newPEPMockProxy(t, map[string]string{"allowed.example": srv.Listener.Addr().String()}, nil)
	runner := &ensureRunner{endpoint: ""}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})

	body, failed := callWebFetch(t, pepFetchContext(), "", "http://allowed.example/start")
	if !failed || !strings.Contains(body, "PEP_REQUIRED_UNAVAILABLE") {
		t.Fatalf("want a fail-closed PEP_REQUIRED_UNAVAILABLE refusal, got error=%v body=%q", failed, body)
	}
	if hits() != 0 || len(pep.connectsMade()) != 0 {
		t.Fatalf("a fail-closed cold start must dial nothing: target hits=%d, PEP CONNECTs=%q", hits(), pep.connectsMade())
	}
}

// TestWirePolicyDialColdStartProvisionsPEPEndpoint (Bug fix regression): the
// same cold-start path for the wire tools — the first RawHTTP of a task that
// has executed no command provisions the PEP chain through ensure and
// tunnels through the mock PEP.
func TestWirePolicyDialColdStartProvisionsPEPEndpoint(t *testing.T) {
	requireSandboxForTest(t)
	pepCleanup(t)
	sandbox.SetPEPModeEnabled(true)

	srv, hits := targetServer(t, "", "")
	pep := newPEPMockProxy(t, map[string]string{"allowed.example": srv.Listener.Addr().String()}, nil)
	runner := &ensureRunner{endpoint: pep.url}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})

	ctx := wireTestContext("9", []string{"127.0.0.1/32"}, nil)
	ctx = sandbox.WithResolver(ctx, offlineResolver(map[string]string{"allowed.example": "127.0.0.1"}))
	ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{
		TaskID:       "9",
		ScopeDomains: []string{"allowed.example"},
		ScopeCIDRs:   []string{"127.0.0.1/32"},
	})

	dial := wirePolicyDial(ctx, "RawHTTP")
	conn, err := dial(ctx, "tcp", net.JoinHostPort("allowed.example", "80"))
	if err != nil {
		t.Fatalf("cold-start wire dial through the PEP failed: %v", err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "GET /probe HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write through the PEP tunnel: %v", err)
	}
	raw, _ := io.ReadAll(io.LimitReader(conn, 4096))
	if !strings.Contains(string(raw), "PEP_TUNNELED_BODY /probe") {
		t.Fatalf("tunnel answer %q, want the PEP-tunneled body", raw)
	}
	ensures, _ := runner.ensureCalls()
	if ensures != 1 {
		t.Fatalf("ensure calls = %d, want exactly 1", ensures)
	}
	if made := pep.connectsMade(); len(made) != 1 || !strings.HasPrefix(made[0], "allowed.example:") {
		t.Fatalf("PEP CONNECT log = %q, want exactly allowed.example:80", made)
	}
	if hits() == 0 {
		t.Fatal("the provisioned PEP chain never reached the target")
	}
	if got := sandbox.PanelPEPProxyURL("9"); got != pep.url {
		t.Fatalf("the provisioned endpoint was not recorded: %q, want %q", got, pep.url)
	}
}

// slicesContains is a tiny helper for the ensure request assertions.
func slicesContains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
