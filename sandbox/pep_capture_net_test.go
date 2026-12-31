package sandbox

// Regression tests for the Docker topology of panel-side PEP routing
// (PR #19 review fixes): with PEP mode active, artex-egress-<task> must be
// reachable by the panel — the capture network, the one network the panel
// container shares with task proxies — even while traffic capture is off,
// and it must still have ZERO direct internet route (no egress-net join).
// The endpoint the runner reports (ExecResponse.PEPProxyURL) is the
// direct-to-PEP leg :3129 with and without capture, never the :3128 capture
// entry leg.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// pepCaptureNetFake is the Docker API fake for the capture-net topology
// tests: it records every network connect as "<net>:<container>" and every
// proxy create's Env, and serves the capture network as internal.
type pepCaptureNetFake struct {
	mu            sync.Mutex
	connects      []string
	proxyEnvs     [][]string
	pepCreates    int
	proxyCreates  int
	workerCreates int
}

func (f *pepCaptureNetFake) snapshot() ([]string, [][]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.connects...), append([][]string(nil), f.proxyEnvs...)
}

func (f *pepCaptureNetFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/networks/artex-task-7":
		_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "7"}})
	case r.URL.Path == "/networks/"+DefaultCaptureNet:
		_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Labels": map[string]string{}})
	case r.URL.Path == "/networks/"+DefaultEgressNet:
		_, _ = w.Write([]byte("{}"))
	case r.URL.Path == "/networks" && r.Method == http.MethodGet:
		_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}},{"Name":"capture-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.31.7.0/24"}]}}]`))
	case strings.HasPrefix(r.URL.Path, "/networks/") && strings.HasSuffix(r.URL.Path, "/connect"):
		var body struct {
			Container string `json:"Container"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.connects = append(f.connects, strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/networks/"), "/connect")+":"+body.Container)
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/containers/create" && r.Method == http.MethodPost:
		name := r.URL.Query().Get("name")
		var spec struct {
			Env []string
		}
		_ = json.NewDecoder(r.Body).Decode(&spec)
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case name == PEPName("7"):
			f.pepCreates++
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": fmt.Sprintf("pep-%d", f.pepCreates)})
		case name == ProxyName("7"):
			f.proxyCreates++
			f.proxyEnvs = append(f.proxyEnvs, spec.Env)
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": fmt.Sprintf("proxy-%d", f.proxyCreates)})
		case name == "artex-worker-7":
			f.workerCreates++
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-1"})
		default:
			f.mu.Unlock()
			http.NotFound(w, r)
			return
		}
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/start"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/json"):
		name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/json")
		switch {
		case strings.HasPrefix(name, "pep-") || name == PEPName("7"):
			_, _ = w.Write([]byte(`{"State":{"Status":"running","Health":{"Status":"healthy"}},"NetworkSettings":{"Networks":{"artex-task-7":{"IPAddress":"172.29.0.5"}}}}`))
		case strings.HasPrefix(name, "proxy-") || name == ProxyName("7"):
			_, _ = w.Write([]byte(`{"State":{"Status":"running"},"NetworkSettings":{"Networks":{"artex-task-7":{"IPAddress":"172.29.0.9"}}}}`))
		default:
			http.NotFound(w, r)
		}
	case r.Method == http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

// TestDockerPEPCaptureNetWithoutCapture: pepEnabled && tc.capture == false —
// artex-egress-<task> IS attached to the capture network (so panel-side tool
// dialers can reach the direct-to-PEP leg), is NOT attached to egress-net
// (only the PEP joins it: zero direct internet route), and the reported
// PEPProxyURL is the :3129 direct leg. Turning capture on keeps the same
// panel endpoint and adds no egress-net join.
func TestDockerPEPCaptureNetWithoutCapture(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{
		WorkspaceRoot:   root,
		AuditRoot:       root,
		PEPImage:        "rhodawk-pep:local",
		CaptureUpstream: "artex:8788",
	})

	f := &pepCaptureNetFake{}
	fake := httptest.NewServer(f)
	t.Cleanup(fake.Close)

	transport := b.http.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)

	// Capture OFF, PEP mode on: provisioning via Ensure (the cold-start path
	// of a task whose first tool call is a panel-side dial).
	resp, err := b.Ensure(ctx, "7", EnsureRequest{ScopeDomains: []string{"xxx.com"}})
	if err != nil {
		t.Fatalf("PEP-mode Ensure (capture off): %v", err)
	}
	connects, proxyEnvs := f.snapshot()
	if len(proxyEnvs) != 1 {
		t.Fatalf("proxy creates = %d, want 1", len(proxyEnvs))
	}
	// The proxy is reachable by the panel: it joined the capture network.
	if !connectHas(connects, DefaultCaptureNet+":proxy-") {
		t.Fatalf("network connects = %v, want the proxy attached to %s (panel-shared) with capture OFF", connects, DefaultCaptureNet)
	}
	// Zero direct internet route: the proxy never joins egress-net in PEP
	// mode — only the PEP does.
	if connectHas(connects, DefaultEgressNet+":proxy-") {
		t.Fatalf("network connects = %v, the PEP-mode proxy must never join egress-net", connects)
	}
	if !connectHas(connects, DefaultEgressNet+":pep-") {
		t.Fatalf("network connects = %v, want the PEP on egress-net", connects)
	}
	// The reported panel endpoint is the direct-to-PEP leg, never :3128.
	if !resp.PEPEnabled {
		t.Fatal("Ensure in PEP mode must report PEPEnabled")
	}
	if want := "http://" + ProxyName("7") + ":3130"; resp.PEPProxyURL != want {
		t.Fatalf("PEPProxyURL = %q, want %q (the :3130 authenticated panel-dial leg)", resp.PEPProxyURL, want)
	}
	if strings.Contains(resp.PEPProxyURL, ":3128") {
		t.Fatalf("PEPProxyURL = %q must never name the :3128 capture entry leg", resp.PEPProxyURL)
	}
	// The proxy env chains into the PEP exactly as before.
	if got := envValue(proxyEnvs[0], EnvUpstreamProxy); got != "http://172.29.0.5:8080" {
		t.Fatalf("ARTEX_UPSTREAM_PROXY = %q, want the PEP's task-net address", got)
	}

	// Capture ON: the proxy is recreated chained, and the panel endpoint
	// stays the :3129 direct leg (the capture entry :3128 is for the worker).
	ca, _ := testCert(t, true)
	resp2, err := b.Ensure(ctx, "7", EnsureRequest{ScopeDomains: []string{"xxx.com"}, Capture: &ExecCapture{CACertPEM: ca, Token: "token-1"}})
	if err != nil {
		t.Fatalf("PEP-mode Ensure (capture on): %v", err)
	}
	connects2, proxyEnvs2 := f.snapshot()
	if len(proxyEnvs2) != 2 {
		t.Fatalf("proxy creates after capture-on = %d, want 2 (the chained proxy is recreated)", len(proxyEnvs2))
	}
	if got := envValue(proxyEnvs2[1], EnvCaptureUpstream); got != "artex:8788" {
		t.Fatalf("capture-on proxy env: ARTEX_CAPTURE_UPSTREAM = %q, want artex:8788", got)
	}
	if !connectHas(connects2, DefaultCaptureNet+":proxy-2") {
		t.Fatalf("network connects after capture-on = %v, want the chained proxy on %s", connects2, DefaultCaptureNet)
	}
	if connectHas(connects2, DefaultEgressNet+":proxy-") {
		t.Fatalf("network connects after capture-on = %v, the PEP-mode proxy must never join egress-net", connects2)
	}
	if want := "http://" + ProxyName("7") + ":3130"; resp2.PEPProxyURL != want {
		t.Fatalf("capture-on PEPProxyURL = %q, want %q (the :3130 authenticated panel-dial leg)", resp2.PEPProxyURL, want)
	}
}

// connectHas reports whether connects holds an entry for net whose container
// id starts with prefix.
func connectHas(connects []string, key string) bool {
	parts := strings.SplitN(key, ":", 2)
	if len(parts) != 2 {
		return false
	}
	for _, c := range connects {
		if strings.HasPrefix(c, parts[0]+":") && strings.Contains(c[len(parts[0])+1:], parts[1]) {
			return true
		}
	}
	return false
}
