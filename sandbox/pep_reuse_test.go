package sandbox

// pep_reuse_test.go — the PEP cold-start thrash regression: a caller with a
// short deadline (fast HTTP probes use 3-5s budgets) that interrupts
// waitPEPHealthy must not leave the runner to destroy and recreate
// artex-pep-<task> on every subsequent probe (16+ BOOT entries per task), and
// an existing runner-managed PEP is only ever reused when an inspect can
// vouch for EVERY setting the create spec would apply.
//
// The fake daemon answers container inspect from the spec it was handed at
// create time — exactly what a real Docker daemon does — so the reuse check
// is compared against what the runner itself created.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// pepReuseFixture is a PEP-mode backend against a fake Docker daemon that
// remembers the PEP spec it was handed and serves container inspect from it.
type pepReuseFixture struct {
	b      *DockerBackend
	root   string
	taskID string

	mu              sync.Mutex
	pepSpec         map[string]any   // last create spec for artex-pep-<task>
	pepSpecs        []map[string]any // every create spec, in create order
	pepExists       bool             // whether the daemon currently holds the PEP container
	permuteNetworks bool             // serve GET /networks in a different order per request
	networkCalls    int
	pepMutate       func(map[string]any) map[string]any
	health          string // Docker health status the PEP inspect reports
	pepCreates      int
	pepDeletes      int
	proxyCreates    int
	workerCreates   int
}

func (f *pepReuseFixture) setHealth(h string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.health = h
}

func (f *pepReuseFixture) setMutate(fn func(map[string]any) map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pepMutate = fn
}

func (f *pepReuseFixture) counts() (pepCreates, pepDeletes, proxyCreates, workerCreates int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pepCreates, f.pepDeletes, f.proxyCreates, f.workerCreates
}

// pepSpecsSnapshot returns every PEP create spec, in create order.
func (f *pepReuseFixture) pepSpecsSnapshot() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.pepSpecs...)
}

// specLabels extracts the labels of a decoded create spec.
func decodedSpecLabels(spec map[string]any) map[string]string {
	m, _ := spec["Labels"].(map[string]any)
	out := make(map[string]string, len(m))
	for k, v := range m {
		s, _ := v.(string)
		out[k] = s
	}
	return out
}

// pepInspectBody renders the inspect response Docker would give for the
// created PEP, with the fixture's current state/health and the test's active
// mutation applied.
func (f *pepReuseFixture) pepInspectBody(id string) (map[string]any, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pepSpec == nil || !f.pepExists {
		return nil, false
	}
	hc, _ := f.pepSpec["HostConfig"].(map[string]any)
	// Serve COPIES of the env slice and label map: inspect-body mutations
	// (the reuse-matrix cases) must never leak into the stored create spec —
	// the decoded slices/maps alias its backing arrays.
	envCopy := append([]any(nil), f.pepSpec["Env"].([]any)...)
	labelsRaw, _ := f.pepSpec["Labels"].(map[string]any)
	labelsCopy := make(map[string]any, len(labelsRaw))
	for k, v := range labelsRaw {
		labelsCopy[k] = v
	}
	body := map[string]any{
		"Id": id,
		"State": map[string]any{
			"Status": "running",
			"Health": map[string]any{"Status": f.health},
		},
		"Config": map[string]any{
			"Image":       f.pepSpec["Image"],
			"User":        f.pepSpec["User"],
			"Env":         envCopy,
			"Labels":      labelsCopy,
			"Healthcheck": f.pepSpec["Healthcheck"],
		},
		"HostConfig": map[string]any{
			"NetworkMode":   hc["NetworkMode"],
			"Binds":         hc["Binds"],
			"RestartPolicy": hc["RestartPolicy"],
			"Privileged":    false,
		},
		"NetworkSettings": map[string]any{"Networks": map[string]any{
			"artex-task-" + f.taskID: map[string]any{"IPAddress": "172.29.0.5"},
			"egress-net":             map[string]any{"IPAddress": "172.18.0.50"},
		}},
	}
	if f.pepMutate != nil {
		body = f.pepMutate(body)
	}
	return body, true
}

func newPEPReuseFixture(t *testing.T, taskID string) *pepReuseFixture {
	return newPEPReuseFixtureWithConfig(t, taskID, nil, false)
}

// newPEPReuseFixtureWithConfig builds the fixture with an optional DockerConfig
// hook and, when permuteNetworks is set, a fake Docker daemon that answers
// GET /networks with the same networks in a DIFFERENT order on every request —
// exactly what Docker Engine does in production, which used to re-order
// RHODAWK_PEP_NEVER_CIDRS per call and defeat PEP reuse.
func newPEPReuseFixtureWithConfig(t *testing.T, taskID string, cfgHook func(*DockerConfig), permuteNetworks bool) *pepReuseFixture {
	t.Helper()
	root := t.TempDir()
	cfg := DockerConfig{
		WorkspaceRoot: root,
		AuditRoot:     root,
		PEPImage:      "rhodawk-pep:local",
	}
	if cfgHook != nil {
		cfgHook(&cfg)
	}
	f := &pepReuseFixture{b: NewDockerBackend(cfg), root: root, taskID: taskID, health: "starting", permuteNetworks: permuteNetworks}

	labels := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: taskID}
	taskNet := "/networks/artex-task-" + taskID
	pepName := PEPName(taskID)
	proxyName := ProxyName(taskID)
	workerName := "artex-worker-" + taskID

	// Two orderings of the same network list, served alternately.
	networkOrders := [][]string{
		{`{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}},{"Name":"capture-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.31.7.0/24"}]}}`},
		{`{"Name":"capture-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.31.7.0/24"}]}},{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}`},
	}

	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == taskNet:
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": labels})
		case r.URL.Path == "/networks/egress-net":
			_, _ = w.Write([]byte("{}"))
		case r.URL.Path == "/networks/capture-net":
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Labels": map[string]string{}})
		case r.URL.Path == "/networks" && r.Method == http.MethodGet:
			f.mu.Lock()
			order := 0
			if f.permuteNetworks {
				f.networkCalls++
				order = f.networkCalls % len(networkOrders)
			}
			f.mu.Unlock()
			_, _ = w.Write([]byte("[" + strings.Join(networkOrders[order], ",") + "]"))
		case strings.HasPrefix(r.URL.Path, "/networks/") && strings.HasSuffix(r.URL.Path, "/connect"):
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/containers/create" && r.Method == http.MethodPost:
			name := r.URL.Query().Get("name")
			var spec map[string]any
			_ = json.NewDecoder(r.Body).Decode(&spec)
			f.mu.Lock()
			defer f.mu.Unlock()
			switch name {
			case pepName:
				f.pepCreates++
				f.pepSpec = spec
				f.pepSpecs = append(f.pepSpecs, spec)
				f.pepExists = true
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": fmt.Sprintf("pep-%d", f.pepCreates)})
			case proxyName:
				f.proxyCreates++
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "proxy-1"})
			case workerName:
				f.workerCreates++
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-1"})
			default:
				http.NotFound(w, r)
			}
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/containers/worker-1/exec"):
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/exec/exec-1/start"):
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/exec/exec-1/json":
			_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/json"):
			name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/json")
			if name == pepName || strings.HasPrefix(name, "pep-") {
				body, ok := f.pepInspectBody("pep-1")
				if !ok {
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(body)
				return
			}
			if name == proxyName || strings.HasPrefix(name, "proxy-") {
				_, _ = w.Write([]byte(`{"State":{"Status":"running"},"NetworkSettings":{"Networks":{"artex-task-` + taskID + `":{"IPAddress":"172.29.0.9"},"egress-net":{"IPAddress":"172.18.0.9"}}}}`))
				return
			}
			_, _ = w.Write([]byte(`{"State":{"Status":"running"},"NetworkSettings":{"Networks":{"artex-task-` + taskID + `":{"IPAddress":"172.29.0.8"}}}}`))
		case r.Method == http.MethodDelete:
			name := strings.TrimPrefix(r.URL.Path, "/containers/")
			f.mu.Lock()
			// Like the real daemon: a DELETE for a container that does not
			// exist is a 404 noop, not a removal.
			if (name == pepName || strings.HasPrefix(name, "pep-")) && f.pepExists {
				f.pepDeletes++
				f.pepExists = false
			}
			f.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.Close)

	transport := f.b.http.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)
	return f
}

func pepEnsureRequest() EnsureRequest {
	return EnsureRequest{ScopeDomains: []string{"xxx.com"}}
}

// specNumber reads a JSON number out of a decoded create-spec map (encoding/
// json decodes numbers into float64).
func specNumber(spec map[string]any, key string) float64 {
	v, _ := spec[key].(float64)
	return v
}

// specDuration reads a nanosecond duration field out of a decoded spec map.
func specDuration(spec map[string]any, key string) time.Duration {
	return time.Duration(specNumber(spec, key))
}

// TestPEPEnsureInterruptedWaitDoesNotRecreatePEP is the thrash regression:
// the first ensure's wait is interrupted by a short caller deadline while the
// PEP is still converging; the container must SURVIVE (fail closed, but no
// destroy) and the next ensure must reuse and consume it instead of creating
// a second one — one BOOT entry for the whole cold start, not one per probe.
// The created spec must also carry the converged-on fast healthcheck (1s
// interval, 3s timeout, 15s start period, and a ≥45s unhealthy grace).
func TestPEPEnsureInterruptedWaitDoesNotRecreatePEP(t *testing.T) {
	f := newPEPReuseFixture(t, "7")

	// 1. Ensure under a caller deadline that expires while the PEP is still
	// "starting": provisioning fails closed, the container is kept.
	ctx1, cancel1 := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel1()
	}()
	_, err := f.b.Ensure(ctx1, "7", pepEnsureRequest())
	cancel1()
	if err == nil {
		t.Fatal("an interrupted cold start must fail closed")
	}
	if !strings.Contains(err.Error(), "interrupted") || !strings.Contains(err.Error(), "canceled") {
		t.Fatalf("err = %v, want the interrupted-wait verdict", err)
	}
	if creates, deletes, _, _ := f.counts(); creates != 1 || deletes != 0 {
		t.Fatalf("after the interrupted ensure: pep creates=%d deletes=%d, want 1 create and NO destroy (the recreate-per-probe thrash)", creates, deletes)
	}

	// 2. The PEP converges; the next ensure reuses it: no create, no delete.
	f.setHealth("healthy")
	resp, err := f.b.Ensure(context.Background(), "7", pepEnsureRequest())
	if err != nil {
		t.Fatalf("the ensure after convergence must reuse the starting PEP, got %v", err)
	}
	if creates, deletes, proxies, workers := f.counts(); creates != 1 || deletes != 0 || proxies != 1 || workers != 1 {
		t.Fatalf("after the reused ensure: pep creates=%d deletes=%d proxy=%d worker=%d, want 1/0/1/1 (reuse, not recreate)", creates, deletes, proxies, workers)
	}
	if !resp.PEPEnabled || resp.PEPProxyURL == "" {
		t.Fatalf("ensure response = %+v, want the PEP-chaining endpoint", resp)
	}

	// The created spec carries the fast-convergence healthcheck: the first
	// probe ticks ~1s after start, and the unhealthy grace stays ≥45s.
	f.mu.Lock()
	hc, _ := f.pepSpec["Healthcheck"].(map[string]any)
	f.mu.Unlock()
	if hc == nil {
		t.Fatal("pep spec carries no Healthcheck")
	}
	if got := specDuration(hc, "Interval"); got != time.Second {
		t.Fatalf("pep healthcheck Interval = %v, want 1s (compose's 5s loses every ≤5s caller budget)", got)
	}
	if got := specDuration(hc, "Timeout"); got != 3*time.Second {
		t.Fatalf("pep healthcheck Timeout = %v, want 3s", got)
	}
	if got := specDuration(hc, "StartPeriod"); got != 15*time.Second {
		t.Fatalf("pep healthcheck StartPeriod = %v, want 15s", got)
	}
	retries := int(specNumber(hc, "Retries"))
	if retries <= 0 || time.Duration(retries)*time.Second < 45*time.Second {
		t.Fatalf("pep healthcheck Retries = %d, want a ≥45s unhealthy grace window at the 1s interval", retries)
	}

	// The stamped manifest label IS the staged manifest's verified SHA: the
	// pinned scope identity the reuse check compares against.
	staged, err := VerifyManifestFile(filepath.Join(f.root, "_pep", "7", PEPManifestFile))
	if err != nil {
		t.Fatalf("staged manifest does not verify: %v", err)
	}
	specs := f.pepSpecsSnapshot()
	if got := decodedSpecLabels(specs[0])[LabelPEPManifestSHA]; got != staged {
		t.Fatalf("pep manifest label = %q, want the staged manifest SHA %q", got, staged)
	}
}

// TestPEPEnsureRecreatesUnhealthyPEP: a kept container that turns unhealthy
// is still destroyed and recreated, and the recreate fails closed on the
// health cap — reuse never softens the fail-closed verdicts.
func TestPEPEnsureRecreatesUnhealthyPEP(t *testing.T) {
	defer func(v int64) { PEPTLSHealthTimeout = time.Duration(v) }(int64(PEPTLSHealthTimeout))
	PEPTLSHealthTimeout = 1200 * time.Millisecond

	f := newPEPReuseFixture(t, "8")
	ctx1, cancel1 := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel1()
	}()
	_, err := f.b.Ensure(ctx1, "8", pepEnsureRequest())
	cancel1()
	if err == nil {
		t.Fatal("an interrupted cold start must fail closed")
	}
	if creates, deletes, _, _ := f.counts(); creates != 1 || deletes != 0 {
		t.Fatalf("interrupted ensure: creates=%d deletes=%d, want the container kept", creates, deletes)
	}

	// The kept PEP goes unhealthy: the next ensure must NOT reuse it —
	// remove, recreate, and fail closed when the check never passes.
	f.setHealth("unhealthy")
	_, err = f.b.Ensure(context.Background(), "8", pepEnsureRequest())
	if err == nil {
		t.Fatal("a PEP that never becomes healthy must fail closed")
	}
	if !strings.Contains(err.Error(), "not healthy after") {
		t.Fatalf("err = %v, want the health-cap verdict", err)
	}
	if creates, deletes, _, _ := f.counts(); creates != 2 || deletes != 2 {
		t.Fatalf("unhealthy reuse rejected: creates=%d deletes=%d, want 2/2 (recreate, then fail-closed removal)", creates, deletes)
	}
}

// TestPEPEnsureRecreatesPEPOnManifestChange is the scope-revocation
// regression: the PEP reads compiled_scope.json only at boot, so a running
// healthy PEP enforces the manifest it booted with forever. A mid-task scope
// change (approval, revocation, deny-rule update — anything that stages a new
// manifest SHA) must hit the stamped-manifest label mismatch, destroy the old
// PEP and boot a new one labeled with the new SHA — never silently reuse the
// old PEP still enforcing revoked rules.
func TestPEPEnsureRecreatesPEPOnManifestChange(t *testing.T) {
	f := newPEPReuseFixture(t, "12")
	f.setHealth("healthy")

	stagedSHA := func() string {
		sha, err := VerifyManifestFile(filepath.Join(f.root, "_pep", "12", PEPManifestFile))
		if err != nil {
			t.Fatalf("staged manifest does not verify: %v", err)
		}
		return sha
	}

	if _, err := f.b.Ensure(context.Background(), "12", EnsureRequest{ScopeDomains: []string{"xxx.com"}}); err != nil {
		t.Fatalf("ensure #1 (manifest A): %v", err)
	}
	shaA := stagedSHA()
	specs := f.pepSpecsSnapshot()
	if len(specs) != 1 {
		t.Fatalf("pep creates after ensure #1 = %d, want 1", len(specs))
	}
	if got := decodedSpecLabels(specs[0])[LabelPEPManifestSHA]; got != shaA {
		t.Fatalf("pep #1 manifest label = %q, want the staged SHA %q", got, shaA)
	}

	// Mid-task scope change: a new manifest SHA is staged; the old healthy
	// PEP (booted with A) must be rejected, removed, and recreated with B.
	if _, err := f.b.Ensure(context.Background(), "12", EnsureRequest{ScopeDomains: []string{"yyy.com"}}); err != nil {
		t.Fatalf("ensure #2 (manifest B): %v", err)
	}
	shaB := stagedSHA()
	if shaB == shaA {
		t.Fatal("the scope change did not stage a new manifest SHA")
	}
	creates, deletes, _, _ := f.counts()
	specs = f.pepSpecsSnapshot()
	if creates != 2 || deletes != 1 || len(specs) != 2 {
		t.Fatalf("scope change: creates=%d deletes=%d specs=%d, want 2/1/2 (old PEP destroyed, new PEP booted with B)", creates, deletes, len(specs))
	}
	if got := decodedSpecLabels(specs[1])[LabelPEPManifestSHA]; got != shaB {
		t.Fatalf("pep #2 manifest label = %q, want the new staged SHA %q", got, shaB)
	}
}

// TestPEPEnsureRecreatesPreLabelPEP: a container without the
// artex.pep_manifest_sha256 label (e.g. booted by a pre-PR-#30 runner) is
// never reusable — the runner cannot vouch for what manifest it booted — so
// it is removed and recreated with the stamp; an unchanged scope afterwards
// then reuses the labeled container without any thrash.
func TestPEPEnsureRecreatesPreLabelPEP(t *testing.T) {
	f := newPEPReuseFixture(t, "13")

	// Cold start interrupted while "starting": the container is kept.
	ctx1, cancel1 := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel1()
	}()
	_, err := f.b.Ensure(ctx1, "13", pepEnsureRequest())
	cancel1()
	if err == nil {
		t.Fatal("an interrupted cold start must fail closed")
	}
	if creates, deletes, _, _ := f.counts(); creates != 1 || deletes != 0 {
		t.Fatalf("interrupted ensure: creates=%d deletes=%d, want the container kept", creates, deletes)
	}

	// The PEP converges — but strip the manifest-SHA label from the inspect,
	// exactly how a pre-PR-#30 container looks to the reuse check.
	f.setHealth("healthy")
	f.setMutate(func(body map[string]any) map[string]any {
		labels := body["Config"].(map[string]any)["Labels"].(map[string]any)
		delete(labels, LabelPEPManifestSHA)
		return body
	})

	// Reuse must be rejected: remove + recreate, and the new PEP carries the
	// stamp.
	if _, err := f.b.Ensure(context.Background(), "13", pepEnsureRequest()); err != nil {
		t.Fatalf("ensure after convergence must succeed by recreating, got %v", err)
	}
	creates, deletes, _, _ := f.counts()
	if creates != 2 || deletes != 1 {
		t.Fatalf("pre-label PEP: creates=%d deletes=%d, want 2/1 (rejected and recreated, not reused)", creates, deletes)
	}

	// With the stamp present again (the fresh container carries it), an
	// unchanged scope fully reuses: no further creates or deletes.
	f.setMutate(nil)
	if _, err := f.b.Ensure(context.Background(), "13", pepEnsureRequest()); err != nil {
		t.Fatalf("ensure #3 (unchanged scope): %v", err)
	}
	creates, deletes, _, _ = f.counts()
	if creates != 2 || deletes != 1 {
		t.Fatalf("unchanged-scope reuse: creates=%d deletes=%d, want still 2/1 (no thrash)", creates, deletes)
	}
}

// TestPEPReuseCheckRejectsMismatchedConfig walks the reuse-adoption security
// matrix against the REAL create spec the runner produced: an inspect that
// disagrees on any setting the spec applies — or a container that is not
// running/converging — must be rejected for recreation. This is the same
// never-adopt-what-you-cannot-vouch-for discipline as createContainer's 409
// reclaim; it also proves an older runner's 5s-interval container is never
// adopted.
func TestPEPReuseCheckRejectsMismatchedConfig(t *testing.T) {
	f := newPEPReuseFixture(t, "9")
	f.setHealth("healthy")
	if _, err := f.b.Ensure(context.Background(), "9", pepEnsureRequest()); err != nil {
		t.Fatalf("baseline ensure: %v", err)
	}
	f.mu.Lock()
	spec := f.pepSpec
	f.mu.Unlock()
	if spec == nil {
		t.Fatal("the fixture never captured the pep create spec")
	}
	want := pepReuseCheckFromSpec(spec)

	id := f.b.reusablePEPID(context.Background(), PEPName("9"), want)
	if id == "" {
		t.Fatal("a container whose inspect matches the create spec must be reusable")
	}

	setBody := func(mutate func(map[string]any)) func() {
		f.setMutate(func(body map[string]any) map[string]any {
			mutate(body)
			return body
		})
		return func() { f.setMutate(nil) }
	}
	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"image mismatch", func(b map[string]any) { b["Config"].(map[string]any)["Image"] = "other-pep:1" }},
		{"user mismatch", func(b map[string]any) { b["Config"].(map[string]any)["User"] = "0:0" }},
		{"env mismatch", func(b map[string]any) {
			env := b["Config"].(map[string]any)["Env"].([]any)
			b["Config"].(map[string]any)["Env"] = env[:len(env)-1]
		}},
		{"label mismatch", func(b map[string]any) {
			b["Config"].(map[string]any)["Labels"].(map[string]any)[LabelComponent] = "proxy"
		}},
		{"manifest sha label missing", func(b map[string]any) {
			delete(b["Config"].(map[string]any)["Labels"].(map[string]any), LabelPEPManifestSHA)
		}},
		{"manifest sha label different", func(b map[string]any) {
			b["Config"].(map[string]any)["Labels"].(map[string]any)[LabelPEPManifestSHA] = "1111111111111111111111111111111111111111111111111111111111111111"
		}},
		{"bind mismatch", func(b map[string]any) {
			binds := b["HostConfig"].(map[string]any)["Binds"].([]any)
			b["HostConfig"].(map[string]any)["Binds"] = binds[:len(binds)-1]
		}},
		{"network mismatch", func(b map[string]any) {
			b["HostConfig"].(map[string]any)["NetworkMode"] = "bridge"
		}},
		{"restart policy mismatch", func(b map[string]any) {
			b["HostConfig"].(map[string]any)["RestartPolicy"] = map[string]any{"Name": "always"}
		}},
		{"privileged container", func(b map[string]any) {
			b["HostConfig"].(map[string]any)["Privileged"] = true
		}},
		{"capability override", func(b map[string]any) {
			b["HostConfig"].(map[string]any)["CapAdd"] = []string{"NET_ADMIN"}
		}},
		{"cap drop override", func(b map[string]any) {
			b["HostConfig"].(map[string]any)["CapDrop"] = []string{"CHOWN"}
		}},
		{"dns override", func(b map[string]any) {
			b["HostConfig"].(map[string]any)["Dns"] = []string{"1.1.1.1"}
		}},
		{"healthcheck test mismatch", func(b map[string]any) {
			b["Config"].(map[string]any)["Healthcheck"].(map[string]any)["Test"] = []string{"CMD-SHELL", "true"}
		}},
		{"old 5s healthcheck interval", func(b map[string]any) {
			b["Config"].(map[string]any)["Healthcheck"].(map[string]any)["Interval"] = int64(5 * time.Second)
		}},
		{"healthcheck timeout mismatch", func(b map[string]any) {
			b["Config"].(map[string]any)["Healthcheck"].(map[string]any)["Timeout"] = int64(5 * time.Second)
		}},
		{"exited container", func(b map[string]any) {
			b["State"].(map[string]any)["Status"] = "exited"
		}},
		{"dead container", func(b map[string]any) {
			b["State"].(map[string]any)["Status"] = "dead"
		}},
		{"unhealthy container", func(b map[string]any) {
			b["State"].(map[string]any)["Health"].(map[string]any)["Status"] = "unhealthy"
		}},
		{"no health status", func(b map[string]any) {
			b["State"].(map[string]any)["Health"].(map[string]any)["Status"] = ""
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			restore := setBody(tc.mutate)
			defer restore()
			if got := f.b.reusablePEPID(context.Background(), PEPName("9"), want); got != "" {
				t.Fatalf("%s must not be reusable, got id %q", tc.name, got)
			}
		})
	}

	// A container that is gone (or an inspect that fails) is not reusable.
	if got := f.b.reusablePEPID(context.Background(), PEPName("no-such-task"), want); got != "" {
		t.Fatalf("a missing container must not be reusable, got %q", got)
	}
}

// TestPEPConvergingKeepsInterruptedContainer: pepConverging — the keep rule's
// re-inspect — must look at the container through a detached context (the
// caller's own is already done when it runs) and see a running, still
// "starting" PEP as converging; anything else is not.
func TestPEPConvergingKeepsInterruptedContainer(t *testing.T) {
	f := newPEPReuseFixture(t, "11")
	f.setHealth("healthy")
	if _, err := f.b.Ensure(context.Background(), "11", pepEnsureRequest()); err != nil {
		t.Fatalf("baseline ensure: %v", err)
	}
	f.mu.Lock()
	pepID := "pep-1"
	f.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the caller gave up: the exact moment pepConverging runs

	f.setHealth("starting")
	if !f.b.pepConverging(ctx, pepID) {
		t.Fatal("a running, still-starting PEP must count as converging even under a cancelled caller context")
	}
	f.setHealth("healthy")
	if f.b.pepConverging(ctx, pepID) {
		t.Fatal("a healthy container is consumed, not kept: not converging")
	}
	f.setHealth("unhealthy")
	if f.b.pepConverging(ctx, pepID) {
		t.Fatal("an unhealthy container must never count as converging")
	}
	f.setHealth("starting")
	f.setMutate(func(body map[string]any) map[string]any {
		body["State"].(map[string]any)["Status"] = "exited"
		return body
	})
	defer f.setMutate(nil)
	if f.b.pepConverging(ctx, pepID) {
		t.Fatal("an exited container must never count as converging")
	}
}

// mutateEnv replaces (or adds) one K=V entry of a decoded inspect body's env.
func mutateEnv(body map[string]any, key, newValue string) {
	cfg := body["Config"].(map[string]any)
	env, _ := cfg["Env"].([]any)
	for i, e := range env {
		if s, _ := e.(string); strings.HasPrefix(s, key+"=") {
			env[i] = key + "=" + newValue
			return
		}
	}
	cfg["Env"] = append(env, key+"="+newValue)
}

// rotateCIDRList returns the same comma-separated CIDR set in a rotated
// order — what an older runner (or an unsorted Docker /networks answer) may
// have written for the identical policy.
func rotateCIDRList(list string) string {
	parts := strings.Split(list, ",")
	if len(parts) < 2 {
		return list
	}
	return strings.Join(append(parts[1:], parts[0]), ",")
}

// TestPEPEnsureReuseSurvivesNetworkListOrder is the live-verified thrash
// regression: Docker Engine answers GET /networks in an arbitrary order per
// request, which used to re-order RHODAWK_PEP_NEVER_CIDRS between calls; the
// PEP reuse identity's env comparison then rejected reuse on EVERY call
// (14 container starts across 2 manifests, BOOT: 28). With the collected
// prefix set normalized, an ensure that reuses a converging container under a
// permuted /networks order still reuses it — one create, zero deletes.
func TestPEPEnsureReuseSurvivesNetworkListOrder(t *testing.T) {
	f := newPEPReuseFixtureWithConfig(t, "14", nil, true)

	ctx1, cancel1 := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel1()
	}()
	_, err := f.b.Ensure(ctx1, "14", pepEnsureRequest())
	cancel1()
	if err == nil {
		t.Fatal("an interrupted cold start must fail closed")
	}
	if creates, deletes, _, _ := f.counts(); creates != 1 || deletes != 0 {
		t.Fatalf("interrupted ensure: creates=%d deletes=%d, want the container kept", creates, deletes)
	}

	// The PEP converges; the next ensure's never-list is collected from a
	// differently-ordered /networks answer: it must still reuse.
	f.setHealth("healthy")
	if _, err := f.b.Ensure(context.Background(), "14", pepEnsureRequest()); err != nil {
		t.Fatalf("the ensure after convergence must reuse despite the permuted /networks order, got %v", err)
	}
	if creates, deletes, proxies, workers := f.counts(); creates != 1 || deletes != 0 || proxies != 1 || workers != 1 {
		t.Fatalf("permuted /networks reuse: creates=%d deletes=%d proxy=%d worker=%d, want 1/0/1/1 (reuse, not recreate)", creates, deletes, proxies, workers)
	}
}

// TestReusablePEPIDComparesCIDRListsAsSets: RHODAWK_PEP_NEVER_CIDRS and
// RHODAWK_PEP_ALLOW_PRIVATE_CIDRS compare as canonical CIDR sets — the same
// CIDRs in another order reuse, one added or removed CIDR rejects.
func TestReusablePEPIDComparesCIDRListsAsSets(t *testing.T) {
	f := newPEPReuseFixtureWithConfig(t, "15", func(cfg *DockerConfig) {
		cfg.PEPAllowPrivateCIDRs = []string{"10.10.0.0/16", "192.168.0.0/16"}
	}, false)
	f.setHealth("healthy")
	if _, err := f.b.Ensure(context.Background(), "15", pepEnsureRequest()); err != nil {
		t.Fatalf("baseline ensure: %v", err)
	}
	f.mu.Lock()
	spec := f.pepSpec
	f.mu.Unlock()
	if spec == nil {
		t.Fatal("the fixture never captured the pep create spec")
	}
	want := pepReuseCheckFromSpec(spec)

	neverList := pepEnvLookup(want.env, EnvPEPNeverCIDRs)
	if neverList == "" || !strings.Contains(neverList, ",") {
		t.Fatalf("the captured never-list %q must carry several CIDRs for this test", neverList)
	}
	privateList := pepEnvLookup(want.env, EnvPEPAllowPrivateCIDRs)
	if privateList == "" || !strings.Contains(privateList, ",") {
		t.Fatalf("the captured private opt-in %q must carry several CIDRs for this test", privateList)
	}

	setBody := func(mutate func(map[string]any)) func() {
		f.setMutate(func(body map[string]any) map[string]any {
			mutate(body)
			return body
		})
		return func() { f.setMutate(nil) }
	}

	t.Run("never cidrs reordered reuse", func(t *testing.T) {
		restore := setBody(func(b map[string]any) { mutateEnv(b, EnvPEPNeverCIDRs, rotateCIDRList(neverList)) })
		defer restore()
		if id := f.b.reusablePEPID(context.Background(), PEPName("15"), want); id == "" {
			t.Fatal("the same CIDRs in a different order must not reject reuse")
		}
	})
	t.Run("never cidrs added rejects", func(t *testing.T) {
		restore := setBody(func(b map[string]any) { mutateEnv(b, EnvPEPNeverCIDRs, neverList+",198.51.100.0/24") })
		defer restore()
		if id := f.b.reusablePEPID(context.Background(), PEPName("15"), want); id != "" {
			t.Fatal("an added never CIDR must reject reuse")
		}
	})
	t.Run("never cidrs removed rejects", func(t *testing.T) {
		restore := setBody(func(b map[string]any) { mutateEnv(b, EnvPEPNeverCIDRs, rotateCIDRList(neverList)+",203.0.113.0/24") })
		defer restore()
		// Rotating + adding differs by one CIDR from the original set: reject.
		if id := f.b.reusablePEPID(context.Background(), PEPName("15"), want); id != "" {
			t.Fatal("a changed never CIDR set must reject reuse")
		}
	})
	t.Run("private cidrs reordered reuse", func(t *testing.T) {
		restore := setBody(func(b map[string]any) { mutateEnv(b, EnvPEPAllowPrivateCIDRs, rotateCIDRList(privateList)) })
		defer restore()
		if id := f.b.reusablePEPID(context.Background(), PEPName("15"), want); id == "" {
			t.Fatal("the same private opt-in CIDRs in a different order must not reject reuse")
		}
	})
	t.Run("private cidrs removed rejects", func(t *testing.T) {
		parts := strings.Split(privateList, ",")
		restore := setBody(func(b map[string]any) { mutateEnv(b, EnvPEPAllowPrivateCIDRs, parts[0]) })
		defer restore()
		if id := f.b.reusablePEPID(context.Background(), PEPName("15"), want); id != "" {
			t.Fatal("a removed private opt-in CIDR must reject reuse")
		}
	})
	t.Run("other env stays exact", func(t *testing.T) {
		restore := setBody(func(b map[string]any) {
			env := b["Config"].(map[string]any)["Env"].([]any)
			for i, e := range env {
				if s, _ := e.(string); strings.HasPrefix(s, "RHODAWK_SCOPE_MANIFEST=") {
					env[i] = "RHODAWK_SCOPE_MANIFEST=/etc/rhodawk/other.json"
				}
			}
		})
		defer restore()
		if id := f.b.reusablePEPID(context.Background(), PEPName("15"), want); id != "" {
			t.Fatal("non-CIDR env entries must still compare by exact string")
		}
	})
}

// TestNormalizePrefixSetCanonical pins the normalization itself: permuted
// inputs produce byte-identical output, duplicates and covered prefixes are
// dropped, and the result is sorted canonically.
func TestNormalizePrefixSetCanonical(t *testing.T) {
	a := []netip.Prefix{
		netip.MustParsePrefix("172.18.0.0/16"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.31.7.0/24"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("172.31.7.0/24"),  // exact duplicate
		netip.MustParsePrefix("172.31.7.42/32"), // covered by 172.31.7.0/24
	}
	b := []netip.Prefix{
		netip.MustParsePrefix("172.31.7.42/32"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.31.7.0/24"),
		netip.MustParsePrefix("172.18.0.0/16"),
	}
	na, nb := normalizePrefixSet(a), normalizePrefixSet(b)
	if joinPrefixes(na) != joinPrefixes(nb) {
		t.Fatalf("permuted inputs must normalize to identical output: %q vs %q", joinPrefixes(na), joinPrefixes(nb))
	}
	if got, want := joinPrefixes(na), "10.0.0.0/8,172.18.0.0/16,172.31.7.0/24,64:ff9b:1::/48"; got != want {
		t.Fatalf("normalized set = %q, want the canonically sorted deduped set %q", got, want)
	}
	if len(normalizePrefixSet(nil)) != 0 {
		t.Fatal("normalizing an empty set must stay empty")
	}
}
