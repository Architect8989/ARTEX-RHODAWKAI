package sandbox

// pep_health_wait_test.go — waitPEPHealthy diagnostics: the failure verdict
// must carry the Docker healthcheck's own evidence (the last probe's exit
// code and output) so an operator sees WHY the 3-plane check never passed,
// and an interrupted wait must never be misreported as a full-cap timeout.

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// pepInspectScript answers /containers/<name>/json with one scripted body per
// call; the last body repeats once the script is exhausted.
type pepInspectScript struct {
	bodies []string
	calls  int
}

func (s *pepInspectScript) handler(w http.ResponseWriter) {
	i := s.calls
	if i >= len(s.bodies) {
		i = len(s.bodies) - 1
	}
	s.calls++
	_, _ = w.Write([]byte(s.bodies[i]))
}

func pepHealthState(status, health string, probes ...string) string {
	log := ""
	for _, p := range probes {
		log += fmt.Sprintf(`{"Start":"2026-01-01T00:00:00Z","End":"2026-01-01T00:00:01Z","ExitCode":1,"Output":%q},`, p)
	}
	if log != "" {
		log = log[:len(log)-1]
	}
	return fmt.Sprintf(`{"State":{"Status":%q,"Health":{"Status":%q,"FailingStreak":%d,"Log":[%s]}}}`,
		status, health, len(probes), log)
}

// A PEP whose 3-plane healthcheck never passes fails closed after the cap, and
// the verdict carries the last probe's evidence instead of a bare timeout.
func TestPEPHealthWaitTimeoutCarriesProbeEvidence(t *testing.T) {
	defer func(v int64) { PEPTLSHealthTimeout = time.Duration(v) }(int64(PEPTLSHealthTimeout))
	PEPTLSHealthTimeout = 1500 * time.Millisecond

	script := &pepInspectScript{bodies: []string{
		pepHealthState("running", "starting", "probe error: connection refused 127.0.0.1:53"),
	}}
	b := newFakeDockerBackendWithConfig(t, DockerConfig{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		script.handler(w)
	}))

	err := b.waitPEPHealthy(context.Background(), "artex-pep-7")
	if err == nil {
		t.Fatal("a PEP that never turns healthy must fail closed")
	}
	if !strings.Contains(err.Error(), "not healthy after") {
		t.Fatalf("the verdict must keep the not healthy wording: %v", err)
	}
	if !strings.Contains(err.Error(), "connection refused 127.0.0.1:53") {
		t.Fatalf("the verdict must carry the last probe output: %v", err)
	}
	if !strings.Contains(err.Error(), "exit=1") {
		t.Fatalf("the verdict must carry the last probe exit code: %v", err)
	}
}

// A wait that ends because the CALLER cancelled must not be misreported as
// "not healthy after 1m30s" when only a fraction of the cap elapsed.
func TestPEPHealthWaitInterruptedNotMisreported(t *testing.T) {
	defer func(v int64) { PEPTLSHealthTimeout = time.Duration(v) }(int64(PEPTLSHealthTimeout))
	PEPTLSHealthTimeout = time.Minute // the cap is never reached in this test

	script := &pepInspectScript{bodies: []string{
		pepHealthState("running", "starting"),
	}}
	b := newFakeDockerBackendWithConfig(t, DockerConfig{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		script.handler(w)
	}))

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	err := b.waitPEPHealthy(ctx, "artex-pep-7")
	if err == nil {
		t.Fatal("an interrupted wait must still fail closed")
	}
	if !strings.Contains(err.Error(), "interrupted") || !strings.Contains(err.Error(), "canceled") {
		t.Fatalf("an interrupted wait must name the interruption, not the cap: %v", err)
	}
	if strings.Contains(err.Error(), "not healthy after") {
		t.Fatalf("a caller cancellation must not masquerade as the 1m30s healthcheck timeout: %v", err)
	}
}

// A container Docker already marked unhealthy keeps being polled to the cap
// (a slow PEP can still flip back to healthy), and the eventual verdict says
// so with the probe evidence.
func TestPEPHealthWaitUnhealthyVerdictKeepsPollingToCap(t *testing.T) {
	defer func(v int64) { PEPTLSHealthTimeout = time.Duration(v) }(int64(PEPTLSHealthTimeout))
	PEPTLSHealthTimeout = 1500 * time.Millisecond

	script := &pepInspectScript{bodies: []string{
		pepHealthState("running", "unhealthy", "probe error:Plane 2 :53 refused"),
	}}
	b := newFakeDockerBackendWithConfig(t, DockerConfig{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		script.handler(w)
	}))

	err := b.waitPEPHealthy(context.Background(), "artex-pep-7")
	if err == nil {
		t.Fatal("a PEP that stays unhealthy must fail closed")
	}
	if !strings.Contains(err.Error(), "not healthy after") || !strings.Contains(err.Error(), ":53 refused") {
		t.Fatalf("the unhealthy verdict must keep the wording and carry the probe output: %v", err)
	}
	// Polling continued after the unhealthy verdict until the cap: well more
	// than one inspect happened.
	if script.calls < 2 {
		t.Fatalf("the wait must keep polling an unhealthy container until the cap, calls=%d", script.calls)
	}
}

// The healthy path is unchanged.
func TestPEPHealthWaitReturnsOnHealthy(t *testing.T) {
	defer func(v int64) { PEPTLSHealthTimeout = time.Duration(v) }(int64(PEPTLSHealthTimeout))
	PEPTLSHealthTimeout = time.Minute

	script := &pepInspectScript{bodies: []string{
		pepHealthState("running", "starting"),
		pepHealthState("running", "healthy"),
	}}
	b := newFakeDockerBackendWithConfig(t, DockerConfig{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		script.handler(w)
	}))

	if err := b.waitPEPHealthy(context.Background(), "artex-pep-7"); err != nil {
		t.Fatalf("a healthy PEP must return nil, got %v", err)
	}
}

// A caller deadline SHORTER than the wait cap (e.g. a short exec/HTTP budget)
// must be reported as the parent deadline plus the real elapsed time — never
// misreported as the full "not healthy after 1m30s" cap — and the last probe
// evidence must ride along in that verdict too. The elapsed time is verified
// by PARSING the duration out of the verdict, not by substring matching:
// a substring like "20." misses whenever the rounded duration lands on an
// exact whole second ("20s"), which flaked this test on the VPS. The 250ms
// parent budget exercises the exact same first-poll + select + parent-
// deadline code path while keeping the ./sandbox suite fast.
func TestPEPHealthWaitParentDeadlineReportedNotCap(t *testing.T) {
	defer func(v int64) { PEPTLSHealthTimeout = time.Duration(v) }(int64(PEPTLSHealthTimeout))
	PEPTLSHealthTimeout = time.Minute // the cap is never reached in this test

	script := &pepInspectScript{bodies: []string{
		pepHealthState("running", "starting", "probe error: Plane 2 :53 refused"),
	}}
	b := newFakeDockerBackendWithConfig(t, DockerConfig{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		script.handler(w)
	}))

	parentCtx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	err := b.waitPEPHealthy(parentCtx, "artex-pep-7")
	if err == nil {
		t.Fatal("a parent deadline shorter than the cap must still fail closed")
	}
	if strings.Contains(err.Error(), "not healthy after") {
		t.Fatalf("a caller deadline must not be misreported as the 1m30s cap: %v", err)
	}
	if !strings.Contains(err.Error(), "interrupted") || !strings.Contains(err.Error(), "context deadline exceeded") {
		t.Fatalf("the verdict must name the parent deadline: %v", err)
	}
	// Extract the real elapsed duration from "interrupted after <dur> (fail
	// closed: …)" and assert it numerically — formatting-proof.
	_, after, _ := strings.Cut(err.Error(), "interrupted after ")
	durPart, _, _ := strings.Cut(after, " (")
	elapsed, parseErr := time.ParseDuration(durPart)
	if parseErr != nil {
		t.Fatalf("verdict must carry a parseable elapsed duration, got %q in: %v (%v)", durPart, err, parseErr)
	}
	if elapsed < 100*time.Millisecond || elapsed >= PEPTLSHealthTimeout {
		t.Fatalf("elapsed must reflect the short parent deadline (>= 100ms, < %v), got %v in: %v", PEPTLSHealthTimeout, elapsed, err)
	}
	if !strings.Contains(err.Error(), ":53 refused") {
		t.Fatalf("the verdict must carry the last probe evidence: %v", err)
	}
}
