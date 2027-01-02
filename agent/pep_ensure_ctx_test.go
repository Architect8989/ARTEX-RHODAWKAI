package agent

// pep_ensure_ctx_test.go — the cold-start deadline regression: per-probe
// caller budgets (target health probes 3s, target fingerprinting 4s,
// cve_lookup 5s) must not abort PEP provisioning — the ensure is bounded by
// ensurePEPTimeout — while task-level cancellation still aborts it.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rhodawk-AI/platform/sandbox"
)

// slowEnsureRunner answers Ensure after a fixed delay, honoring ctx the way
// the real runner HTTP call does: a caller whose context expires first gets
// the context error back.
type slowEnsureRunner struct {
	ensureRunner
	delay time.Duration
}

func (f *slowEnsureRunner) Ensure(ctx context.Context, taskID string, req sandbox.EnsureRequest) (sandbox.ExecResponse, error) {
	timer := time.NewTimer(f.delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return f.ensureRunner.Ensure(ctx, taskID, req)
	case <-ctx.Done():
		return sandbox.ExecResponse{}, ctx.Err()
	}
}

// TestPEPEnsureDetachesShortCallerDeadline: a 3-5s-style probe deadline must
// not abort cold-start provisioning — with ensurePEPTimeout (150s) as the
// only provisioning bound, an ensure that answers after the caller's own
// deadline succeeds and records the endpoint. Under the old
// context.WithTimeout(ctx, ensurePEPTimeout) the 60ms parent deadline won and
// the ensure failed closed at 60ms.
func TestPEPEnsureDetachesShortCallerDeadline(t *testing.T) {
	requireSandboxForTest(t)
	pepCleanup(t)
	sandbox.SetPEPModeEnabled(true)

	srv, hits := targetServer(t, "", "")
	pep := newPEPMockProxy(t, map[string]string{"allowed.example": srv.Listener.Addr().String()}, nil)
	runner := &slowEnsureRunner{ensureRunner: ensureRunner{endpoint: pep.url}, delay: 250 * time.Millisecond}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})

	ctx, cancel := context.WithTimeout(pepFetchContext(), 60*time.Millisecond)
	defer cancel()

	pepURL, token, ok, err := pepDialRouting(ctx, "pep-fetch")
	if err != nil || !ok {
		t.Fatalf("cold start under a 60ms caller deadline must provision within ensurePEPTimeout, got ok=%t err=%v", ok, err)
	}
	if pepURL != pep.url || token != testPEPPanelDialToken {
		t.Fatalf("pepDialRouting = %q/%q, want the provisioned endpoint and its panel-dial token", pepURL, token)
	}
	if ensures, _ := runner.ensureCalls(); ensures != 1 {
		t.Fatalf("ensure calls = %d, want exactly 1", ensures)
	}
	if got := sandbox.PanelPEPProxyURL("pep-fetch"); got != pep.url {
		t.Fatalf("the provisioned endpoint was not recorded: %q, want %q", got, pep.url)
	}

	// The next dial uses the recorded endpoint: no second provisioning call.
	pepURL2, _, ok2, err2 := pepDialRouting(context.Background(), "pep-fetch")
	if err2 != nil || !ok2 || pepURL2 != pep.url {
		t.Fatalf("the bound endpoint must be reused without a second ensure, got ok=%t url=%q err=%v", ok2, pepURL2, err2)
	}
	if ensures, _ := runner.ensureCalls(); ensures != 1 {
		t.Fatalf("ensure calls = %d after a bound-endpoint dial, want still 1", ensures)
	}
	_ = hits
}

// TestPEPEnsureRespectsTaskCancellation: detaching the deadline must not
// detach cancellation — a task stopped mid-provisioning aborts the ensure
// fast (fail closed, nothing bound), never hanging out its 150s budget.
func TestPEPEnsureRespectsTaskCancellation(t *testing.T) {
	requireSandboxForTest(t)
	pepCleanup(t)
	sandbox.SetPEPModeEnabled(true)

	srv, _ := targetServer(t, "", "")
	pep := newPEPMockProxy(t, map[string]string{"allowed.example": srv.Listener.Addr().String()}, nil)
	runner := &slowEnsureRunner{ensureRunner: ensureRunner{endpoint: pep.url}, delay: 2 * time.Second}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})

	ctx, cancel := context.WithCancel(pepFetchContext())
	go func() {
		time.Sleep(80 * time.Millisecond)
		cancel()
	}()
	defer cancel()

	start := time.Now()
	_, _, _, err := pepDialRouting(ctx, "pep-fetch")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("a cancelled task's ensure must fail closed")
	}
	if !strings.Contains(err.Error(), "PEP_REQUIRED_UNAVAILABLE") {
		t.Fatalf("err = %v, want the fail-closed PEP_REQUIRED_UNAVAILABLE marker", err)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("the cancelled ensure took %v — provisioning must abort with the task, not run out its budget", elapsed)
	}
	if got := sandbox.PanelPEPProxyURL("pep-fetch"); got != "" {
		t.Fatalf("a cancelled ensure must not bind an endpoint, got %q", got)
	}
}

// TestPEPEnsureContextSemantics pins pepEnsureContext itself: a caller
// deadline shorter than the provisioning budget is dropped (the returned
// context outlives the caller's), a long-enough caller deadline is kept
// bounded by ensurePEPTimeout, and parent cancellation always propagates.
func TestPEPEnsureContextSemantics(t *testing.T) {
	t.Run("short caller deadline is dropped", func(t *testing.T) {
		parent, cancelParent := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancelParent()
		ectx, cancel := pepEnsureContext(parent)
		defer cancel()
		dl, ok := ectx.Deadline()
		if !ok {
			t.Fatal("the ensure context must carry the ensurePEPTimeout deadline")
		}
		if left := time.Until(dl); left < 100*time.Millisecond {
			t.Fatalf("ensure deadline = %v from now, want the detached ensurePEPTimeout budget (the 50ms caller deadline must not win)", left)
		}
		// Cancellation still propagates: cancelling the PARENT aborts ectx.
		done := make(chan struct{})
		go func() {
			<-ectx.Done()
			close(done)
		}()
		cancelParent()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("cancelling the caller must abort the ensure context")
		}
		if err := ectx.Err(); !errors.Is(err, context.Canceled) {
			t.Fatalf("ectx.Err() = %v, want context.Canceled", err)
		}
	})
	t.Run("no caller deadline is bounded by the budget", func(t *testing.T) {
		ectx, cancel := pepEnsureContext(context.Background())
		defer cancel()
		dl, ok := ectx.Deadline()
		if !ok {
			t.Fatal("the ensure context must carry the ensurePEPTimeout deadline")
		}
		if left := time.Until(dl); left > ensurePEPTimeout+time.Second {
			t.Fatalf("ensure deadline = %v from now, want ≤ ensurePEPTimeout", left)
		}
	})
	t.Run("long caller deadline is bounded by the budget", func(t *testing.T) {
		parent, cancelParent := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancelParent()
		ectx, cancel := pepEnsureContext(parent)
		defer cancel()
		dl, _ := ectx.Deadline()
		if left := time.Until(dl); left > ensurePEPTimeout+time.Second {
			t.Fatalf("ensure deadline = %v from now, want ≤ ensurePEPTimeout", left)
		}
	})
}
