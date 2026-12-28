package sandbox

// Regression tests for POST /v1/tasks/{id}/ensure (the cold-start path of
// panel-side PEP routing): the endpoint provisions a sandbox without running
// a command, validates the scope binding with the same rules an exec
// request faces, and refuses (501) on a backend without the capability so
// the panel fails closed instead of dialing directly.

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// ensureFakeBackend is a fakeBackend that also implements the ensure
// capability, recording what it was asked to provision.
type ensureFakeBackend struct {
	*fakeBackend
	mu       sync.Mutex
	ensures  int
	lastReq  EnsureRequest
	lastTask string
	failWith error
}

func (f *ensureFakeBackend) Ensure(_ context.Context, taskID string, req EnsureRequest) (ExecResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ensures++
	f.lastReq = req
	f.lastTask = taskID
	if f.failWith != nil {
		return ExecResponse{}, f.failWith
	}
	return ExecResponse{ExitCode: 0, PEPEnabled: true, PEPProxyURL: "http://" + ProxyName(taskID) + ":3129"}, nil
}

func TestRunnerEnsureEndpointAndClient(t *testing.T) {
	t.Run("provisions and reports the direct-to-PEP endpoint", func(t *testing.T) {
		fb := &ensureFakeBackend{fakeBackend: newFakeBackend()}
		rs, err := NewRunnerServer("tok-ensure", "test", fb)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(rs.Handler())
		t.Cleanup(srv.Close)
		c := NewClient(srv.URL, "tok-ensure")

		resp, err := c.Ensure(context.Background(), "42", EnsureRequest{
			ScopeDomains: []string{"allowed.example"},
			ScopeCIDRs:   []string{"127.0.0.1/32"},
		})
		if err != nil {
			t.Fatalf("Ensure: %v", err)
		}
		if !resp.PEPEnabled {
			t.Fatal("Ensure response must report PEPEnabled")
		}
		if want := "http://" + ProxyName("42") + ":3129"; resp.PEPProxyURL != want {
			t.Fatalf("PEPProxyURL = %q, want %q (the :3129 direct leg)", resp.PEPProxyURL, want)
		}
		if fb.lastTask != "42" {
			t.Fatalf("ensure ran for task %q, want 42", fb.lastTask)
		}
		if !slices.Contains(fb.lastReq.ScopeDomains, "allowed.example") {
			t.Fatalf("ensure scope = %v, want the request's scope binding", fb.lastReq.ScopeDomains)
		}
	})

	t.Run("validates the request like an exec", func(t *testing.T) {
		fb := &ensureFakeBackend{fakeBackend: newFakeBackend()}
		rs, _ := NewRunnerServer("tok-ensure", "test", fb)
		srv := httptest.NewServer(rs.Handler())
		t.Cleanup(srv.Close)
		c := NewClient(srv.URL, "tok-ensure")

		// A manifest digest without bytes is refused exactly as for exec.
		_, err := c.Ensure(context.Background(), "42", EnsureRequest{ScopeManifestSHA256: strings.Repeat("a", 64)})
		if !errors.Is(err, ErrBadRequest) {
			t.Fatalf("manifest-digest-only ensure err = %v, want ErrBadRequest", err)
		}
		// An invalid task ID never reaches the backend.
		if _, err := c.Ensure(context.Background(), "../evil", EnsureRequest{}); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("invalid task id err = %v, want ErrBadRequest", err)
		}
		// Deny rules a policy could not parse are refused at the door.
		_, err = c.Ensure(context.Background(), "42", EnsureRequest{DenyRules: []DenyRule{{Kind: "no-such-kind", Pattern: "x"}}})
		if !errors.Is(err, ErrBadRequest) {
			t.Fatalf("invalid deny rule err = %v, want ErrBadRequest", err)
		}
		if fb.ensures != 0 {
			t.Fatalf("backend ensures = %d, want 0 (all requests refused at the door)", fb.ensures)
		}
	})

	t.Run("maps backend failures for the fail-closed caller", func(t *testing.T) {
		fb := &ensureFakeBackend{fakeBackend: newFakeBackend(), failWith: fmt.Errorf("%w: no docker", ErrDockerUnavailable)}
		rs, _ := NewRunnerServer("tok-ensure", "test", fb)
		srv := httptest.NewServer(rs.Handler())
		t.Cleanup(srv.Close)
		c := NewClient(srv.URL, "tok-ensure")

		_, err := c.Ensure(context.Background(), "42", EnsureRequest{})
		if !errors.Is(err, ErrDockerUnavailable) {
			t.Fatalf("ensure with a failing backend err = %v, want ErrDockerUnavailable", err)
		}
	})

	t.Run("refuses an unauthenticated caller", func(t *testing.T) {
		fb := &ensureFakeBackend{fakeBackend: newFakeBackend()}
		rs, _ := NewRunnerServer("tok-ensure", "test", fb)
		srv := httptest.NewServer(rs.Handler())
		t.Cleanup(srv.Close)
		c := NewClient(srv.URL, "wrong-token")

		_, err := c.Ensure(context.Background(), "42", EnsureRequest{})
		if !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("unauthenticated ensure err = %v, want ErrUnauthorized", err)
		}
		if fb.ensures != 0 {
			t.Fatalf("backend ensures = %d, want 0", fb.ensures)
		}
	})
}

// TestRunnerEnsureWithoutBackendSupport: a backend without the ensure
// capability (the fakeBackend, the Kubernetes backend, an older build)
// answers 501 — the panel reads it as an unavailable runner and fails the
// cold-start dial closed.
func TestRunnerEnsureWithoutBackendSupport(t *testing.T) {
	rs, err := NewRunnerServer("tok-ensure2", "test", newFakeBackend())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	t.Cleanup(srv.Close)
	c := NewClient(srv.URL, "tok-ensure2")

	resp, err := c.Ensure(context.Background(), "42", EnsureRequest{})
	if err == nil {
		t.Fatalf("ensure without backend support must fail, got resp %+v", resp)
	}
	if !errors.Is(err, ErrRunnerUnavailable) || !strings.Contains(err.Error(), "cannot provision") {
		t.Fatalf("err = %v, want the 501 capability refusal", err)
	}
}

// TestValidateEnsureRequestRules spot-checks the validation directly.
func TestValidateEnsureRequestRules(t *testing.T) {
	ca, _ := testCert(t, true)
	req := EnsureRequest{
		ScopeDomains: []string{"allowed.example"},
		ScopeCIDRs:   []string{"127.0.0.1/32"},
		DenyRules:    []DenyRule{{Kind: "exact_domain", Pattern: "blocked.example"}},
		Capture:      &ExecCapture{CACertPEM: ca, Token: "token-1"},
	}
	if err := ValidateEnsureRequest(&req); err != nil {
		t.Fatalf("valid ensure request rejected: %v", err)
	}
	if req.ScopeDomains[0] != "allowed.example" {
		t.Fatalf("scope domains were not canonicalized in place: %v", req.ScopeDomains)
	}
	for name, bad := range map[string]EnsureRequest{
		"manifest digest without bytes": {ScopeManifestSHA256: strings.Repeat("a", 64)},
		"short digest":                  {ScopeManifestBytes: []byte("x"), ScopeManifestSHA256: "abc"},
		"oversized manifest":            {ScopeManifestBytes: make([]byte, MaxScopeManifestBytes+1), ScopeManifestSHA256: strings.Repeat("a", 64)},
		"capture without token":         {Capture: &ExecCapture{CACertPEM: ca}},
		"leaf certificate as CA":        {},
	} {
		if name == "leaf certificate as CA" {
			leaf, _ := testCert(t, false)
			bad.Capture = &ExecCapture{CACertPEM: leaf, Token: "token-1"}
		}
		if err := ValidateEnsureRequest(&bad); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s: err = %v, want ErrBadRequest", name, err)
		}
	}
	// The exec request validation still refuses a missing argv (ensure has
	// none by design — the two validators are independent).
	if err := ValidateExecRequest(&ExecRequest{}); !errors.Is(err, ErrBadRequest) {
		t.Errorf("empty exec argv err = %v, want ErrBadRequest", err)
	}
}
