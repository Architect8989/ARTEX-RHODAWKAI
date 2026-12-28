package server

// sharedbrowser_pep_test.go — S5 regression: the opt-in panel-hosted shared
// browser MCP is refused outright while PEP mode is active, whatever the
// target gate, browser proxy or environment would otherwise allow, because a
// panel-hosted Chromium has no PEP-contained egress path.

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Rhodawk-AI/platform/db"
	"github.com/Rhodawk-AI/platform/intercept"
	"github.com/Rhodawk-AI/platform/sandbox"
)

func TestSharedBrowserBlockedInPEPMode(t *testing.T) {
	t.Cleanup(func() { sandbox.SetPEPModeEnabled(false) })

	// Every would-be-allowed shape of the pre-PEP gate, with the gate ON and
	// an explicit browser proxy configured (the two allowances) plus the env
	// fallback.
	on := true
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{
		TaskID:  "9",
		Enabled: func() bool { return on },
	})
	browserRow := &db.MCPServer{ID: 1, Name: "sharedbrowser", Transport: "stdio",
		Args: json.RawMessage(`["--proxy-server","http://127.0.0.1:3128"]`)}
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:3128")
	t.Cleanup(func() { t.Setenv("HTTP_PROXY", "") })

	sandbox.SetPEPModeEnabled(false)
	if !sharedBrowserAllowedInSandbox(ctx, browserRow) {
		t.Fatal("pre-PEP behavior lost: gate on + explicit proxy must allow the shared browser")
	}
	if !sharedBrowserAllowedInSandbox(ctx, nil) {
		t.Fatal("pre-PEP behavior lost: env proxy must allow the shared browser")
	}

	sandbox.SetPEPModeEnabled(true)
	if sharedBrowserAllowedInSandbox(ctx, browserRow) {
		t.Fatal("S5: the shared browser must be blocked while PEP mode is active (explicit proxy shape)")
	}
	if sharedBrowserAllowedInSandbox(ctx, nil) {
		t.Fatal("S5: the shared browser must be blocked while PEP mode is active (env proxy shape)")
	}

	sandbox.SetPEPModeEnabled(false)
	if !sharedBrowserAllowedInSandbox(ctx, browserRow) {
		t.Fatal("turning PEP mode off must restore the pre-PEP allowance")
	}
}
