package sandbox

// pep_panel_test.go — regression tests for the panel-side PEP state (L1/P18-1):
// the PEP-chaining endpoint registry and the PEP-mode flag the panel dialers
// read, plus the exec/health fields that carry them across the runner API.

import (
	"encoding/json"
	"net"
	"strconv"
	"testing"
)

func TestPanelPEPProxyRegistry(t *testing.T) {
	t.Cleanup(func() { RecordPanelPEPProxy("9", "", ""); RecordPanelPEPProxy("retest-3", "", "") })

	RecordPanelPEPProxy("9", "http://artex-egress-9:3128", "")
	if got := PanelPEPProxyURL("9"); got != "http://artex-egress-9:3128" {
		t.Fatalf("PanelPEPProxyURL(9) = %q", got)
	}
	// Retest sandboxes run agent tools under the same containment: their
	// runner identity (retest-<conversation>) binds endpoints too.
	RecordPanelPEPProxy("retest-3", "http://artex-egress-retest-3:3128", "")
	if got := PanelPEPProxyURL("retest-3"); got != "http://artex-egress-retest-3:3128" {
		t.Fatalf("PanelPEPProxyURL(retest-3) = %q", got)
	}
	// An empty URL clears the binding: a runner that stopped provisioning the
	// PEP must fail the dialers closed again, not keep a stale endpoint.
	RecordPanelPEPProxy("retest-3", "", "")
	if got := PanelPEPProxyURL("retest-3"); got != "" {
		t.Fatalf("an empty report must clear the binding, got %q", got)
	}
	// Invalid task IDs are never recorded (tool input cannot plant bindings).
	RecordPanelPEPProxy("../evil", "http://artex-egress-666:3128", "")
	RecordPanelPEPProxy("", "http://artex-egress-666:3128", "")
	if got := PanelPEPProxyURL("../evil"); got != "" || PanelPEPProxyURL("") != "" {
		t.Fatalf("invalid task IDs must not bind endpoints: %q / %q", PanelPEPProxyURL("../evil"), PanelPEPProxyURL(""))
	}
}

func TestPEPModeEnabledFlag(t *testing.T) {
	t.Cleanup(func() { SetPEPModeEnabled(false) })
	SetPEPModeEnabled(true)
	if !PEPModeEnabled() {
		t.Fatal("PEPModeEnabled() = false after SetPEPModeEnabled(true)")
	}
	SetPEPModeEnabled(false)
	if PEPModeEnabled() {
		t.Fatal("PEPModeEnabled() = true after SetPEPModeEnabled(false)")
	}
}

func TestPEPPanelProxyURLShape(t *testing.T) {
	got := PEPPanelProxyURL("9")
	host, port, ok := ParseHTTPProxyHostPort(got)
	if !ok || host != ProxyName("9") || port != DefaultPanelDialPort {
		t.Fatalf("PEPPanelProxyURL(9) = %q, want http://%s:%d", got, ProxyName("9"), DefaultPanelDialPort)
	}
	// The panel endpoint is the authenticated panel-dial leg (:3130), NEVER
	// the capture chain entry (:3128) — a :3128 dial would bounce panel-side
	// WebFetch traffic back into the panel's own recording proxy — and never
	// the :3129 direct leg the recording proxy itself calls back into. The
	// :3130 CONNECT authenticates with the per-task panel-dial token (the
	// upstream v0.7.3 panel-dial channel) and chains into
	// artex-pep-<task>:8080.
	if port == DefaultProxyPort || port == DefaultCaptureDirectPort {
		t.Fatalf("PEPPanelProxyURL(9) must not name the :3128 capture entry or :3129 direct leg")
	}
	if _, _, err := net.SplitHostPort(net.JoinHostPort(host, strconv.Itoa(port))); err != nil {
		t.Fatalf("endpoint host:port does not parse: %v", err)
	}
}

func TestExecResponsePEPFieldsRoundTrip(t *testing.T) {
	in := ExecResponse{
		ExitCode:    0,
		PEPEnabled:  true,
		PEPProxyURL: "http://artex-egress-9:3128",
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out ExecResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if !out.PEPEnabled || out.PEPProxyURL != in.PEPProxyURL {
		t.Fatalf("round trip lost the PEP fields: %+v", out)
	}
	var health map[string]any
	if err := json.Unmarshal(raw, &health); err != nil {
		t.Fatal(err)
	}
	if health["pep_enabled"] != true || health["pep_proxy_url"] != in.PEPProxyURL {
		t.Fatalf("wire names changed: %v", health)
	}
	// An older runner without the fields decodes unchanged.
	var plain ExecResponse
	if err := json.Unmarshal([]byte(`{"exit_code":0}`), &plain); err != nil {
		t.Fatal(err)
	}
	if plain.PEPEnabled || plain.PEPProxyURL != "" {
		t.Fatalf("zero-value decoding must keep PEP mode off: %+v", plain)
	}
}
