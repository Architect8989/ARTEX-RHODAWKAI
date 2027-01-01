package sandbox

// pep_panel.go — panel-side state for per-task PEP containment (L1/P18-1/S5).
//
// In PEP mode (ARTEX_PEP_IMAGE set on the runner) every task egress hop is
// enforced by the task's 3-plane PEP (artex-pep-<task>): Plane 1 HTTP/CONNECT
// against the sealed scope manifest, Plane 2 scoped DNS, Plane 3 SOCKS5, and
// one SHA-256 audit chain for all three. The WORKER is contained by the
// runner's container wiring. The PANEL's own tool traffic (WebFetch, the wire
// tools, cve_lookup, custom http tools) must traverse the same enforcement
// chain instead of dialing targets directly, or a panel-side tool could reach
// a host the PEP would refuse.
//
// Two pieces of state drive the panel-side dialers:
//
//   - PEP mode enabled: the runner provisions the PEP for every task. The
//     panel learns it from the runner health (HealthResponse.PEPEnabled) and
//     from exec responses (ExecResponse.PEPEnabled). While PEP mode is enabled
//     and a task has no bound PEP-chaining endpoint, panel-side tool egress
//     FAILS CLOSED (PEP_REQUIRED_UNAVAILABLE) — never a direct dial.
//   - the per-task PEP-chaining endpoint: the HTTP proxy URL the panel dials
//     so its traffic is enforced and audited by the task's PEP. In the Docker
//     topology the runner reports PEPPanelProxyURL(taskID): the task's egress
//     proxy, the one panel-reachable hop (capture-net) whose upstream chain is
//     exclusively artex-pep-<task>:8080. The endpoint is learned per exec
//     response (ExecResponse.PEPProxyURL) exactly like the proxy hosts, so a
//     proxy recreation is picked up by the next command.
//
// The registry is written only from runner responses and the run info the
// server attaches to a run — never from tool input. PanelPEPProxyURL is read
// at every dial, so a mid-run binding applies to the next call without a
// rebuild.

import (
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// ParseHTTPProxyHostPort parses an http://host:port proxy URL into its host
// and numeric port (ok=false for anything else: another scheme, missing
// host or port, credentials, garbage). The PEP-chaining endpoint the runner
// reports is credential-free infrastructure; anything that does not parse is
// treated as no endpoint (fail closed).
func ParseHTTPProxyHostPort(raw string) (host string, port int, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, false
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "http") || u.User != nil ||
		u.Hostname() == "" || u.Port() == "" {
		return "", 0, false
	}
	port, err = strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false
	}
	return u.Hostname(), port, true
}

// pepModeEnabled reports that the runner provisions the per-task PEP. Set
// from the runner health and exec responses; a test may pin it.
var pepModeEnabled atomic.Bool

// SetPEPModeEnabled records whether the runner provisions the per-task 3-plane
// PEP. The server calls it with the runner health value at task start; exec
// responses confirm it. Passing true never weakens anything: it only arms the
// panel-side fail-closed gate.
func SetPEPModeEnabled(on bool) { pepModeEnabled.Store(on) }

// PEPModeEnabled reports whether the runner provisions the per-task PEP.
func PEPModeEnabled() bool { return pepModeEnabled.Load() }

var (
	panelPEPProxyMu sync.RWMutex
	// panelPEPProxies maps a numeric task ID to the PEP-chaining HTTP proxy
	// endpoint the runner last reported for it ("" deletes), and
	// panelPEPTokens to the per-task panel-dial token that authenticates the
	// CONNECT on that endpoint (the upstream v0.7.3 authenticated panel-dial
	// channel: Basic auth "panel:<token>", CVE-2026-162829).
	panelPEPProxies = map[string]string{}
	panelPEPTokens  = map[string]string{}
)

// RecordPanelPEPProxy records the PEP-chaining HTTP proxy endpoint the runner
// reported for a task, with the panel-dial token that authenticates it. An
// empty proxyURL clears the binding: a task whose runner stopped provisioning
// the PEP must fail closed again, not keep a stale endpoint. Only a task ID
// the runner itself would accept is recorded (isValidTaskID: numeric registry
// ids, and retest-<conversation> sandboxes — retests run in the sandbox and
// get the same PEP containment).
func RecordPanelPEPProxy(taskID, proxyURL, token string) {
	if !isValidTaskID(taskID) {
		return
	}
	panelPEPProxyMu.Lock()
	defer panelPEPProxyMu.Unlock()
	if proxyURL == "" {
		delete(panelPEPProxies, taskID)
		delete(panelPEPTokens, taskID)
		return
	}
	panelPEPProxies[taskID] = proxyURL
	panelPEPTokens[taskID] = token
}

// PanelPEPProxyURL returns the PEP-chaining HTTP proxy endpoint recorded for
// a task ("" when none is bound). Read at dial time so a mid-run binding
// applies to the next call.
func PanelPEPProxyURL(taskID string) string {
	if !isValidTaskID(taskID) {
		return ""
	}
	panelPEPProxyMu.RLock()
	defer panelPEPProxyMu.RUnlock()
	return panelPEPProxies[taskID]
}

// PanelPEPProxyToken returns the panel-dial token recorded for a task's
// PEP-chaining endpoint ("" when none is bound). Read at dial time, paired
// with PanelPEPProxyURL.
func PanelPEPProxyToken(taskID string) string {
	if !isValidTaskID(taskID) {
		return ""
	}
	panelPEPProxyMu.RLock()
	defer panelPEPProxyMu.RUnlock()
	return panelPEPTokens[taskID]
}

// isNumericTaskID was removed in favor of isValidTaskID (validate.go): the
// PEP registry records every task ID the runner itself accepts, including the
// retest-<conversation> sandboxes that run agent tools under the same PEP
// containment.
