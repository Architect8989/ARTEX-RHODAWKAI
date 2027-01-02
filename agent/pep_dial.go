package agent

// pep_dial.go — panel-side routing of tool egress through the task's PEP
// chain (L1, P18-1) and its cold-start provisioning (Ensure).
//
// In PEP mode the runner provisions artex-pep-<task> and reports a
// panel-reachable PEP-chaining HTTP proxy endpoint per task
// (sandbox.PanelPEPProxyURL: the task egress proxy's authenticated
// panel-dial leg :3130, whose upstream chain is exclusively
// artex-pep-<task>:8080). Every
// connection a panel-side tool dialer opens to a target then goes through
// that endpoint, so the PEP's sealed scope manifest, destructive-verb rules,
// DNS guard and hash-chained audit ledger see the same traffic they see from
// the worker. While PEP mode is enabled and a task has no bound endpoint,
// the dialers first try to PROVISION one lazily (ensurePEPEndpoint: the
// runner starts the task sandbox without running any command, so a task
// whose first tool call is WebFetch or RawHTTP works exactly like one whose
// first call was Bash); any provisioning failure — no runner, no runner
// support, no valid scope, a failed or endpoint-less ensure — fails closed
// with PEP_REQUIRED_UNAVAILABLE instead of dialing the target directly: an
// uncontained hop is never a fallback.

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/Rhodawk-AI/platform/intercept"
	"github.com/Rhodawk-AI/platform/sandbox"
)

// ErrPEPRequiredUnavailable is the fail-closed marker every panel-side PEP
// dial error carries: PEP mode is active for the task, and the connection
// cannot be made through the PEP chain, so it is not made at all.
const ErrPEPRequiredUnavailable = "PEP_REQUIRED_UNAVAILABLE"

// pepConnectTimeout bounds the CONNECT handshake with the PEP-chaining
// endpoint (dial + response head). Mirrors the upstream proxy budget the
// egress proxy gives its own PEP hop (sandbox/upstream.go, 12s) with headroom.
const pepConnectTimeout = 15 * time.Second

// dialPEPChained opens host:port through the task's PEP-chaining HTTP proxy
// endpoint. baseDial opens the endpoint itself (the checked sandbox dialer or
// the recording proxy's pinned upstream opener; nil falls back to the plain
// net dialer); intercept.WithOwnProxyHop marks that one connection as the
// task's own proxy infrastructure so the target gate applies the task's
// own-proxy exemptions to it and nothing else. token is the per-task
// panel-dial secret the runner bound with the endpoint: the CONNECT
// authenticates with it exactly like the egress-dial panel channel (Basic
// auth "panel:<token>", plus the sanitized tool tag), so the upstream v0.7.3
// token-authenticated panel-dial listener accepts the tunnel. The CONNECT
// carries the ORIGINAL host name, so the PEP resolves it through its own DNS
// guard (Plane 2) and enforces the sealed manifest against the name an
// operator sealed — never against a panel-resolved address.
func dialPEPChained(ctx context.Context, baseDial func(ctx context.Context, network, addr string) (net.Conn, error), pepURL, token, tool, network, host string, port int) (net.Conn, error) {
	pepHost, pepPort, ok := sandbox.ParseHTTPProxyHostPort(pepURL)
	if !ok {
		return nil, fmt.Errorf("%s: the PEP-chaining endpoint %q of the task is invalid, dial refused (no direct egress fallback)", ErrPEPRequiredUnavailable, pepURL)
	}
	if !sandbox.IsValidPanelDialToken(token) {
		// The merged proxy's panel-dial leg refuses unauthenticated CONNECTs:
		// a bound endpoint without a valid token cannot carry the tunnel, so
		// this dial fails closed instead of falling back to a direct dial.
		return nil, fmt.Errorf("%s: the runner bound no panel-dial token for the PEP-chaining endpoint of the task, dial refused (no direct egress fallback)", ErrPEPRequiredUnavailable)
	}
	pepAddr := net.JoinHostPort(pepHost, strconv.Itoa(pepPort))
	if baseDial == nil {
		var d net.Dialer
		baseDial = d.DialContext
	}
	conn, err := baseDial(intercept.WithOwnProxyHop(ctx), network, pepAddr)
	if err != nil {
		return nil, fmt.Errorf("%s: the PEP-chaining endpoint %s of the task is unreachable, no direct egress fallback: %w", ErrPEPRequiredUnavailable, pepAddr, err)
	}
	tunneled, err := pepConnectThrough(conn, token, tool, host, port)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ErrPEPRequiredUnavailable, err)
	}
	return tunneled, nil
}

// pepConnectThrough turns an open connection to the PEP-chaining endpoint into
// a tunnel to host:port with one authenticated HTTP CONNECT request, and
// returns a conn whose reads resume after the response head (a reader that
// buffered past the head keeps every tunnel byte).
func pepConnectThrough(conn net.Conn, token, tool, host string, port int) (net.Conn, error) {
	target := net.JoinHostPort(host, strconv.Itoa(port))
	_ = conn.SetDeadline(time.Now().Add(pepConnectTimeout))
	head := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if sandbox.IsValidPanelDialToken(token) {
		auth := base64.StdEncoding.EncodeToString([]byte(sandbox.PanelDialUser + ":" + token))
		head += "Proxy-Authorization: Basic " + auth + "\r\n"
		head += sandbox.PanelDialToolHeader + ": " + sandbox.SanitizePanelDialTool(tool) + "\r\n"
	}
	head += "\r\n"
	if _, err := io.WriteString(conn, head); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("PEP CONNECT %s: %w", target, err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("PEP CONNECT %s: reading the proxy answer: %w", target, err)
	}
	defer func() {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
	}()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("PEP refused CONNECT %s: %s (the PEP's sealed scope manifest is authoritative)", target, resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	var reader io.Reader = conn
	if br.Buffered() > 0 {
		// The response head reader pulled tunnel bytes in: never drop them.
		reader = io.MultiReader(br, conn)
	}
	return &pepTunnelConn{Conn: conn, reader: reader}, nil
}

// pepTunnelConn resumes reading the CONNECT tunnel after the response head.
type pepTunnelConn struct {
	net.Conn
	reader io.Reader
}

func (c *pepTunnelConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

// EnsureProvisioner is the optional runner capability the cold-start path
// needs: provisioning a task sandbox without running a command (the
// production *sandbox.Client implements it; runner fakes in tests need not).
// The assertion is deliberate: a runner client that cannot provision simply
// leaves the dialers fail-closed — the opposite of a bypass.
type EnsureProvisioner interface {
	Ensure(ctx context.Context, taskID string, req sandbox.EnsureRequest) (sandbox.ExecResponse, error)
}

// ensurePEPTimeout bounds one lazy cold-start provisioning call. It covers
// the PEP's worst-case 3-plane healthcheck (sandbox.PEPTLSHealthTimeout,
// 90s) plus proxy/worker start headroom; a dial that outlives it fails
// closed and the next dial retries.
const ensurePEPTimeout = 150 * time.Second

// pepEnsureContext bounds one lazy cold-start provisioning call by
// ensurePEPTimeout WITHOUT inheriting a shorter caller deadline: a child
// context can never extend its parent's deadline, and the panel-side dialers
// arrive on contexts that carry per-probe budgets far below it — target
// health probes (3s, server/target_health_probe.go), target fingerprinting
// (4s, server/target_fingerprint.go), cve_lookup (5s, agent/cve_lookup.go) —
// so cold start used to abort after ~3-5s ("health wait interrupted after
// 2.5s..5.4s, caller context canceled") before even a 1s-interval PEP
// healthcheck could converge once. The caller's DEADLINE is dropped, its
// CANCELLATION is kept (a watcher goroutine re-arms it on the detached
// context, keyed on context.Cause): a stopped or cancelled task still aborts
// provisioning, so ensure never leaks or hangs past shutdown. A caller
// deadline that already allows the full budget is kept as-is.
func pepEnsureContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) >= ensurePEPTimeout {
		return context.WithTimeout(ctx, ensurePEPTimeout)
	}
	detached, cancel := context.WithCancel(context.WithoutCancel(ctx))
	if ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				// Re-arm CANCELLATION, decided on the CAUSE, not the bare
				// Done: only a DEADLINE firing is ignored — that is exactly
				// the short per-probe budget this drop exists to ignore, and
				// unlike it, any genuine cancellation (plain cancel, a
				// WithCancelCause reason, shutdown) means the task context
				// this source represents is gone. ensurePEPEndpoint already
				// selects a task-lifetime context as the source, so a probe's
				// http.Client{Timeout} timer — which cancels only the
				// per-request dial context with plain Canceled — never gets
				// here. A Done channel fires once: after it, the parent has
				// no later cancellation left to propagate.
				if !errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
					cancel()
				}
			case <-detached.Done():
			}
		}()
	}
	ectx, ecancel := context.WithTimeout(detached, ensurePEPTimeout)
	// The returned cancel releases BOTH timeouts, so the watcher goroutine
	// always exits: either the caller's cancellation fires it (cancel() →
	// detached.Done()) or the ensure completes and the caller defers cancel.
	return ectx, func() {
		ecancel()
		cancel()
	}
}

// ensurePEPEndpoint provisions the task's sandbox when a panel-side dialer
// needs the PEP chain and no endpoint is bound yet (no Bash command has run,
// so no exec response has reported one). The ensure request carries the
// task's CURRENT scope binding read from the run context — the same scope
// lists, deny rules and sealed manifest bytes an exec would carry — so the
// provisioned egress policy cannot differ from the one the panel's own gate
// enforces. Every failure is fail-closed: a missing executor, a runner
// client without the ensure capability, unreadable scope, a failed call, or
// a response without an endpoint all return PEP_REQUIRED_UNAVAILABLE and
// never a URL to dial directly. On success the endpoint is recorded exactly
// like an exec response's (RecordPanelPEPProxy), so the next dial — and the
// target gate's own-proxy exemptions — see it immediately.
func ensurePEPEndpoint(ctx context.Context, taskID string) (string, string, error) {
	ex := activeSandboxExecutor.Load()
	if ex == nil || ex.Mode != sandbox.ModeRequired || ex.Runner == nil {
		return "", "", fmt.Errorf("%s: no sandbox executor in required mode with a runner client, cannot provision the task PEP (no direct egress fallback)", ErrPEPRequiredUnavailable)
	}
	prov, ok := ex.Runner.(EnsureProvisioner)
	if !ok {
		return "", "", fmt.Errorf("%s: the runner client cannot provision a sandbox without a command (no direct egress fallback)", ErrPEPRequiredUnavailable)
	}
	info, ok := SandboxRunInfoFromContext(ctx)
	if !ok || info.TaskID == "" {
		return "", "", fmt.Errorf("%s: no task sandbox run info in context, cannot provision the task PEP (no direct egress fallback)", ErrPEPRequiredUnavailable)
	}
	// Refresh the scope the same way an exec would: an operator approval
	// or revocation mid-task applies to the provisioned policy at once,
	// and an unreadable policy is never replaced by a stale one.
	info, err := CurrentSandboxRunInfo(ctx)
	if err != nil {
		return "", "", fmt.Errorf("%s: cannot read the task scope to provision the PEP: %v (no direct egress fallback)", ErrPEPRequiredUnavailable, err)
	}
	// Provisioning cancels on the TASK-LIFETIME context, never on the dial
	// context alone: net/http's client timer (http.Client{Timeout}) cancels
	// only the per-request dial context — with context.Canceled and no
	// deadline — which is one probe giving up, not the task stopping. The
	// task-lifetime context (recorded by inheritSandboxRunInfo on every dial
	// context derived from a session) survives it; when no lifecycle context
	// was recorded, the dial context itself remains the cancellation source.
	// Live-verified failure this replaced: a 3-5s Client.Timeout probe killed
	// every cold start ("health wait interrupted after 2.6s..5.3s, caller
	// context canceled") even though the task was alive.
	cancelSrc := ctx
	if lifecycle, ok := SandboxLifecycleContextFrom(ctx); ok {
		cancelSrc = lifecycle
	}
	if err := cancelSrc.Err(); err != nil {
		return "", "", fmt.Errorf("%s: the task context is already done (%v), cannot provision the task PEP (no direct egress fallback)", ErrPEPRequiredUnavailable, err)
	}
	// Provisioning is bounded by ensurePEPTimeout, not by a short per-probe
	// deadline any of the contexts may carry (pepEnsureContext detaches it);
	// task-level cancellation still propagates.
	ectx, cancel := pepEnsureContext(cancelSrc)
	defer cancel()
	req := sandbox.EnsureRequest{
		ScopeDomains:        info.ScopeDomains,
		ScopeCIDRs:          info.ScopeCIDRs,
		DenyRules:           info.DenyRules,
		ScopeManifestBytes:  info.ScopeManifestBytes,
		ScopeManifestSHA256: info.ScopeManifestSHA256,
		Capture:             ex.CaptureState(),
	}
	resp, err := prov.Ensure(ectx, taskID, req)
	if err != nil {
		return "", "", fmt.Errorf("%s: provisioning the task PEP chain failed: %v (no direct egress fallback)", ErrPEPRequiredUnavailable, err)
	}
	if resp.PEPEnabled {
		sandbox.SetPEPModeEnabled(true)
	}
	// Never weaken the gate: the panel believed PEP mode was active when
	// it started the ensure, and a response without an endpoint (an older
	// runner image, a runner that stopped provisioning the PEP) is not a
	// reason to dial anything directly.
	if resp.PEPProxyURL == "" {
		return "", "", fmt.Errorf("%s: the runner provisioned no PEP-chaining endpoint (no direct egress fallback)", ErrPEPRequiredUnavailable)
	}
	sandbox.RecordPanelPEPProxy(taskID, resp.PEPProxyURL, resp.PEPProxyToken)
	return resp.PEPProxyURL, resp.PEPProxyToken, nil
}

// pepDialRouting is the shared PEP containment decision of the panel-side
// dialers (sandboxScopeDialContextDynamic for WebFetch/cve_lookup/custom http
// tools, wirePolicyDial for the wire tools): it returns the task's
// PEP-chaining endpoint with its panel-dial token — bound, or lazily
// provisioned through the runner's ensure path on the first panel-side dial
// of a task that has executed no command yet — a fail-closed error when PEP
// mode is active and no endpoint can be bound, and handled=false when PEP
// mode is off (the dialer proceeds exactly as before).
func pepDialRouting(ctx context.Context, taskID string) (pepURL, token string, ok bool, err error) {
	pepURL = sandbox.PanelPEPProxyURL(taskID)
	if pepURL != "" {
		return pepURL, sandbox.PanelPEPProxyToken(taskID), true, nil
	}
	if sandbox.PEPModeEnabled() {
		// Cold start: provision the sandbox now (the runner starts the
		// task's PEP + egress proxy + worker without running a command)
		// and use the endpoint it reports. Every ensure failure is
		// fail-closed — provisioning trouble never widens into a
		// direct dial.
		pepURL, token, ferr := ensurePEPEndpointShared(ctx, taskID)
		if ferr != nil {
			return "", "", true, ferr
		}
		return pepURL, token, true, nil
	}
	return "", "", false, nil
}

// pepEnsureCall is one in-flight cold-start provisioning of a task. Every
// panel-side dialer of the same task shares it: N probes firing at cold start
// (health-probe loops, fingerprinting, cve_lookup) would otherwise each open
// their own runner ensure and race the same task's container lifecycle. A
// waiter that gives up — its own probe budget, its own dial context — fails
// closed at once without disturbing the leader, whose provisioning is bound
// by the leader's task-lifetime context, not by any waiter.
type pepEnsureCall struct {
	done  chan struct{}
	url   string
	token string
	err   error
}

var (
	pepEnsureMu    sync.Mutex
	pepEnsureInFly = map[string]*pepEnsureCall{}
)

// ensurePEPEndpointShared runs ensurePEPEndpoint at most once per task at a
// time. The leader runs it inline (no extra goroutine); its result — bound
// endpoint or fail-closed error — is shared with concurrent dialers of the
// same task. The map entry is removed the moment the call completes, so a
// failed ensure is retried by the next dial rather than memoized.
func ensurePEPEndpointShared(ctx context.Context, taskID string) (string, string, error) {
	pepEnsureMu.Lock()
	call, flying := pepEnsureInFly[taskID]
	if !flying {
		call = &pepEnsureCall{done: make(chan struct{})}
		pepEnsureInFly[taskID] = call
	}
	pepEnsureMu.Unlock()
	if flying {
		select {
		case <-call.done:
			return call.url, call.token, call.err
		case <-ctx.Done():
			// This dialer gave up (probe budget, client timer): fail closed
			// now. The leader keeps provisioning on the task's lifetime
			// context and binds the endpoint for the next dial.
			return "", "", fmt.Errorf("%s: cold-start provisioning of task %s is still in flight and this dial gave up waiting (no direct egress fallback)", ErrPEPRequiredUnavailable, taskID)
		}
	}
	url, token, err := ensurePEPEndpoint(ctx, taskID)
	pepEnsureMu.Lock()
	delete(pepEnsureInFly, taskID)
	pepEnsureMu.Unlock()
	call.url, call.token, call.err = url, token, err
	close(call.done)
	return url, token, err
}
