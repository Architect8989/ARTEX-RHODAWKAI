package agent

// pep_dial.go — panel-side routing of tool egress through the task's PEP
// chain (L1, P18-1).
//
// In PEP mode the runner provisions artex-pep-<task> and reports a
// panel-reachable PEP-chaining HTTP proxy endpoint per task
// (sandbox.PanelPEPProxyURL: the task egress proxy, whose upstream chain is
// exclusively artex-pep-<task>:8080). Every connection a panel-side tool
// dialer opens to a target then goes through that endpoint, so the PEP's
// sealed scope manifest, destructive-verb rules, DNS guard and hash-chained
// audit ledger see the same traffic they see from the worker. While PEP mode
// is enabled and a task has no bound endpoint, the dialers fail closed with
// PEP_REQUIRED_UNAVAILABLE instead of dialing the target directly: an
// uncontained hop is never a fallback.

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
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
// the recording proxy's pinned upstream opener); intercept.WithOwnProxyHop
// marks that one connection as the task's own proxy infrastructure so the
// target gate applies the task's own-proxy exemptions to it and nothing else.
// The CONNECT carries the ORIGINAL host name, so the PEP resolves it through
// its own DNS guard (Plane 2) and enforces the sealed manifest against the
// name an operator sealed — never against a panel-resolved address.
func dialPEPChained(ctx context.Context, baseDial func(ctx context.Context, network, addr string) (net.Conn, error), pepURL, network, host string, port int) (net.Conn, error) {
	pepHost, pepPort, ok := sandbox.ParseHTTPProxyHostPort(pepURL)
	if !ok {
		return nil, fmt.Errorf("%s: the PEP-chaining endpoint %q of the task is invalid, dial refused (no direct egress fallback)", ErrPEPRequiredUnavailable, pepURL)
	}
	pepAddr := net.JoinHostPort(pepHost, strconv.Itoa(pepPort))
	conn, err := baseDial(intercept.WithOwnProxyHop(ctx), network, pepAddr)
	if err != nil {
		return nil, fmt.Errorf("%s: the PEP-chaining endpoint %s of the task is unreachable, no direct egress fallback: %w", ErrPEPRequiredUnavailable, pepAddr, err)
	}
	tunneled, err := pepConnectThrough(conn, host, port)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ErrPEPRequiredUnavailable, err)
	}
	return tunneled, nil
}

// pepConnectThrough turns an open connection to the PEP-chaining endpoint into
// a tunnel to host:port with one HTTP CONNECT request, and returns a conn
// whose reads resume after the response head (a reader that buffered past the
// head keeps every tunnel byte).
func pepConnectThrough(conn net.Conn, host string, port int) (net.Conn, error) {
	target := net.JoinHostPort(host, strconv.Itoa(port))
	_ = conn.SetDeadline(time.Now().Add(pepConnectTimeout))
	head := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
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

// pepDialRouting is the shared PEP containment decision of the panel-side
// dialers (sandboxScopeDialContextDynamic for WebFetch/cve_lookup/custom http
// tools, wirePolicyDial for the wire tools): it returns a tunneled conn when
// the task carries a PEP-chaining endpoint, a fail-closed error when PEP mode
// is active without one, and handled=false when PEP mode is off (the dialer
// proceeds exactly as before).
func pepDialRouting(ctx context.Context, taskID string) (pepURL string, ok bool, err error) {
	pepURL = sandbox.PanelPEPProxyURL(taskID)
	if pepURL != "" {
		return pepURL, true, nil
	}
	if sandbox.PEPModeEnabled() {
		return "", true, fmt.Errorf("%s: the task has no bound PEP-chaining endpoint, dial refused (no direct egress fallback)", ErrPEPRequiredUnavailable)
	}
	return "", false, nil
}
