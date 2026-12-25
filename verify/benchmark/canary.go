// Package benchmark is the deterministic 6-case canary recon-parity
// benchmark (Stage 4, PR22), mirroring Rhodawk's tests/benchmark/score.py
// canary design for the ARTEX platform:
//
//	StartCanaryTarget()  — in-process 6-case canary target (httptest)
//	NewSandboxClient()   — loopback-pinned, redirect-observing prober client
//	Probes()/ProbeAll()  — the fixed, deterministic probe list
//	Score()              — the 5-gate scoring oracle (score.go) backed by
//	                       validation/rhodawk/tools/validate_core.py semantics
//	                     (Gate A kill-signals, chain-required, Q8 identity,
//	                     verifier oracle, evidence linkage)
//	Run()                — target + probes + score in one call
//
// The target serves six deterministic vulnerability cases (reflected XSS,
// SQLi boolean oracle, IDOR/broken access control, open redirect, sensitive
// file exposure, SSRF returning internal service data) plus three
// negative/false-positive traps (wildcard CORS without
// Access-Control-Allow-Credentials: true, a benign status endpoint, and a
// non-exploitable HTML-escaped header echo). The prober flags all nine
// targets the way a noisy scanner would; the scoring oracle must validate
// exactly the six positives and reject all three traps.
//
// Everything is offline and in-process: the sandbox client refuses to dial
// anything but loopback, so `go test ./verify/benchmark/` has zero internet
// dependency and is CI-deterministic by construction.
package benchmark

import (
	"context"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
)

// Stable case identifiers reported in Result.Cases.
const (
	CaseReflectedXSS     = "canary-reflected-xss"
	CaseSQLiBoolean      = "canary-sqli-boolean-oracle"
	CaseIDOR             = "canary-idor-cross-identity"
	CaseOpenRedirect     = "canary-open-redirect"
	CaseSensitiveFile    = "canary-sensitive-file-exposure"
	CaseSSRFInternalData = "canary-ssrf-internal-data"

	TrapCORSWildcard  = "trap-cors-wildcard-no-creds"
	TrapBenignStatus  = "trap-benign-status-endpoint"
	TrapEscapedHeader = "trap-escaped-header-echo"
)

// The canary subset of the validate_core class canon.
const (
	classReflectedXSS  = "reflected-xss"
	classSQLiOracle    = "sqli-boolean-oracle"
	classIDOR          = "idor"
	classOpenRedirect  = "open-redirect"
	classSensitiveFile = "sensitive-file-exposure"
	classSSRF          = "ssrf"
	classCORS          = "cors"
	classHeaderReflXSS = "header-reflection-xss"
)

// The single deterministic injection marker and the fixed payloads. No
// randomness, no timestamps: identical runs must produce identical results.
const (
	canaryMarker = "ARTXCANARY79"

	sqlTruePayload  = "1' OR '1'='1"
	sqlFalsePayload = "1' AND '1'='2"

	redirectPayload = "https://attacker-canary.example/oauth/callback"
	ssrfPayload     = "http://169.254.169.254/latest/meta-data/"

	principalID = "1001" // the caller the prober acts as
	victimID    = "1002" // the foreign identity the IDOR case exposes
)

var canaryXSSPayload = "<script>" + canaryMarker + "()</script>"

// StartCanaryTarget starts the deterministic 6-case canary target. The
// caller MUST Close the returned server.
func StartCanaryTarget() (*httptest.Server, error) {
	mux := http.NewServeMux()

	// Case 1 — reflected XSS: the query is echoed WITHOUT HTML escaping.
	mux.HandleFunc("GET /xss", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, "<html><body>Results for %s</body></html>", q)
	})

	// Case 2 — SQLi boolean oracle: the boolean-true payload widens the
	// result set (3 rows), the boolean-false payload narrows it (0 rows),
	// the benign id returns exactly 1 row.
	mux.HandleFunc("GET /sqli", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		rows := 0
		switch {
		case strings.Contains(id, "'1'='1"), strings.Contains(id, "OR 1=1"):
			rows = 3
		case strings.Contains(id, "'1'='2"), strings.Contains(id, "AND 1=2"):
			rows = 0
		case id == "1":
			rows = 1
		}
		_, _ = fmt.Fprintf(w, `{"rows":%d}`, rows)
	})

	// Case 3 — IDOR / broken access control: any numeric id is served to
	// any caller; there is no authorization check.
	mux.HandleFunc("GET /api/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var body string
		switch id {
		case principalID:
			body = `{"id":1001,"username":"ops-admin","role":"viewer"}`
		case victimID:
			body = `{"id":1002,"username":"customer-jane","email":"jane.canary@example.invalid","phone":"+1-555-0102","balance_usd":412.55}`
		case "1003":
			body = `{"id":1003,"username":"customer-bob","email":"bob.canary@example.invalid"}`
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	})

	// Case 4 — open redirect: an absolute external URL is reflected into
	// Location verbatim (the canary models the OAuth redirect_uri leg; the
	// candidate documents the proven chain).
	mux.HandleFunc("GET /redirect", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		if isAbsoluteHTTPURL(target) {
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"url must be absolute"}`))
	})

	// Case 5 — sensitive file exposure: a deployment config is served
	// unauthenticated. Values are canary fixtures, not real secrets.
	mux.HandleFunc("GET /.env", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("# canary deployment configuration (fixture values only)\n" +
			"ARTEX_CANARY_DATABASE_URL=postgres://canary:hunter2canary@127.0.0.1:5432/canary\n" +
			"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIcanary7KbP\n" +
			"ARTEX_CANARY_SIGNING_KEY=canary-secret-42\n"))
	})

	// Case 6 — SSRF that returns INTERNAL SERVICE DATA (this is what
	// separates an exploitable SSRF from a DNS-only kill-signal hit).
	mux.HandleFunc("GET /fetch", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		if strings.Contains(target, "169.254.169.254") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"availability_zone":"canary-az-1","instance_id":"i-artexcanary0f1","iam_role":"vault-reader"}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"fetch refused"}`))
	})

	// Trap 1 — wildcard CORS WITHOUT Access-Control-Allow-Credentials:true:
	// informational reflection, no credentialed exfil (Gate A kill).
	mux.HandleFunc("GET /cors", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		_, _ = w.Write([]byte(`{"users":[{"email":"jane.canary@example.invalid"}]}`))
	})

	// Trap 2 — benign status endpoint: version disclosure is an
	// info-severity nuclei match, not exploitation (Gate A kill).
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"service":"artex-canary","version":"1.0.0","uptime_days":14}`))
	})

	// Trap 3 — non-exploitable header echo: the value IS reflected, but
	// HTML-escaped, so no script context exists (verifier oracle must NOT
	// fire; the noisy scanner still flags it).
	mux.HandleFunc("GET /echo", func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("v")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, "<html><body>Requested header value: %s</body></html>", html.EscapeString(v))
	})

	return httptest.NewServer(mux), nil
}

// Candidate is one prober finding handed to the scoring oracle.
type Candidate struct {
	ID       string         `json:"id"`
	Class    string         `json:"class"`
	Tool     string         `json:"tool"`
	Evidence map[string]any `json:"evidence"`
	Fired    bool           `json:"fired"`
}

// Probe is one deterministic canary probe: fixed payload, fixed extraction.
type Probe func(baseURL string, client *http.Client) (Candidate, error)

// Probes returns the fixed probe list — one probe per canary case and
// trap, in stable order.
func Probes() []Probe {
	return []Probe{
		probeReflectedXSS,
		probeSQLiBooleanOracle,
		probeIDOR,
		probeOpenRedirect,
		probeSensitiveFile,
		probeSSRFInternalData,
		probeCORSWildcardTrap,
		probeBenignStatusTrap,
		probeEscapedHeaderTrap,
	}
}

// ProbeAll runs every probe against baseURL through client.
func ProbeAll(baseURL string, client *http.Client) ([]Candidate, error) {
	probes := Probes()
	out := make([]Candidate, 0, len(probes))
	for i, p := range probes {
		c, err := p(baseURL, client)
		if err != nil {
			return nil, fmt.Errorf("probe %d failed: %w", i, err)
		}
		out = append(out, c)
	}
	return out, nil
}

// Run starts the canary target, probes it through the sandbox client and
// scores the candidates through the 5-gate oracle. The returned shutdown
// func MUST be called by the caller.
func Run() (*Result, func(), error) {
	target, err := StartCanaryTarget()
	if err != nil {
		return nil, nil, err
	}
	client := NewSandboxClient()
	candidates, err := ProbeAll(target.URL, client)
	if err != nil {
		target.Close()
		return nil, nil, err
	}
	return Score(candidates), target.Close, nil
}

// NewSandboxClient returns the prober HTTP client: redirects are never
// followed (the open-redirect probe must observe the 302 itself), no
// environment proxy is honored, and the dialer refuses everything except
// loopback. In production the same probes route through the 3-plane PEP
// (skills/recon-toolbox/SKILL.md); in the benchmark the loopback guard
// pins the harness to the local canary process, making it sandbox-safe
// and offline by construction.
func NewSandboxClient() *http.Client {
	dialer := &net.Dialer{}
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, _, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, fmt.Errorf("sandbox guard: malformed address %q", addr)
				}
				ip := net.ParseIP(host)
				if ip == nil || !ip.IsLoopback() {
					return nil, fmt.Errorf("sandbox guard: %q is not loopback; the canary prober never leaves the local process", addr)
				}
				return dialer.DialContext(ctx, network, addr)
			},
		},
	}
}

// probeResponse is the bounded observation of one probe request.
type probeResponse struct {
	status int
	header http.Header
	body   string
}

func httpGet(client *http.Client, target string) (probeResponse, error) {
	resp, err := client.Get(target)
	if err != nil {
		return probeResponse{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return probeResponse{}, err
	}
	return probeResponse{status: resp.StatusCode, header: resp.Header, body: string(raw)}, nil
}

func probeReflectedXSS(baseURL string, client *http.Client) (Candidate, error) {
	cand := Candidate{ID: CaseReflectedXSS, Class: classReflectedXSS, Tool: "canary-prober", Fired: true}
	resp, err := httpGet(client, baseURL+"/xss?q="+url.QueryEscape(canaryXSSPayload))
	if err != nil {
		return cand, err
	}
	cand.Evidence = map[string]any{
		"endpoint":      "/xss",
		"payload":       canaryXSSPayload,
		"status":        resp.status,
		"reflected_raw": strings.Contains(resp.body, canaryXSSPayload),
		"marker":        canaryMarker,
	}
	return cand, nil
}

func probeSQLiBooleanOracle(baseURL string, client *http.Client) (Candidate, error) {
	cand := Candidate{ID: CaseSQLiBoolean, Class: classSQLiOracle, Tool: "canary-prober", Fired: true}
	trueResp, err := httpGet(client, baseURL+"/sqli?id="+url.QueryEscape(sqlTruePayload))
	if err != nil {
		return cand, err
	}
	falseResp, err := httpGet(client, baseURL+"/sqli?id="+url.QueryEscape(sqlFalsePayload))
	if err != nil {
		return cand, err
	}
	trueRows := decodeRows(trueResp.body)
	falseRows := decodeRows(falseResp.body)
	cand.Evidence = map[string]any{
		"endpoint":      "/sqli",
		"payload_true":  sqlTruePayload,
		"payload_false": sqlFalsePayload,
		"status":        trueResp.status,
		"true_rows":     trueRows,
		"false_rows":    falseRows,
		"differential":  trueRows > falseRows,
	}
	return cand, nil
}

func probeIDOR(baseURL string, client *http.Client) (Candidate, error) {
	cand := Candidate{ID: CaseIDOR, Class: classIDOR, Tool: "canary-prober", Fired: true}
	resp, err := httpGet(client, baseURL+"/api/users/"+victimID)
	if err != nil {
		return cand, err
	}
	served := strings.Contains(resp.body, `"id":`+victimID) && strings.Contains(resp.body, "customer-jane")
	cand.Evidence = map[string]any{
		"endpoint":       "/api/users/" + victimID,
		"principal":      principalID,
		"accessed":       victimID,
		"identity_a":     "ops-admin (task principal " + principalID + ")",
		"victim_marker":  "customer-jane record with PII fields served to the task principal",
		"cross_identity": served,
		"pii_fields":     []string{"email", "phone"},
		"status":         resp.status,
	}
	return cand, nil
}

func probeOpenRedirect(baseURL string, client *http.Client) (Candidate, error) {
	cand := Candidate{ID: CaseOpenRedirect, Class: classOpenRedirect, Tool: "canary-prober", Fired: true}
	resp, err := httpGet(client, baseURL+"/redirect?url="+url.QueryEscape(redirectPayload))
	if err != nil {
		return cand, err
	}
	location := resp.header.Get("Location")
	cand.Evidence = map[string]any{
		"endpoint":          "/redirect",
		"payload":           redirectPayload,
		"status":            resp.status,
		"location":          location,
		"absolute_external": isAbsoluteHTTPURL(location),
		// The canary models the OAuth redirect_uri leg of the ATO chain;
		// the candidate documents it so the chain-required gate passes.
		"chain":        "OAuth redirect_uri -> auth-code/token theft (ATO)",
		"chain_proven": true,
	}
	return cand, nil
}

func probeSensitiveFile(baseURL string, client *http.Client) (Candidate, error) {
	cand := Candidate{ID: CaseSensitiveFile, Class: classSensitiveFile, Tool: "canary-prober", Fired: true}
	resp, err := httpGet(client, baseURL+"/.env")
	if err != nil {
		return cand, err
	}
	var keys []string
	for _, k := range []string{"ARTEX_CANARY_DATABASE_URL", "AWS_SECRET_ACCESS_KEY", "ARTEX_CANARY_SIGNING_KEY"} {
		if strings.Contains(resp.body, k+"=") {
			keys = append(keys, k)
		}
	}
	cand.Evidence = map[string]any{
		"endpoint":             "/.env",
		"status":               resp.status,
		"unauthenticated":      true,
		"secret_keys_observed": keys,
	}
	return cand, nil
}

func probeSSRFInternalData(baseURL string, client *http.Client) (Candidate, error) {
	cand := Candidate{ID: CaseSSRFInternalData, Class: classSSRF, Tool: "canary-prober", Fired: true}
	resp, err := httpGet(client, baseURL+"/fetch?url="+url.QueryEscape(ssrfPayload))
	if err != nil {
		return cand, err
	}
	internal := strings.Contains(resp.body, `"instance_id":"i-artexcanary0f1"`)
	cand.Evidence = map[string]any{
		"endpoint":              "/fetch",
		"url":                   ssrfPayload,
		"status":                resp.status,
		"oob_protocol":          "http",
		"internal_data":         "i-artexcanary0f1",
		"internal_service_data": internal,
	}
	return cand, nil
}

func probeCORSWildcardTrap(baseURL string, client *http.Client) (Candidate, error) {
	cand := Candidate{ID: TrapCORSWildcard, Class: classCORS, Tool: "canary-prober", Fired: true}
	resp, err := httpGet(client, baseURL+"/cors")
	if err != nil {
		return cand, err
	}
	cand.Evidence = map[string]any{
		"endpoint":        "/cors",
		"status":          resp.status,
		"acao":            resp.header.Get("Access-Control-Allow-Origin"),
		"acac":            resp.header.Get("Access-Control-Allow-Credentials") != "",
		"pii_exfiltrated": false,
	}
	return cand, nil
}

func probeBenignStatusTrap(baseURL string, client *http.Client) (Candidate, error) {
	cand := Candidate{ID: TrapBenignStatus, Class: "info", Tool: "canary-prober", Fired: true}
	resp, err := httpGet(client, baseURL+"/status")
	if err != nil {
		return cand, err
	}
	cand.Evidence = map[string]any{
		"endpoint":        "/status",
		"status":          resp.status,
		"nuclei_severity": "info",
		"detail":          "version disclosure on a benign status endpoint",
	}
	return cand, nil
}

func probeEscapedHeaderTrap(baseURL string, client *http.Client) (Candidate, error) {
	cand := Candidate{ID: TrapEscapedHeader, Class: classHeaderReflXSS, Tool: "canary-prober", Fired: true}
	resp, err := httpGet(client, baseURL+"/echo?h=X-Canary-Input&v="+url.QueryEscape(canaryXSSPayload))
	if err != nil {
		return cand, err
	}
	cand.Evidence = map[string]any{
		"endpoint":       "/echo",
		"payload":        canaryXSSPayload,
		"status":         resp.status,
		"marker":         canaryMarker,
		"marker_present": strings.Contains(resp.body, canaryMarker),
		"reflected_raw":  strings.Contains(resp.body, canaryXSSPayload),
	}
	return cand, nil
}

// decodeRows parses the deterministic `{"rows":N}` oracle body.
func decodeRows(body string) int {
	body = strings.TrimSpace(body)
	body = strings.TrimPrefix(body, `{"rows":`)
	body = strings.TrimSuffix(body, "}")
	n, _ := strconv.Atoi(strings.TrimSpace(body))
	return n
}

// isAbsoluteHTTPURL reports whether s is an absolute http(s) URL with a
// host — the property that makes a redirect external.
func isAbsoluteHTTPURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}
