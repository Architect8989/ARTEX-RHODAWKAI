// client.go — the HTTP transport every subcommand shares: one config
// (flags + env), one request path, one error path. This is the whole
// "shim" surface: no retries, no caching, no local state — the server is
// the single source of governance truth.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// defaultAPIURL is the compose-exposed server port.
const defaultAPIURL = "http://127.0.0.1:8080"

// Exit codes (see main.go).
const (
	exitOK      = 0
	exitHTTP    = 1 // transport failure or HTTP >= 400
	exitUsage   = 2
	exitVerdict = 3 // fail-closed verdict on an HTTP 200 answer
)

// apiError is a server answer with HTTP >= 400, or a transport failure.
// Server error bodies are {"error": "...", "code": "..."} (plain writeErr
// bodies carry only "error"); the shim surfaces both fields cleanly and
// never invents a code.
type apiError struct {
	Status int
	Code   string // may be empty
	Body   string
}

func (e *apiError) Error() string {
	msg := strings.TrimSpace(e.Body)
	if msg == "" {
		return fmt.Sprintf("HTTP %d", e.Status)
	}
	if e.Code != "" {
		return fmt.Sprintf("HTTP %d %s: %s", e.Status, e.Code, msg)
	}
	return fmt.Sprintf("HTTP %d: %s", e.Status, msg)
}

// transportError wraps a request-creation or round-trip failure.
type transportError struct{ err error }

func (e *transportError) Error() string {
	return "transport: " + e.err.Error()
}

// config is the resolved global configuration.
type config struct {
	url   string
	token string
	json  bool
}

// httpClient is deliberately bare: the shim adds no retry, no timeout
// beyond the dial/request deadlines below (scope-compile and verify-run are
// synchronous on the server and may take tens of seconds).
func (c *config) httpClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Minute}
}

// do issues one authenticated JSON request and returns the raw response
// body. Any HTTP >= 400 becomes *apiError (parsed from the body), any
// transport failure becomes *transportError.
func (c *config) do(method, path string, payload any) ([]byte, error) {
	var body io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, &transportError{err: fmt.Errorf("encode request: %w", err)}
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, strings.TrimRight(c.url, "/")+path, body)
	if err != nil {
		return nil, &transportError{err: err}
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, &transportError{err: err}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, &transportError{err: fmt.Errorf("read response: %w", err)}
	}
	if resp.StatusCode >= 400 {
		return raw, decodeAPIError(resp.StatusCode, raw)
	}
	return raw, nil
}

// decodeAPIError parses {"error","code"}; anything that is not that shape
// still surfaces (raw body) instead of being swallowed.
func decodeAPIError(status int, raw []byte) *apiError {
	var wire struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	ae := &apiError{Status: status, Body: strings.TrimSpace(string(raw))}
	if err := json.Unmarshal(raw, &wire); err == nil && wire.Error != "" {
		ae.Body = wire.Error
		ae.Code = wire.Code
	}
	return ae
}

// printResult writes the answer: raw JSON in --json mode, else the raw body
// (the server's JSON, unchanged) under a human banner on stderr. Scripts
// that want the exact payload pass --json; the default keeps the payload
// copy-pasteable while labeling it for interactive use.
func printResult(stdout, stderr io.Writer, jsonMode bool, banner string, raw []byte) int {
	if jsonMode {
		stdout.Write(append(raw, '\n'))
		return exitOK
	}
	fmt.Fprintf(stderr, "%s\n", banner)
	stdout.Write(append(raw, '\n'))
	return exitOK
}

// reportErr prints an apiError/transportError and returns the matching exit
// code. Structured {"error","code"} messages surface verbatim — a script
// greps for SCOPE_REQUIRED / REPORT_NOT_READY / SCOPE_COMPILER_TAMPERED and
// the human sees the same line.
func reportErr(stderr io.Writer, err error) int {
	var ae *apiError
	var te *transportError
	switch {
	case errors.As(err, &ae):
		fmt.Fprintf(stderr, "error: %s\n", ae.Error())
		return exitHTTP
	case errors.As(err, &te):
		fmt.Fprintf(stderr, "error: %s\n", te.Error())
		return exitHTTP
	default:
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitHTTP
	}
}
