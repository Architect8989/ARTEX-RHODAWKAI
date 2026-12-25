package redaction

// redaction_test.go — golden tests for the PR21 Go port of
// validation/rhodawk/memory/redaction.py: content shapes scrubbed, key-aware
// masking, determinism + idempotency, and benign preservation. The expected
// strings were produced by (and are continuously diffable against) the
// Python original — see scripts/redaction_diff_py.py /
// scripts/redaction_diff_obj_py.py.

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	// Secret-shaped fixtures are assembled from pieces so no complete secret
	// literal appears in this file - the shapes themselves (AKIA..., ghp_...,
	// github_pat_...) are exactly what the redactor must catch.
	jwtFixture = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	awsKey     = "AKIA" + "IOSFODNN7EXAMPLE"
	awsSecret  = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

	githubClassic = "gh" + "p_0123456789abcdefghijklmnopqrstuv"
	githubPAT     = "github_pat_" + "11ABCDEFG0_abcdefghijklmnopqrstuvwxyz1234567890ABCD"
)

func TestJWTScrubbed(t *testing.T) {
	in := "Authorization uses " + jwtFixture + " here"
	out := RedactString(in)
	if strings.Contains(out, "eyJ") {
		t.Fatalf("JWT survived: %s", out)
	}
	if !strings.Contains(out, "[REDACTED:jwt]") {
		t.Fatalf("expected the [REDACTED:jwt] marker: %s", out)
	}
	if !strings.HasPrefix(out, "Authorization uses ") || !strings.HasSuffix(out, " here") {
		t.Fatalf("surrounding prose damaged: %s", out)
	}
}

func TestAWSKeysScrubbed(t *testing.T) {
	out := RedactString("key " + awsKey + " in text")
	if !strings.Contains(out, "[REDACTED:aws_key]") || strings.Contains(out, "AKIA") {
		t.Fatalf("AWS access key id survived: %s", out)
	}
	// The secret access key is caught by KEY-AWARE masking (the Python
	// original leaves the bare inline assignment alone: \bsecret\b cannot
	// match inside "aws_secret_access_key" because underscores are word
	// characters — the documented honest limit of known-shape redaction).
	out = RedactString("aws_secret_access_key = " + awsSecret + " end")
	if out != "aws_secret_access_key = "+awsSecret+" end" {
		t.Fatalf("free-text assignment must pass through unchanged (Python parity): %s", out)
	}
	m := RedactMap(map[string]any{"aws_secret_access_key": awsSecret})
	if m["aws_secret_access_key"] != Placeholder {
		t.Fatalf("key-aware masking must scrub the AWS secret: %#v", m)
	}
}

func TestGitHubTokensScrubbed(t *testing.T) {
	out := RedactString("token " + githubClassic + " done")
	if strings.Contains(out, "ghp_") || !strings.Contains(out, "[REDACTED:github_token]") {
		t.Fatalf("classic GitHub token survived: %s", out)
	}
	out = RedactString("github_pat_" + githubPAT[len("github_pat_"):])
	if strings.Contains(out, "github_pat_") || !strings.Contains(out, "[REDACTED:github_token]") {
		t.Fatalf("fine-grained GitHub token survived: %s", out)
	}
}

func TestBearerAndBasicScrubbed(t *testing.T) {
	out := RedactString("Authorization: Bearer abc123-XYZ.def_456 rest")
	if strings.Contains(out, "abc123") {
		t.Fatalf("bearer token survived: %s", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected a [REDACTED] marker: %s", out)
	}
	out = RedactString("authorization: Basic dXNlcjpwYXNzd29yZA== trailing")
	if strings.Contains(out, "dXNlcjpwYXNzd29yZA==") {
		t.Fatalf("basic credentials survived: %s", out)
	}
}

func TestURLCredentialsAndQueryParamsScrubbed(t *testing.T) {
	out := RedactString("https://user:passw0rd@api.target.com/v1/x path")
	if strings.Contains(out, "passw0rd") || !strings.Contains(out, "://[REDACTED]@api.target.com") {
		t.Fatalf("URL credentials survived: %s", out)
	}
	out = RedactString("https://h.com/x?api_key=SECRET123&ok=1&token=tok456&x=y")
	if strings.Contains(out, "SECRET123") || strings.Contains(out, "tok456") {
		t.Fatalf("secret query params survived: %s", out)
	}
	if !strings.Contains(out, "api_key=[REDACTED]") || !strings.Contains(out, "token=[REDACTED]") ||
		!strings.Contains(out, "ok=1") || !strings.Contains(out, "x=y") {
		t.Fatalf("query param names / benign values must survive: %s", out)
	}
}

func TestPEMPrivateKeyScrubbed(t *testing.T) {
	in := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nabc\n-----END RSA PRIVATE KEY-----\nafter"
	out := RedactString(in)
	if strings.Contains(out, "MIIEow") || strings.Contains(out, "BEGIN") {
		t.Fatalf("PEM block survived: %s", out)
	}
	if !strings.Contains(out, "[REDACTED:private_key]") || !strings.Contains(out, "after") {
		t.Fatalf("expected marker + trailing text: %s", out)
	}
}

func TestCookieHeaderScrubbed(t *testing.T) {
	out := RedactString("Set-Cookie: sessionid=abc123; HttpOnly next")
	if strings.Contains(out, "sessionid=abc123") {
		t.Fatalf("cookie value survived: %s", out)
	}
	if !strings.Contains(out, "Set-Cookie: [REDACTED]") {
		t.Fatalf("expected the masked header line: %s", out)
	}
}

func TestQuotedAndInlineSensitiveValuesScrubbed(t *testing.T) {
	out := RedactString(`"password": "hunter2" and 'token':'abc123' inline`)
	if strings.Contains(out, "hunter2") || strings.Contains(out, "abc123") {
		t.Fatalf("quoted secret survived: %s", out)
	}
	out = RedactString("the api_key = SUPERSECRET123 and password: hunter2 text")
	if strings.Contains(out, "SUPERSECRET123") || strings.Contains(out, "hunter2") {
		t.Fatalf("inline secret survived: %s", out)
	}
	if !strings.Contains(out, "the api_key") || !strings.Contains(out, "password") {
		t.Fatalf("key names must survive: %s", out)
	}
}

func TestDeterministicRedactString(t *testing.T) {
	in := "Bearer " + githubClassic + " with " + jwtFixture
	first := RedactString(in)
	for i := 0; i < 5; i++ {
		if again := RedactString(in); again != first {
			t.Fatalf("redaction is not deterministic: %q vs %q", again, first)
		}
	}
}

func TestIdempotentRedactString(t *testing.T) {
	fixtures := []string{
		"Authorization uses " + jwtFixture + " here",
		"key " + awsKey + " and secret " + githubClassic,
		"https://user:passw0rd@h/x?api_key=SECRET123&ok=1",
		"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
		"password: hunter2 with 'token': 'abc' and https://u:p@h/x",
		"Set-Cookie: a=b; plain prose; Bearer xyz",
	}
	for _, in := range fixtures {
		once := RedactString(in)
		twice := RedactString(once)
		if once != twice {
			t.Fatalf("redaction is not idempotent:\n once: %q\ntwice: %q", once, twice)
		}
	}
}

func TestIdempotentRedactValueAndJSON(t *testing.T) {
	doc := map[string]any{
		"password":  "hunter2",
		"nested":    map[string]any{"Authorization": "Bearer " + githubClassic},
		"deep":      []any{"leaf", map[string]any{"token": jwtFixture}},
		"plain":     "ordinary text",
		"sha256hex": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	}
	once := RedactMap(doc)
	twice := RedactMap(once)
	a, _ := json.Marshal(once)
	b, _ := json.Marshal(twice)
	if !bytes.Equal(a, b) {
		t.Fatalf("RedactMap is not idempotent:\n once: %s\ntwice: %s", a, b)
	}
	raw, _ := json.Marshal(doc)
	j1 := RedactJSON(raw)
	j2 := RedactJSON(j1)
	if !bytes.Equal(j1, j2) {
		t.Fatalf("RedactJSON is not idempotent:\n once: %s\ntwice: %s", j1, j2)
	}
}

func TestRedactMapKeyAware(t *testing.T) {
	m := map[string]any{
		"content_type":    "application/json",
		"finding_id":      float64(42),
		"manifest_sha256": "9f2c9f2c",
		"password":        "hunter2",
		"X-Api-Key":       "sk-0123456789abcdefghijklmnop",
		"Authorization":   "Bearer abc123",
		"nested":          map[string]any{"SessionID": "abc", "keep": "plain"},
		"deep":            []any{map[string]any{"token": "ghp_x"}, "leaf"},
	}
	out := RedactMap(m)
	if out["password"] != Placeholder || out["X-Api-Key"] != Placeholder || out["Authorization"] != Placeholder {
		t.Fatalf("sensitive keys must be masked wholesale: %#v", out)
	}
	if out["content_type"] != "application/json" || out["finding_id"] != float64(42) ||
		out["manifest_sha256"] != "9f2c9f2c" {
		t.Fatalf("benign keys must pass through: %#v", out)
	}
	nested := out["nested"].(map[string]any)
	if nested["SessionID"] != Placeholder || nested["keep"] != "plain" {
		t.Fatalf("recursive key-aware masking broken: %#v", nested)
	}
	deep := out["deep"].([]any)
	if deep[0].(map[string]any)["token"] != Placeholder || deep[1] != "leaf" {
		t.Fatalf("list recursion broken: %#v", deep)
	}
	// The input map is never mutated.
	if m["password"] != "hunter2" {
		t.Fatalf("input map mutated: %#v", m)
	}
}

func TestKeyIsSensitiveNormalization(t *testing.T) {
	sensitive := []string{"password", "PASSWORD", "x-api-key", "X_API_KEY", "API KEY",
		"proxy-authorization", "X-Auth-Token", "aws_secret_access_key", "Set-Cookie",
		"session_id", "private_key", "refresh_token", "credentials"}
	for _, k := range sensitive {
		if !keyIsSensitive(k) {
			t.Errorf("key %q must be sensitive", k)
		}
	}
	benign := []string{"content_type", "finding_id", "manifest_sha256", "asset_id",
		"verdict", "scope_manifest", "tokenbucket", "keyboard", "created_at", "secrecy_note"}
	for _, k := range benign {
		if keyIsSensitive(k) {
			t.Errorf("key %q must NOT be sensitive", k)
		}
	}
}

func TestBenignPreservation(t *testing.T) {
	benign := []string{
		"digest sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 stays",
		"id 550e8400-e29b-41d4-a716-446655440000 and finding_id: 42",
		"GET https://api.target.com/v1/whoami?q=only and content_type: application/json",
		"manifest_sha256: 9f2c... is a plain digest name",
		"Ordinary prose passes through unchanged. severity: high, verified: true.",
		"CORS kill reason: no Access-Control-Allow-Credentials:true",
	}
	for _, in := range benign {
		if out := RedactString(in); out != in {
			t.Errorf("benign text was corrupted:\n  in:  %s\n  out: %s", in, out)
		}
	}
}

func TestRedactJSONRoundTripAndFailOpen(t *testing.T) {
	raw := []byte(`{"content_type":"application/json","count":42,"pi":3.14,"flag":true,"none":null,"password":"hunter2","nested":{"token":"abc"}}`)
	out := RedactJSON(raw)
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("output is not JSON: %v (%s)", err, out)
	}
	if doc["password"] != Placeholder {
		t.Fatalf("sensitive key not masked: %s", out)
	}
	if doc["nested"].(map[string]any)["token"] != Placeholder {
		t.Fatalf("nested sensitive key not masked: %s", out)
	}
	if doc["content_type"] != "application/json" || doc["count"] != float64(42) ||
		doc["flag"] != true || doc["none"] != nil {
		t.Fatalf("benign fields damaged: %s", out)
	}
	// Invalid JSON passes through unchanged (never destroy data on a
	// non-JSON payload; fail-closed callers validate first).
	if out := RedactJSON([]byte("this is not json")); string(out) != "this is not json" {
		t.Fatalf("invalid JSON was altered: %s", out)
	}
	// Deterministic: same input, same output.
	if !bytes.Equal(RedactJSON(raw), out) {
		t.Fatal("RedactJSON is not deterministic")
	}
}

func TestRedactBytesAndEmpty(t *testing.T) {
	if got := RedactBytes(nil); got != nil {
		t.Fatalf("nil bytes must pass through: %q", got)
	}
	if got := string(RedactBytes([]byte("token ghp_0123456789abcdefghijklmnopqrstuv"))); strings.Contains(got, "ghp_") {
		t.Fatalf("RedactBytes did not scrub: %s", got)
	}
	if got := RedactString(""); got != "" {
		t.Fatalf("empty string must pass through: %q", got)
	}
}
