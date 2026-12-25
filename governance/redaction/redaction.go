// Package redaction is the faithful Go port of the platform's ONE
// authoritative secret redactor (validation/rhodawk/memory/redaction.py,
// Stage 4 PR21). Every durable model-visible and export path routes data
// through here BEFORE it leaves the server:
//
//	captured data -> redaction.Redact*() -> response / export / report
//
// Design guarantees (identical to the Python original):
//   - Deterministic: no timestamps, no randomness. Identical input ->
//     identical output, so dedup keys and digests stay stable.
//   - Idempotent: RedactString(RedactString(s)) == RedactString(s) and
//     RedactValue(RedactValue(v)) == RedactValue(v). Placeholders never
//     re-match a rule, so re-running the redactor over already-redacted
//     data is a no-op.
//   - Key-aware AND content-aware: masks by sensitive key name (recursively,
//     case-insensitive, hyphens/spaces normalized) and by known secret
//     content formats (JWTs, cloud keys, GitHub/Slack/Stripe/SendGrid
//     tokens, bearer/basic auth, cookies, credentials in URLs, secret query
//     params, PEM private key blocks).
//   - Benign content is preserved: rules are specific to secret shapes, so
//     ordinary prose, URLs, SHA-256 hex digests, UUIDs and non-sensitive
//     JSON keys (content_type, finding_id, manifest_sha256) pass through
//     unchanged.
//
// Honest limit (unchanged from the Python docstring): this catches *known*
// secret shapes and sensitive keys. A novel high-entropy secret embedded in
// free text with no surrounding keyword, key name, or recognizable prefix is
// NOT guaranteed to be caught. A blanket high-entropy scrubber is
// deliberately avoided because it corrupts legitimate hashes, IDs, and
// payloads (and would break benign-preservation + determinism).
package redaction

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

// Placeholder is the fixed redaction marker. It can never re-match its own
// or any other rule, which is what makes every pass idempotent.
const Placeholder = "[REDACTED]"

// sensitiveKeys mirrors the Python SENSITIVE_KEYS frozenset: keys whose
// *value* is always masked, regardless of the value's content. Compared
// case-insensitively; hyphens/spaces are normalized so "x-api-key",
// "x_api_key", "API KEY" all match.
var sensitiveKeys = map[string]bool{
	"password": true, "passwd": true, "pwd": true,
	"secret": true, "clientsecret": true, "client_secret": true,
	"apikey": true, "api_key": true, "xapikey": true, "x_api_key": true,
	"token": true, "accesstoken": true, "access_token": true,
	"refreshtoken": true, "refresh_token": true,
	"idtoken": true, "id_token": true,
	"authorization": true, "auth": true, "bearer": true,
	"cookie": true, "cookies": true, "setcookie": true, "set_cookie": true,
	"session": true, "sessionid": true, "session_id": true,
	"sessiontoken": true, "session_token": true,
	"credential": true, "credentials": true,
	"privatekey": true, "private_key": true,
	"awssecretaccesskey": true, "aws_secret_access_key": true, "secretaccesskey": true,
	"clientkey": true, "signingkey": true, "signing_key": true,
	"email": true, "phone": true, "ssn": true,
}

// sensitiveComponents mirrors _SENSITIVE_COMPONENTS: a key is sensitive if
// it is in sensitiveKeys, or one of its underscore components is a secret
// word. This catches X-Auth-Token / proxy-authorization without treating
// ordinary keys like "content_type" as secrets.
var sensitiveComponents = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "secret": true,
	"token": true, "apikey": true, "authorization": true,
	"cookie": true, "cookies": true, "credential": true, "credentials": true,
	"email": true, "phone": true, "ssn": true,
}

// normKey mirrors _norm_key: every run of whitespace or hyphen becomes an
// underscore, surrounding whitespace is trimmed, case folded.
func normKey(key string) string {
	replacer := strings.NewReplacer(" ", "_", "-", "_")
	return strings.ToLower(strings.TrimSpace(replacer.Replace(key)))
}

// keyIsSensitive mirrors _key_is_sensitive.
func keyIsSensitive(key string) bool {
	norm := normKey(key)
	if sensitiveKeys[norm] {
		return true
	}
	for _, part := range strings.Split(norm, "_") {
		if sensitiveComponents[part] {
			return true
		}
	}
	return false
}

// contentRule is one content pattern: a compiled regex plus its fixed
// replacement (a string pattern uses $-style group refs; funcRule wins when
// set). Order matters: most specific first.
type contentRule struct {
	re       *regexp.Regexp
	repl     string
	funcRule func(match []string) string
}

// patterns mirrors the Python _PATTERNS list, in order. RE2 has no
// backreferences, so the two Python rules that rely on them
// (Authorization: Basic, quoted key=value) rebuild their replacement inside
// a funcRule; the quoted-key rule verifies the Python backref semantics
// (matching quote characters) and leaves a mismatched-quote match untouched.
var patterns = []contentRule{
	// PEM private key blocks (multi-line).
	{re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`),
		repl: "[REDACTED:private_key]"},
	// JWT (three base64url segments).
	{re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`),
		repl: "[REDACTED:jwt]"},
	// AWS access key id.
	{re: regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{12,}\b`),
		repl: "[REDACTED:aws_key]"},
	// Google API key.
	{re: regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`), repl: "[REDACTED:google_key]"},
	// Google OAuth access token.
	{re: regexp.MustCompile(`\bya29\.[0-9A-Za-z_\-]+`), repl: "[REDACTED:token]"},
	// Slack tokens.
	{re: regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}`), repl: "[REDACTED:slack_token]"},
	// GitHub tokens (classic + fine-grained + app).
	{re: regexp.MustCompile(`\bgh[opusr]_[A-Za-z0-9]{20,}`), repl: "[REDACTED:github_token]"},
	{re: regexp.MustCompile(`\bgithub_pat_[0-9A-Za-z_]{22,}`), repl: "[REDACTED:github_token]"},
	// NVIDIA NIM API keys (nvapi-...).
	{re: regexp.MustCompile(`\bnvapi-[A-Za-z0-9_\-]{20,}`), repl: "[REDACTED:nvidia_key]"},
	// OpenAI / Stripe style sk- keys.
	{re: regexp.MustCompile(`\bsk-[A-Za-z0-9]{20,}`), repl: "[REDACTED:api_key]"},
	{re: regexp.MustCompile(`\b[rsp]k_live_[0-9A-Za-z]{10,}`), repl: "[REDACTED:stripe_key]"},
	// SendGrid.
	{re: regexp.MustCompile(`\bSG\.[\w-]{16,}\.[\w-]{16,}`), repl: "[REDACTED:sendgrid_key]"},
	// Authorization: Basic <b64> (before generic bearer / header rules):
	// keep the matched "authorization ... basic" prefix verbatim.
	{re: regexp.MustCompile(`(?i)(authorization\s*:\s*basic)\s+[A-Za-z0-9+/=]+`),
		funcRule: func(m []string) string { return m[1] + " " + Placeholder }},
	// Authorization: Bearer <token> / bare "bearer <token>".
	{re: regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._\-]+`),
		repl: "Bearer " + Placeholder},
	// Cookie: / Set-Cookie: header lines (whole value).
	{re: regexp.MustCompile(`(?i)(set-cookie|cookie)\s*:\s*[^\r\n]+`),
		funcRule: func(m []string) string { return m[1] + ": " + Placeholder }},
	// Credentials embedded in a URL authority: scheme://user:pass@host
	{re: regexp.MustCompile(`://[^/@\s:]+:[^/@\s]+@`),
		repl: "://" + Placeholder + "@"},
	// Secret-bearing URL query parameters (keep the param name, mask value).
	{re: regexp.MustCompile(`(?i)([?&](?:access_?token|api_?key|apikey|token|key|sig|signature|auth|password|passwd|pwd|session_?id|secret|x-amz-signature)=)[^&#\s"']+`),
		funcRule: func(m []string) string { return m[1] + Placeholder }},
	// Quoted JSON / form values: "password": "hunter2" or 'token':'abc'.
	// The unquoted rule below does not cross a quote, so this must come
	// first. RE2 cannot backreference, so quote consistency is enforced in
	// the funcRule (a mismatch would never have matched in Python — the
	// match is then left untouched).
	{re: regexp.MustCompile(`(?i)(["']?)(api[_-]?key|apikey|client_secret|secret|password|passwd|pwd|access_token|refresh_token|authorization|token)(["']?)(\s*[:=]\s*)(["'])([^"']*)(["'])`),
		funcRule: func(m []string) string {
			q1, q2 := m[5], m[7]
			if q1 != q2 || (m[1] != "" || m[3] != "") && m[1] != m[3] {
				return m[0]
			}
			return m[1] + m[2] + m[3] + m[4] + q1 + Placeholder + q2
		}},
	// Inline key=value / key: value for sensitive names in free text/blobs.
	{re: regexp.MustCompile(`(?i)\b(api[_-]?key|apikey|client_secret|secret|password|passwd|pwd|access_token|refresh_token|authorization|token)\b(\s*[:=]\s*)[^\s,;&"']+`),
		funcRule: func(m []string) string { return m[1] + m[2] + Placeholder }},
}

// RedactString applies every content pattern to a string.
// Deterministic + idempotent.
func RedactString(text string) string {
	if text == "" {
		return text
	}
	out := text
	for _, p := range patterns {
		if p.funcRule != nil {
			out = p.re.ReplaceAllStringFunc(out, func(match string) string {
				return p.funcRule(p.re.FindStringSubmatch(match))
			})
			continue
		}
		out = p.re.ReplaceAllString(out, p.repl)
	}
	return out
}

// RedactBytes applies RedactString over raw bytes.
func RedactBytes(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	return []byte(RedactString(string(b)))
}

// RedactValue recursively redacts a JSON-like value:
//   - string: content patterns applied;
//   - map[string]any: a sensitive key's value is replaced by the placeholder
//     wholesale; other values are redacted recursively;
//   - []any: each element redacted;
//   - other scalars: returned unchanged.
//
// Idempotent: placeholders never re-match.
func RedactValue(v any) any {
	switch t := v.(type) {
	case string:
		return RedactString(t)
	case map[string]any:
		return RedactMap(t)
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = RedactValue(e)
		}
		return out
	case []string:
		out := make([]string, len(t))
		for i, e := range t {
			out[i] = RedactString(e)
		}
		return out
	default:
		return v
	}
}

// RedactMap recursively redacts a map (new map — the input is never
// mutated): sensitive keys' values are replaced by Placeholder wholesale,
// other values redacted recursively.
func RedactMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if keyIsSensitive(k) {
			out[k] = Placeholder
			continue
		}
		out[k] = RedactValue(v)
	}
	return out
}

// RedactJSON parses raw JSON, redacts it recursively (RedactValue), and
// re-encodes it. Numbers are decoded with UseNumber so they round-trip
// byte-exact; object keys are emitted sorted (Go's canonical encoding), so
// the function is deterministic: identical input -> identical output. A
// payload that is not valid JSON is returned unchanged (redaction never
// destroys data it cannot parse — callers that need fail-closed behavior
// should validate first).
func RedactJSON(raw []byte) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return raw
	}
	var doc any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return raw
	}
	out, err := json.Marshal(RedactValue(doc))
	if err != nil {
		return raw
	}
	return out
}
