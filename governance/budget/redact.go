package budget

// redact.go — BUG-007's redaction contract: a failed LLM call books $0.00
// with status="error" and a SHORT, REDACTED error message. Raw provider
// errors can carry request URLs with embedded credentials, api-key headers
// echoed in messages, or unbounded bodies; none of that may reach the
// usd_ledger (or the activity stream that mirrors it).

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// maxRedactedRunes bounds a booked error message.
const maxRedactedRunes = 200

var (
	// Bearer/credential headers and key-shaped tokens ("sk-...", "key-...",
	// long base64url/hex runs) never belong in a ledger message.
	bearerRe     = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/-]+=*`)
	keyShapedRe  = regexp.MustCompile(`(?i)\b(sk|rk|pk|api[-_]?key|token|secret|password)\b[\s=:]*[A-Za-z0-9._~+/-]{8,}`)
	longTokenRe  = regexp.MustCompile(`[A-Za-z0-9+/_=-]{24,}`)
	whitespaceRe = regexp.MustCompile(`\s+`)
)

// RedactError flattens an error into one short line safe for the ledger:
// credential-shaped fragments are replaced with [redacted], control characters
// and runs of whitespace collapse, and the result is cut to 200 runes.
func RedactError(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	msg = bearerRe.ReplaceAllString(msg, "bearer [redacted]")
	msg = keyShapedRe.ReplaceAllString(msg, "$1=[redacted]")
	// Long opaque runs are usually tokens/signatures/encoded bodies.
	msg = longTokenRe.ReplaceAllString(msg, "[redacted]")
	var b strings.Builder
	for _, r := range msg {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if isControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	msg = whitespaceRe.ReplaceAllString(strings.TrimSpace(b.String()), " ")
	if utf8.RuneCountInString(msg) > maxRedactedRunes {
		runes := []rune(msg)
		msg = string(runes[:maxRedactedRunes]) + "…"
	}
	if msg == "" {
		msg = "unknown error"
	}
	return msg
}

func isControl(r rune) bool {
	return (r >= 0x00 && r <= 0x1f) || r == 0x7f || (r >= 0x80 && r <= 0x9f)
}
