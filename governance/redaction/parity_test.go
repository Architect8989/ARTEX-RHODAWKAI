package redaction

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

// parityCorpus is the shared secret corpus both implementations must scrub
// into identical [REDACTED:*] output. Every entry exercises one rule of the
// vendored bounty-hunter redaction.py pattern table (PEM blocks, JWTs, cloud
// API keys, chat/provider tokens, credential headers, userinfo/query leaks)
// plus mixed lines around them.
var parityCorpus = []string{
	"-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34Gk\n-----END RSA PRIVATE KEY-----",
	"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N0w5N0w5N0",
	"token=AKIAIOSFODNN7EXAMPLE in the log",
	"key: AIzaSyA0123456789abcdefghijklmnopqrstuv",
	"bearer ya29.a0AfH6SMBx0123456789abcdefg done",
	"slack hook xoxb-1234567890123-abcdeeFGHIJ attached",
	"github classic ghp_0123456789abcdefghijXYZQR ticket",
	"fine-grained github_pat_0123456789abcdefghijklmnopqrstuv leaked",
	"nvapi-0123456789abcdefghij012345 endpoint",
	"openai sk-0123456789abcdefghij0123 key",
	"stripe sk_live_0123456789abcd charge",
	"Basic YWxhZGRpbjpvcGVuc2VzYW1l",
	"cookie set: Set-Cookie: sessionid=abcdef0123456789; HttpOnly",
	"postgres://admin:s3cretPw@db.internal:5432/prod",
	"https://api.example.com/v1?api_key=0123456789abcdef&x=1",
	"password = \"hunter2trustno1\" in the config dump",
	"no secrets in this plain line at all",
	"mixed AKIAIOSFODNN7EXAMPLE and Bearer eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ.K1K1K1K1K1K1K1K1K1K1K1K1K1K1K1K1K1K1K1K1K1",
}

// TestPythonRedactionParity runs the vendored pep/rhodawk/redaction.py
// (bounty-hunter memory/redaction.py port, MIT) over the same corpus as
// RedactString and requires byte-identical [REDACTED:*] output from both
// implementations, plus idempotency on both sides. Skipped when python3 or
// the vendored pep/ slice is unavailable (e.g. module-only builds).
func TestPythonRedactionParity(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	_, thisFile, _, _ := runtime.Caller(0)
	pepRoot := filepath.Join(filepath.Dir(thisFile), "..", "..", "pep")
	if fi, err := os.Stat(filepath.Join(pepRoot, "rhodawk", "redaction.py")); err != nil || fi.IsDir() {
		t.Skipf("vendored pep/rhodawk/redaction.py not found at %s", pepRoot)
	}

	script := filepath.Join(t.TempDir(), "parity.py")
	src := `import io, json, sys
sys.path.insert(0, sys.argv[1])
from rhodawk import redaction
texts = json.load(io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8"))
print(json.dumps([redaction.redact_text(t) for t in texts], ensure_ascii=False))
`
	if err := os.WriteFile(script, []byte(src), 0o600); err != nil {
		t.Fatalf("write parity script: %v", err)
	}

	run := func(texts []string) []string {
		payload, _ := json.Marshal(texts)
		cmd := exec.Command(py, script, pepRoot)
		cmd.Stdin = bytes.NewReader(payload)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("python redaction run: %v", err)
		}
		var got []string
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("python redaction output: %v (%q)", err, out)
		}
		return got
	}

	wantGo := make([]string, 0, len(parityCorpus))
	for _, s := range parityCorpus {
		wantGo = append(wantGo, RedactString(s))
	}
	gotPy := run(parityCorpus)
	if len(gotPy) != len(wantGo) {
		t.Fatalf("python returned %d results, want %d", len(gotPy), len(wantGo))
	}
	for i := range parityCorpus {
		if gotPy[i] != wantGo[i] {
			t.Errorf("corpus[%d] divergence:\n  go:     %q\n  python: %q", i, wantGo[i], gotPy[i])
		}
	}
	// Idempotency on both sides: re-redacting placeholder output is a no-op.
	if !reflect.DeepEqual(run(wantGo), wantGo) {
		t.Errorf("python redaction is not idempotent on [REDACTED:*] output")
	}
	for i, s := range wantGo {
		if again := RedactString(s); again != s {
			t.Errorf("go redaction not idempotent for corpus[%d]: %q -> %q", i, s, again)
		}
	}
}
