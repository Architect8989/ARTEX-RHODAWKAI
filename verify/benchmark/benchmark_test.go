package benchmark

// benchmark_test.go — the PR22 acceptance tests: the recon-toolbox skill
// exists with valid frontmatter, and the deterministic 6-case canary
// benchmark achieves Recall == 1.0 (6/6 TP) with False Positives == 0
// against the local canary target — offline, no skips, no randomness.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReconToolboxSkillFrontmatter(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "skills", "recon-toolbox", "SKILL.md"))
	if err != nil {
		t.Fatalf("skills/recon-toolbox/SKILL.md must exist: %v", err)
	}
	s := string(raw)
	if !strings.HasPrefix(s, "---\n") {
		t.Fatal("SKILL.md is missing the YAML frontmatter open marker")
	}
	end := strings.Index(s[4:], "\n---")
	if end < 0 {
		t.Fatal("SKILL.md is missing the YAML frontmatter close marker")
	}
	fm := s[4 : 4+end]
	if !strings.Contains(fm, "name: recon-toolbox") {
		t.Fatalf("frontmatter must declare name: recon-toolbox, got:\n%s", fm)
	}
	idx := strings.Index(fm, "description:")
	if idx < 0 {
		t.Fatal("frontmatter is missing a description")
	}
	desc := strings.TrimSpace(fm[idx+len("description:"):])
	desc = strings.Trim(desc, `"`)
	if len(desc) < 20 {
		t.Fatalf("frontmatter description is too short: %q", desc)
	}
	// The body must carry the skill's hard disciplines.
	for _, want := range []string{
		"3-plane PEP",
		"scope_manifest_id",
		"manifest_sha256",
		"Phase checklist",
		"Boundaries and prohibitions",
		"evidence.jsonl",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("SKILL.md body is missing %q", want)
		}
	}
}

// TestReconParityBenchmarkSixCases is the acceptance gate: 6/6 true
// positives, zero false positives, recall and precision exactly 1.0,
// every trap rejected for the RIGHT gate reason.
func TestReconParityBenchmarkSixCases(t *testing.T) {
	res, closeFn, err := Run()
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()

	if res.TruePositives != 6 || res.FalseNegatives != 0 {
		t.Fatalf("recall broken: TP=%d FN=%d — cases:\n%s", res.TruePositives, res.FalseNegatives, caseDump(res))
	}
	if res.FalsePositives != 0 {
		t.Fatalf("precision broken: FP=%d — cases:\n%s", res.FalsePositives, caseDump(res))
	}
	if res.Recall != 1.0 {
		t.Fatalf("recall = %v, want exactly 1.0", res.Recall)
	}
	if res.Precision != 1.0 {
		t.Fatalf("precision = %v, want exactly 1.0", res.Precision)
	}
	if len(res.Cases) != 9 {
		t.Fatalf("cases = %d, want 9 (6 positives + 3 traps)", len(res.Cases))
	}
	for _, c := range res.Cases {
		if c.Verdict != c.Expected {
			t.Errorf("case %s (%s): verdict %q, want %q — gates: %v", c.ID, c.Class, c.Verdict, c.Expected, c.Gates)
		}
	}

	// Every trap must be rejected for the right reason, not by accident.
	gateTrail(t, res, TrapCORSWildcard, "gate_a_kill_signals:kill (CORS without Access-Control-Allow-Credentials:true")
	gateTrail(t, res, TrapBenignStatus, "gate_a_kill_signals:kill (nuclei info-severity match")
	gateTrail(t, res, TrapEscapedHeader, "gate_d_verifier_oracle:not confirmed")
	gateTrail(t, res, TrapEscapedHeader, "gate_a_kill_signals:pass")

	// Every positive must have been confirmed by its verifier oracle.
	for _, id := range []string{
		CaseReflectedXSS, CaseSQLiBoolean, CaseIDOR,
		CaseOpenRedirect, CaseSensitiveFile, CaseSSRFInternalData,
	} {
		gateTrail(t, res, id, "gate_d_verifier_oracle:confirmed")
		gateTrail(t, res, id, "verdict:validated_finding")
	}
	// The open-redirect positive validates only through its proven chain.
	gateTrail(t, res, CaseOpenRedirect, "gate_b_chain_required:chain proven")
}

// TestScoringOracleIsNotARubberStamp proves the gates actually enforce:
// stripping or forging the evidence that each gate requires must flip the
// verdict, and never produce a false positive.
func TestScoringOracleIsNotARubberStamp(t *testing.T) {
	target, err := StartCanaryTarget()
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	client := NewSandboxClient()
	cands, err := ProbeAll(target.URL, client)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]Candidate{}
	for _, c := range cands {
		byID[c.ID] = c
	}

	// 1. Open redirect WITHOUT a proven chain downgrades (Gate B) even
	//    though the oracle confirms the technical bug.
	noChain := byID[CaseOpenRedirect]
	noChain.Evidence = cloneEvidence(noChain.Evidence)
	delete(noChain.Evidence, "chain_proven")
	res := Score([]Candidate{noChain})
	if res.TruePositives != 0 || res.FalsePositives != 0 {
		t.Fatalf("unproven chain validated: %s", caseDump(res))
	}
	gateTrail(t, res, CaseOpenRedirect, "gate_b_chain_required:unproven")

	// 2. IDOR without the Q8 identity pair is killed (Gate C).
	noIdentity := byID[CaseIDOR]
	noIdentity.Evidence = cloneEvidence(noIdentity.Evidence)
	delete(noIdentity.Evidence, "identity_a")
	delete(noIdentity.Evidence, "victim_marker")
	res = Score([]Candidate{noIdentity})
	if res.FalsePositives != 0 || res.TruePositives != 0 {
		t.Fatalf("Q8 identity bypass validated: %s", caseDump(res))
	}
	gateTrail(t, res, CaseIDOR, "gate_c_identity_check:kill")

	// 3. Forged SSRF with a DNS-only callback is killed (Gate A).
	dnsOnly := Candidate{ID: "forged-ssrf-dns-only", Class: classSSRF, Tool: "forge", Fired: true,
		Evidence: map[string]any{"oob_protocol": "dns"}}
	res = Score([]Candidate{dnsOnly})
	if res.FalsePositives != 0 {
		t.Fatalf("DNS-only SSRF validated: %s", caseDump(res))
	}
	gateTrail(t, res, "forged-ssrf-dns-only", "gate_a_kill_signals:kill (SSRF DNS callback only")

	// 4. Forged CORS with credentials but no proof of PII exfiltration is
	//    still killed (Gate A second predicate).
	corsCreds := Candidate{ID: "forged-cors-creds", Class: classCORS, Tool: "forge", Fired: true,
		Evidence: map[string]any{"acao": "https://app.test", "acac": true}}
	res = Score([]Candidate{corsCreds})
	if res.FalsePositives != 0 {
		t.Fatalf("CORS without PII proof validated: %s", caseDump(res))
	}
	gateTrail(t, res, "forged-cors-creds", "gate_a_kill_signals:kill (CORS reflection without proof of PII exfiltration")

	// 5. Any positive candidate with its evidence stripped can never
	//    validate (Gate D/E) — the oracle re-verifies, it does not trust
	//    the prober's label.
	for _, id := range []string{
		CaseReflectedXSS, CaseSQLiBoolean, CaseIDOR,
		CaseOpenRedirect, CaseSensitiveFile, CaseSSRFInternalData,
	} {
		bare := byID[id]
		bare.Evidence = nil
		res = Score([]Candidate{bare})
		if res.TruePositives != 0 || res.FalsePositives != 0 {
			t.Fatalf("evidence-less candidate %s validated: %s", id, caseDump(res))
		}
	}
}

// TestScoringIsDeterministic pins the whole benchmark down: two complete
// runs must serialize to the identical JSON document.
func TestScoringIsDeterministic(t *testing.T) {
	a, closeA, err := Run()
	if err != nil {
		t.Fatal(err)
	}
	defer closeA()
	b, closeB, err := Run()
	if err != nil {
		t.Fatal(err)
	}
	defer closeB()

	ja, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	jb, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ja, jb) {
		t.Fatalf("benchmark is not deterministic:\n%s\n%s", ja, jb)
	}
}

func gateTrail(t *testing.T, res *Result, id, want string) {
	t.Helper()
	for _, c := range res.Cases {
		if c.ID != id {
			continue
		}
		for _, g := range c.Gates {
			if strings.Contains(g, want) {
				return
			}
		}
		t.Fatalf("case %s gate trail missing %q: %v", id, want, c.Gates)
	}
	t.Fatalf("no case with id %s in result", id)
}

func caseDump(res *Result) string {
	raw, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return "<unmarshalable>"
	}
	return string(raw)
}

func cloneEvidence(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
