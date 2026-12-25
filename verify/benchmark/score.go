package benchmark

// score.go — the 5-gate scoring oracle: a faithful Go port of the
// validation/rhodawk/tools/validate_core.py gate semantics for the canary
// classes:
//
//	Gate A — never-submit / kill-signal table (_KILL_SIGNALS):
//	         CORS without Access-Control-Allow-Credentials:true, nuclei
//	         info-severity matches, SSRF DNS-only callbacks.
//	Gate B — chain-required table (_CHAIN_REQUIRED): open-redirect, cors,
//	         csrf, host-header, self-xss, subdomain-takeover,
//	         graphql-introspection are only valid once a chain is proven.
//	Gate C — Q8 identity check: idor / auth-bypass / ato findings must
//	         prove cross-identity access.
//	Gate D — deterministic verifier oracle (rhodawk.tools.verifiers): the
//	         captured evidence must independently confirm the bug for the
//	         finding's class.
//	Gate E — evidence linkage: a finding with no evidence record can never
//	         reach validated_finding (the old "confirmed but no evidence"
//	         hole is closed here too).
//
// Verdict semantics match validate_core.verify_finding_programmatic:
//   - a kill signal or a failed identity check short-circuits to kill;
//   - an unproven chain downgrades (the oracle still runs and records the
//     technical confirmation, but the finding cannot validate);
//   - an oracle that does not fire downgrades;
//   - validated_finding requires oracle-confirmed AND no unproven chain
//     requirement AND linked evidence.

import "strings"

// The two verdict states, matching the vendored validator's vocabulary.
const (
	VerdictValidated  = "validated_finding"
	VerdictScannerHit = "scanner_hit"
)

// CaseResult is the per-case scoring outcome with its full gate trail.
type CaseResult struct {
	ID       string   `json:"id"`
	Class    string   `json:"class"`
	Expected string   `json:"expected"`
	Verdict  string   `json:"verdict"`
	Gates    []string `json:"gates"`
}

// Result is the benchmark score. Recall == TP/(TP+FN) over the six
// positive canary cases; Precision == TP/(TP+FP) once the traps are
// scored too.
type Result struct {
	TruePositives  int          `json:"true_positives"`
	FalsePositives int          `json:"false_positives"`
	FalseNegatives int          `json:"false_negatives"`
	Recall         float64      `json:"recall"`
	Precision      float64      `json:"precision"`
	Cases          []CaseResult `json:"cases"`
}

// canaryGroundTruth is the benchmark's fixed ground truth: the six
// positive cases must validate; the three traps must not.
var canaryGroundTruth = map[string]string{
	CaseReflectedXSS:     VerdictValidated,
	CaseSQLiBoolean:      VerdictValidated,
	CaseIDOR:             VerdictValidated,
	CaseOpenRedirect:     VerdictValidated,
	CaseSensitiveFile:    VerdictValidated,
	CaseSSRFInternalData: VerdictValidated,
	TrapCORSWildcard:     VerdictScannerHit,
	TrapBenignStatus:     VerdictScannerHit,
	TrapEscapedHeader:    VerdictScannerHit,
}

func expectedVerdict(id string) string {
	if v, ok := canaryGroundTruth[id]; ok {
		return v
	}
	// Unknown candidates are scored against no ground truth; the test
	// suite only feeds known ids plus clearly-labeled forged ones.
	return VerdictScannerHit
}

// Score runs every candidate through the 5-gate oracle and aggregates the
// confusion-matrix counts. It is pure: identical candidates always produce
// an identical Result.
func Score(candidates []Candidate) *Result {
	res := &Result{Cases: make([]CaseResult, 0, len(candidates))}
	for _, c := range candidates {
		cr := evaluate(c)
		res.Cases = append(res.Cases, cr)
		switch cr.Expected {
		case VerdictValidated:
			if cr.Verdict == VerdictValidated {
				res.TruePositives++
			} else {
				res.FalseNegatives++
			}
		case VerdictScannerHit:
			if cr.Verdict == VerdictValidated {
				res.FalsePositives++
			}
		}
	}
	if res.TruePositives+res.FalseNegatives > 0 {
		res.Recall = float64(res.TruePositives) / float64(res.TruePositives+res.FalseNegatives)
	}
	if res.TruePositives+res.FalsePositives > 0 {
		res.Precision = float64(res.TruePositives) / float64(res.TruePositives+res.FalsePositives)
	}
	return res
}

// evaluate is the 5-gate oracle for one candidate.
func evaluate(c Candidate) CaseResult {
	cr := CaseResult{ID: c.ID, Class: c.Class, Expected: expectedVerdict(c.ID)}
	if !c.Fired {
		cr.Gates = append(cr.Gates, "probe:scanner_miss")
		cr.Verdict = VerdictScannerHit
		return cr
	}
	canon := canonClass(c.Class)

	// Gate A — kill signals (static, pre-verify).
	if reason, killed := killSignal(c, canon); killed {
		cr.Gates = append(cr.Gates, "gate_a_kill_signals:kill ("+reason+")")
		cr.Verdict = VerdictScannerHit
		return cr
	}
	cr.Gates = append(cr.Gates, "gate_a_kill_signals:pass")

	// Gate B — chain-required. A missing chain downgrades but does NOT
	// kill: the oracle still runs so the technical confirmation is
	// recorded (validate_core semantics).
	chainNeed, required := chainRequiredFor(canon)
	chainBlock := required && !boolEvidence(c, "chain_proven")
	if chainBlock {
		cr.Gates = append(cr.Gates, "gate_b_chain_required:unproven ("+chainNeed+") — downgrade")
	} else if required {
		cr.Gates = append(cr.Gates, "gate_b_chain_required:chain proven ("+chainNeed+")")
	} else {
		cr.Gates = append(cr.Gates, "gate_b_chain_required:pass (no chain required)")
	}

	// Gate C — Q8 identity check for auth classes.
	if ok, why := identitySatisfied(c, canon); !ok {
		cr.Gates = append(cr.Gates, "gate_c_identity_check:kill ("+why+")")
		cr.Verdict = VerdictScannerHit
		return cr
	}
	cr.Gates = append(cr.Gates, "gate_c_identity_check:pass")

	// Gate D — deterministic verifier oracle.
	confirmed := oracleFired(c, canon)
	if confirmed {
		cr.Gates = append(cr.Gates, "gate_d_verifier_oracle:confirmed")
	} else {
		cr.Gates = append(cr.Gates, "gate_d_verifier_oracle:not confirmed — downgrade")
	}

	// Gate E — evidence linkage (mandatory for validated_finding).
	evidenceLinked := len(c.Evidence) > 0
	if evidenceLinked {
		cr.Gates = append(cr.Gates, "gate_e_evidence_linked:pass")
	} else {
		cr.Gates = append(cr.Gates, "gate_e_evidence_linked:missing")
	}

	if confirmed && !chainBlock && evidenceLinked {
		cr.Verdict = VerdictValidated
		cr.Gates = append(cr.Gates, "verdict:validated_finding")
	} else {
		cr.Verdict = VerdictScannerHit
		cr.Gates = append(cr.Gates, "verdict:scanner_hit")
	}
	return cr
}

// killSignal ports validate_core._KILL_SIGNALS for the canary classes.
func killSignal(c Candidate, canon string) (string, bool) {
	// _kill_cors_no_creds — fires on the cors canon OR any class whose
	// name mentions cors (the Python predicate mirrors on the raw class).
	if canon == "cors" || strings.Contains(strings.ToLower(c.Class), "cors") {
		acao := stringEvidence(c, "acao")
		if (acao == "" || acao == "*") && !boolEvidence(c, "acac") {
			return "CORS without Access-Control-Allow-Credentials:true — no credentialed exfil", true
		}
		if !boolEvidence(c, "pii_exfiltrated") {
			return "CORS reflection without proof of PII exfiltration", true
		}
	}
	// _kill_nuclei_info — info-severity matches are detection, not
	// exploitation.
	if strings.EqualFold(stringEvidence(c, "nuclei_severity"), "info") {
		return "nuclei info-severity match — version detection, not exploitation", true
	}
	// _kill_ssrf_dns_only — a DNS callback without internal service data.
	if canon == "ssrf" {
		proto := strings.ToLower(stringEvidence(c, "oob_protocol"))
		if proto == "dns" && stringEvidence(c, "internal_data") == "" {
			return "SSRF DNS callback only — no internal service data returned", true
		}
	}
	return "", false
}

// chainRequiredTable is the canary copy of validate_core._CHAIN_REQUIRED.
var chainRequiredTable = map[string]string{
	"open-redirect":         "OAuth redirect_uri -> auth-code/token theft (ATO)",
	"cors":                  "credentialed request that exfiltrates user PII",
	"csrf":                  "sensitive action (funds transfer, email/password change, delete)",
	"host-header":           "password-reset email that uses the injected host",
	"self-xss":              "CSRF that triggers it on a victim",
	"subdomain-takeover":    "OAuth redirect_uri or cookie scope on the taken-over host",
	"graphql-introspection": "auth-bypass mutation or IDOR reachable via the schema",
}

func chainRequiredFor(canon string) (string, bool) {
	need, ok := chainRequiredTable[canon]
	return need, ok
}

// authClasses is validate_core._AUTH_CLASSES for the Q8 backstop.
var authClasses = map[string]bool{
	"idor": true, "auth-bypass": true, "ato": true,
}

// identitySatisfied ports validate_core._identity_satisfied.
func identitySatisfied(c Candidate, canon string) (bool, string) {
	if !authClasses[canon] {
		return true, ""
	}
	switch canon {
	case "idor":
		// A second identity (headers or identity_a) plus a victim marker.
		if (nonEmptyEvidence(c, "attacker_headers") || nonEmptyEvidence(c, "identity_a")) &&
			nonEmptyEvidence(c, "victim_marker") {
			return true, ""
		}
		return false, "idor needs a second identity + victim marker (Q8)"
	case "auth-bypass":
		if nonEmptyEvidence(c, "success_marker") {
			return true, ""
		}
		return false, "auth-bypass needs an authorized-only success marker (Q8)"
	default:
		return true, ""
	}
}

// oracleFired ports the deterministic per-class verifier oracle for the
// canary classes: the evidence captured by the prober must independently
// confirm the bug (the same re-verification discipline as
// rhodawk.tools.verifiers).
func oracleFired(c Candidate, canon string) bool {
	switch canon {
	case classReflectedXSS, classHeaderReflXSS:
		// The raw, UNESCAPED payload must be present in the response —
		// an escaped reflection (the trap) never confirms.
		return boolEvidence(c, "reflected_raw")
	case classSQLiOracle:
		// A real boolean differential between the true/false payloads.
		return boolEvidence(c, "differential") && intEvidence(c, "true_rows") > intEvidence(c, "false_rows")
	case classIDOR:
		// Cross-identity access actually observed.
		return boolEvidence(c, "cross_identity")
	case classOpenRedirect:
		// The redirect target is an absolute external URL.
		return boolEvidence(c, "absolute_external")
	case classSensitiveFile:
		// Served with 200 AND at least one secret key observed.
		return intEvidence(c, "status") == 200 && len(stringListEvidence(c, "secret_keys_observed")) > 0
	case classSSRF:
		// Internal service data actually returned in the response body.
		return boolEvidence(c, "internal_service_data")
	default:
		return false
	}
}

// canonClass normalizes a raw class name the way normalize_class does.
func canonClass(class string) string {
	s := strings.ToLower(strings.TrimSpace(class))
	s = strings.ReplaceAll(s, " ", "-")
	return s
}

// --- evidence accessors (all defensive: a missing key is a miss, never a
// panic, and never a pass) ---

func boolEvidence(c Candidate, key string) bool {
	b, ok := c.Evidence[key].(bool)
	return ok && b
}

func stringEvidence(c Candidate, key string) string {
	s, _ := c.Evidence[key].(string)
	return s
}

func intEvidence(c Candidate, key string) int {
	switch t := c.Evidence[key].(type) {
	case int:
		return t
	case int64:
		return int(t)
	case float64:
		return int(t)
	default:
		return 0
	}
}

func nonEmptyEvidence(c Candidate, key string) bool {
	return stringEvidence(c, key) != "" || boolEvidence(c, key)
}

func stringListEvidence(c Candidate, key string) []string {
	switch t := c.Evidence[key].(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
