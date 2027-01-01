package server

// finding_validation.go — POST /api/exploration/findings/{id}/validate and the
// report-ready export lock (Stage 3, PR16).
//
// The endpoint runs the vendored 5-gate non-AI validator
// (validation/rhodawk/tools/validate_core.py, invoked as
//
//      python3 -m rhodawk.tools.validate_core --finding-json - --session-dir <session> [--scope-manifest <path>]
//
// ) over a finding, persists the single JSON verdict object into
// findings.platform_validation (migration 0043) and returns it with the
// computed report_ready flag. It owns the §2.5 security contract end to end,
// mirroring PR7's scope_compile.go discipline:
//
//   - subprocess execution invariants: argv-list exec only (never `sh -c`),
//     a REDACTED environment built from scratch (never os.Environ() — the
//     DB DSN, JWT key, ARTEX_RUNNER_TOKEN and LLM API keys are structurally
//     absent), stdin carries ONLY the serialized finding JSON (no shell
//     interpolation), and process-group teardown (Setpgid + killpg,
//     finding_validation_unix.go) on timeout or client cancellation;
//   - fail-closed verdict handling: a non-zero exit, a timeout, or stdout
//     that is not a complete verdict object is HTTP 502 VALIDATION_FAILED —
//     a validated_finding verdict is never fabricated;
//   - scope authority: the task's bound compiled scope manifest (PR7/PR8)
//     is re-verified against the recorded SHA-256 and handed to the validator
//     via --scope-manifest; without a verified manifest the run proceeds
//     unscoped (scope_enforced=false → never report-ready, fail closed);
//   - the report-ready export lock (ARTEX_REQUIRE_PLATFORM_VALIDATION,
//     WithRequirePlatformValidation): when enabled, export/report requires
//     IsReportReady() (validated_finding + scope_enforced + evidence_linked)
//     and answers 422 REPORT_NOT_READY otherwise; disabled by default so
//     every upstream export flow stays byte-identical until an operator
//     opts in.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Rhodawk-AI/platform/db"
	"github.com/Rhodawk-AI/platform/sandbox"
)

const (
	// validationCodeFailed is the machine-readable "code" of every
	// fail-closed validator outcome (non-zero exit, timeout, unparsable or
	// incomplete verdict) — the caller must never see a fabricated verdict.
	validationCodeFailed      = "VALIDATION_FAILED"
	validationCodeUnavailable = "VALIDATOR_UNAVAILABLE"
	// reportCodeNotReady is the export-lock rejection code (HTTP 422).
	reportCodeNotReady = "REPORT_NOT_READY"

	// findingValidatorDefaultTimeout bounds one validation run: the
	// deterministic verifiers are single-request oracles; the default covers
	// slow targets without leaving a hung subprocess behind.
	findingValidatorDefaultTimeout = 60 * time.Second
	// A verdict is a small JSON document; anything larger is not a validator
	// output we are willing to parse.
	verdictMaxBytes = 4 << 20
	// The structured verifier input block is bounded like the other JSON
	// request payloads (64 KiB body cap discipline).
	platformVerifierMaxBytes = 64 << 10
	// Metadata-only traffic-binding references forwarded to the validator
	// (§2.5 redaction discipline: ids/roles only, never snapshot content).
	validationTrafficBindingLimit = 20
)

// FindingValidatorConfig wires POST /api/exploration/findings/{id}/validate.
// The zero value keeps the endpoint disabled (503) so a deployment without
// the validation/ bundle never spawns processes. Applied with
// WithFindingValidator.
type FindingValidatorConfig struct {
	// ValidatorRoot is the directory CONTAINING the vendored rhodawk/ python
	// package (the repo's validation/ directory). It becomes PYTHONPATH for
	// the child and is the only module source trusted for validation.
	ValidatorRoot string
	// SessionRoot is the evidence-session staging root; every validation gets
	// its own os.MkdirTemp directory under it (0700) and the validator's
	// hash-chained evidence store writes into it.
	SessionRoot string
	// PythonBin overrides the interpreter (tests inject hermetic fixture
	// runners). Empty = "python3" from PATH.
	PythonBin string
	// Timeout bounds one validation; <= 0 uses findingValidatorDefaultTimeout.
	Timeout time.Duration
	// Runner executes the validator subprocess. Nil = execFindingValidator
	// (the production argv-list/killpg runner). Tests inject capturing,
	// malformed or slow runners through this seam.
	Runner findingValidatorRunner
}

// findingValidatorRunner abstracts the subprocess execution so unit tests can
// inject stubs or drive the real vendored python module without live
// internet. Implementations must honor the §2.5 invariants (argv-list only,
// stdin = the finding JSON bytes, process-group teardown) — the production
// one enforces them; injected ones are trusted test fixtures.
type findingValidatorRunner interface {
	runValidate(ctx context.Context, dir string, env []string, argv []string, stdin []byte) (stdout []byte, stderr []byte, runErr error)
}

// WithFindingValidator wires the finding-validation endpoint (Stage 3, PR16).
func WithFindingValidator(cfg FindingValidatorConfig) Option {
	return func(s *Server) { s.findingValidator = cfg }
}

// WithRequirePlatformValidation turns the PR16 report-ready export lock on
// (ARTEX_REQUIRE_PLATFORM_VALIDATION): with it on, finding export and the
// task report require IsReportReady() per finding and answer 422
// REPORT_NOT_READY otherwise. Default off so bare &Server{} deployments and
// every upstream export test stay unchanged.
func WithRequirePlatformValidation(v bool) Option {
	return func(s *Server) { s.requirePlatformValidation = v }
}

// validationError carries the HTTP mapping of a validation failure.
type validationError struct {
	status int
	code   string
	msg    string
}

func (e *validationError) Error() string { return e.msg }

func validationErr(status int, code, msg string) *validationError {
	return &validationError{status: status, code: code, msg: msg}
}

func writeValidationErr(w http.ResponseWriter, e *validationError) {
	writeJSON(w, e.status, map[string]any{"error": e.msg, "code": e.code})
}

// reportNotReadyBody is the fixed 422 export-lock body.
type reportNotReadyBody struct {
	Error            string   `json:"error"`
	Code             string   `json:"code"`
	RejectionReasons []string `json:"rejection_reasons"`
}

func writeReportNotReady(w http.ResponseWriter, reasons []string) {
	if reasons == nil {
		reasons = []string{}
	}
	writeJSON(w, http.StatusUnprocessableEntity, reportNotReadyBody{
		Error:            "finding is not report-ready: platform validation did not pass all gates (status=validated_finding, scope_enforced, evidence_linked)",
		Code:             reportCodeNotReady,
		RejectionReasons: reasons,
	})
}

// findingValidatorEnv is the REDACTED child environment: a fixed allowlist
// built from scratch — os.Environ() is NEVER forwarded, so the DB DSN, JWT
// key, ARTEX_RUNNER_TOKEN, LLM API keys and everything else the server
// process carries are structurally absent from the validator process. The
// `forward` map carries the ONLY image-provided values the DOM-XSS verifier
// needs: PLAYWRIGHT_BROWSERS_PATH (the shared single-Chromium directory,
// /opt/ms-playwright in the image) and ARTEX_VALIDATOR_TIMEOUT (the numeric
// whole-seconds budget that also bounds the browser sweep). Both are
// non-secret infrastructure values; everything else stays out. HOME keeps
// pointing at the 0700 session dir and XDG_CACHE_HOME at the session tmp so
// Chromium's per-user cache and singleton locks are writable under any UID
// and cannot collide between concurrent validations.
func findingValidatorEnv(path, validatorRoot, session, tmpDir string, forward map[string]string) []string {
	env := []string{
		"PATH=" + path,
		"HOME=" + session,
		"TMPDIR=" + tmpDir,
		"XDG_CACHE_HOME=" + tmpDir,
		"PYTHONPATH=" + validatorRoot,
		"PYTHONNOUSERSITE=1",
		"PYTHONDONTWRITEBYTECODE=1",
		"LC_ALL=C.UTF-8",
		"LANG=C.UTF-8",
	}
	for _, key := range []string{"PLAYWRIGHT_BROWSERS_PATH", "ARTEX_VALIDATOR_TIMEOUT"} {
		if v, ok := forward[key]; ok && strings.TrimSpace(v) != "" {
			env = append(env, key+"="+v)
		}
	}
	return env
}

// validatorVerdict is the strict on-the-wire verdict contract: every field
// the report gate depends on must be PRESENT (pointer types) — a verdict
// missing any of them is incomplete and fails closed (502), never stored.
type validatorVerdict struct {
	Status                *string          `json:"status"`
	GateVerdict           *string          `json:"gate_verdict"`
	TechnicallyConfirmed  *bool            `json:"technically_confirmed"`
	ChainRequiredUnproven *bool            `json:"chain_required_unproven"`
	ScopeEnforced         *bool            `json:"scope_enforced"`
	EvidenceLinked        *bool            `json:"evidence_linked"`
	RejectionReasons      []string         `json:"rejection_reasons"`
	VerifierTrace         []map[string]any `json:"verifier_trace"`
}

// parseValidatorVerdict parses the validator's stdout JSON verdict. The child
// may log to stderr; stdout must be EXACTLY one JSON object (plus surrounding
// whitespace). Missing verification-critical fields are an error (fail
// closed) — the caller answers 502 VALIDATION_FAILED.
func parseValidatorVerdict(stdout []byte) (*db.PlatformValidation, error) {
	trimmed := bytes.TrimSpace(stdout)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("validator did not print a JSON verdict object")
	}
	if len(trimmed) > verdictMaxBytes {
		return nil, errors.New("validator verdict exceeds the size cap")
	}
	var v validatorVerdict
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return nil, fmt.Errorf("verdict is not valid JSON: %w", err)
	}
	if v.Status == nil || strings.TrimSpace(*v.Status) == "" {
		return nil, errors.New("verdict is missing status")
	}
	if v.GateVerdict == nil || strings.TrimSpace(*v.GateVerdict) == "" {
		return nil, errors.New("verdict is missing gate_verdict")
	}
	if v.TechnicallyConfirmed == nil || v.ChainRequiredUnproven == nil ||
		v.ScopeEnforced == nil || v.EvidenceLinked == nil {
		return nil, errors.New("verdict is missing one of the gate booleans (technically_confirmed/chain_required_unproven/scope_enforced/evidence_linked)")
	}
	pv := &db.PlatformValidation{
		Status:                strings.TrimSpace(*v.Status),
		GateVerdict:           strings.TrimSpace(*v.GateVerdict),
		TechnicallyConfirmed:  *v.TechnicallyConfirmed,
		ChainRequiredUnproven: *v.ChainRequiredUnproven,
		ScopeEnforced:         *v.ScopeEnforced,
		EvidenceLinked:        *v.EvidenceLinked,
		RejectionReasons:      v.RejectionReasons,
		VerifierTrace:         v.VerifierTrace,
	}
	if pv.RejectionReasons == nil {
		pv.RejectionReasons = []string{}
	}
	if pv.VerifierTrace == nil {
		pv.VerifierTrace = []map[string]any{}
	}
	return pv, nil
}

// extractPlatformVerifierInput pulls the machine-readable verifier input the
// reporter may embed in the finding's evidence field: evidence that parses as
// a JSON object with a top-level "platform_verifier" object supplies extra
// verifier fields (oob_payloads, oob_interactions, markers, success_marker,
// attacker_headers, victim_marker, chain_proven, pii_exfiltrated, ...).
// Free-text evidence carries no block, and a malformed block is ignored (the
// gate itself then decides the verdict). The block cannot override the
// finding's identity (class/severity/summary) — see buildValidatorFindingJSON.
func extractPlatformVerifierInput(evidence string) map[string]any {
	if strings.TrimSpace(evidence) == "" || strings.TrimSpace(evidence)[0] != '{' {
		return nil
	}
	if len(evidence) > platformVerifierMaxBytes {
		// Oversized evidence is free text by definition; the structured block
		// contract is a small machine-readable document.
		return nil
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(evidence), &doc); err != nil {
		return nil
	}
	raw, ok := doc["platform_verifier"]
	if !ok {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil
	}
	return m
}

// corsHeadValues derives the Gate A inputs (acao / acac) from a bound proof
// response head — the trusted traffic artifact, not a reporter-supplied
// claim. Read as: ACAO's value ("" when the header is absent) and whether
// Access-Control-Allow-Credentials is present and true.
func corsHeadValues(respHead string) (acao string, acacTrue bool) {
	text := strings.TrimSpace(respHead)
	if text == "" {
		return "", false
	}
	// Strip the status line, then parse the MIME header block.
	if idx := strings.IndexByte(text, '\n'); idx >= 0 && strings.HasPrefix(strings.ToUpper(text), "HTTP/") {
		text = text[idx+1:]
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "access-control-allow-origin":
			acao = strings.TrimSpace(value)
		case "access-control-allow-credentials":
			acacTrue = strings.EqualFold(strings.TrimSpace(value), "true")
		}
	}
	return acao, acacTrue
}

// buildValidatorFindingJSON assembles the finding JSON object handed to the
// validator on stdin. Field precedence is identity-first: (1) the structured
// platform_verifier block from the evidence field (verifier-only inputs),
// (2) the finding row's own identity (never overridable by the block),
// (3) for CORS findings the Gate A acao/acac inputs derived from the bound
// proof response head — a reporter claim can never conjure
// Access-Control-Allow-Credentials:true without bound traffic, and a CORS
// finding without bound proof traffic runs Gate A with no acao at all
// (kill — fail closed).
func buildValidatorFindingJSON(f *db.DBFinding, evidenceURL string, structured map[string]any, corsProof corsProofInput, bindings []map[string]any) ([]byte, error) {
	m := make(map[string]any, 16)
	// 1) structured verifier input (oob payloads/interactions, markers, ...).
	for k, v := range structured {
		m[k] = v
	}
	// 2) identity fields from the findings row win over the block.
	m["vuln_class"] = f.VulnClass
	m["name"] = f.Name
	m["severity"] = f.Severity
	m["summary"] = f.Summary
	m["evidence_text"] = f.Evidence
	if evidenceURL != "" {
		m["url"] = evidenceURL
		m["endpoint"] = evidenceURL
	}
	// 3) Gate A CORS inputs from the bound proof head (trusted artifact).
	if db.IsCORSFinding(f.VulnClass) {
		delete(m, "acao")
		delete(m, "acac")
		if corsProof.hasProof {
			if corsProof.acao != "" {
				m["acao"] = corsProof.acao
			}
			if corsProof.acacTrue {
				m["acac"] = "true"
			}
		}
	}
	// 4) bound traffic rows (finding_traffic_bindings), metadata only — the
	// ids/roles/positions let the validator's hash-chained evidence record
	// reference exactly the snapshots the finding is bound to. The snapshots'
	// request/response heads stay in Postgres behind their own access
	// controls and are deliberately NOT forwarded: they can carry credentials
	// (Cookie, Authorization), and the §2.5 redaction contract forbids
	// forwarding anything secret into a subprocess environment.
	if len(bindings) > 0 {
		m["traffic_bindings"] = bindings
	}
	return json.Marshal(m)
}

// findingTrafficBindingsForValidation lists the finding's bound traffic rows
// as metadata-only references for the validator's evidence record. Bounded to
// the first validationTrafficBindingLimit rows (a finding never needs more
// for provenance, and the stdin payload stays small); a read failure is
// logged and yields nil — the binding references are provenance metadata, so
// a transient read problem must not break validation (the gates themselves
// never depended on them).
func (s *Server) findingTrafficBindingsForValidation(ctx context.Context, findingID int64) []map[string]any {
	if s.m == nil || s.m.pg == nil {
		return nil
	}
	ft, err := s.m.pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		log.Printf("[validation] finding %d: listing traffic bindings failed (continuing without them): %v", findingID, err)
		return nil
	}
	if ft == nil || len(ft.Bindings) == 0 {
		return nil
	}
	bound := ft.Bindings
	if len(bound) > validationTrafficBindingLimit {
		bound = bound[:validationTrafficBindingLimit]
	}
	out := make([]map[string]any, 0, len(bound))
	for _, b := range bound {
		out = append(out, map[string]any{
			"id":          b.ID,
			"snapshot_id": b.SnapshotID,
			"role":        b.Role,
			"position":    b.Position,
		})
	}
	return out
}

// corsProofInput carries the Gate A inputs derived from the finding's bound
// proof traffic.
type corsProofInput struct {
	hasProof bool
	acao     string
	acacTrue bool
}

// findingValidationResponse is the POST /validate 200 body.
type findingValidationResponse struct {
	FindingID          string                 `json:"finding_id"`
	PlatformValidation *db.PlatformValidation `json:"platform_validation"`
	ReportReady        bool                   `json:"report_ready"`
}

// validateFinding handles POST /api/exploration/findings/{id}/validate.
func (s *Server) validateFinding(w http.ResponseWriter, r *http.Request) {
	cfg := s.findingValidator
	if cfg.ValidatorRoot == "" || cfg.SessionRoot == "" {
		// Not wired up in this deployment: fail closed, spawn nothing.
		writeValidationErr(w, validationErr(http.StatusServiceUnavailable, validationCodeUnavailable,
			"platform validator is not configured on this deployment"))
		return
	}
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad finding id")
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "backend not ready")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if f == nil {
		writeErr(w, http.StatusNotFound, "finding not found")
		return
	}

	raw, verr := s.runFindingValidation(r.Context(), cfg, f)
	if verr != nil {
		writeValidationErr(w, verr)
		return
	}
	pv, err := parseValidatorVerdict(raw)
	if err != nil {
		writeValidationErr(w, validationErr(http.StatusBadGateway, validationCodeFailed, "validator verdict could not be verified: "+err.Error()))
		return
	}
	if err := s.m.pg.SetFindingPlatformValidation(r.Context(), id, json.RawMessage(bytes.TrimSpace(raw))); err != nil {
		writeValidationErr(w, validationErr(http.StatusInternalServerError, validationCodeFailed, "verdict could not be persisted: "+err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, findingValidationResponse{
		FindingID:          strconv.FormatInt(id, 10),
		PlatformValidation: pv,
		ReportReady:        pv.IsReportReady(),
	})
}

// runFindingValidation is the shared validation core: build the finding JSON,
// resolve the task's verified scope manifest, run the validator subprocess in
// a fresh evidence-session directory, and return the raw verdict document.
// The verdict is parsed and persisted by the callers (the HTTP handler maps
// errors to responses; the auto-trigger logs them).
func (s *Server) runFindingValidation(ctx context.Context, cfg FindingValidatorConfig, f *db.DBFinding) ([]byte, *validationError) {
	pythonBin := cfg.PythonBin
	if pythonBin == "" {
		pythonBin = "python3"
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = findingValidatorDefaultTimeout
	}
	runner := cfg.Runner
	if runner == nil {
		runner = execFindingValidator{}
	}

	// Bound evidence URL + Gate A CORS inputs from the proof traffic.
	evidenceURL := ""
	corsProof := corsProofInput{}
	if tr, err := s.m.pg.GetFindingTraffic(ctx, f.ID); err == nil && tr != nil {
		for _, b := range tr.Bindings {
			if b.Snapshot.URL != "" && evidenceURL == "" {
				evidenceURL = b.Snapshot.URL
			}
			if !db.IsCORSFinding(f.VulnClass) {
				continue
			}
			if b.Role == "proof" || b.Role == "verification" {
				acao, acac := corsHeadValues(b.Snapshot.RespHead)
				corsProof = corsProofInput{hasProof: true, acao: acao, acacTrue: acac}
				break
			}
		}
	} else if err != nil {
		return nil, validationErr(http.StatusBadGateway, validationCodeFailed,
			"bound evidence could not be read: "+err.Error())
	}

	manifest, merr := s.taskScopeManifestForValidation(ctx, f.TaskID)
	if merr != nil {
		// A bound manifest that fails re-verification is tampering (PR8/PR9
		// discipline). The validation still runs — but unscoped, so the
		// verdict can never become report-ready (fail closed, zero fallback).
		log.Printf("[validation] finding %d: bound scope manifest rejected: %v", f.ID, merr)
		manifest = nil
	}

	structured := extractPlatformVerifierInput(f.Evidence)
	findingJSON, err := buildValidatorFindingJSON(f, evidenceURL, structured, corsProof,
		s.findingTrafficBindingsForValidation(ctx, f.ID))
	if err != nil {
		return nil, validationErr(http.StatusInternalServerError, validationCodeFailed,
			"finding JSON could not be built")
	}

	// Isolated per-validation evidence-session directory — 0700 enforced
	// explicitly (os.MkdirTemp's mode is umask-dependent). Kept on success
	// (it IS the hash-chained evidence trail), removed on failure.
	session, err := os.MkdirTemp(cfg.SessionRoot, "validate-")
	if err != nil {
		return nil, validationErr(http.StatusInternalServerError, validationCodeFailed,
			"cannot create the validator session directory")
	}
	if err := os.Chmod(session, 0o700); err != nil {
		os.RemoveAll(session)
		return nil, validationErr(http.StatusInternalServerError, validationCodeFailed,
			"cannot seal the validator session directory")
	}
	failed := true
	defer func() {
		if failed {
			os.RemoveAll(session)
		}
	}()
	tmpDir := filepath.Join(session, "tmp")
	if err := os.Mkdir(tmpDir, 0o700); err != nil {
		return nil, validationErr(http.StatusInternalServerError, validationCodeFailed,
			"cannot prepare the validator session directory")
	}

	argv := []string{pythonBin, "-m", "rhodawk.tools.validate_core",
		"--finding-json", "-", "--session-dir", session}
	if manifest != nil {
		manifestPath := filepath.Join(session, "scope_manifest.json")
		if werr := os.WriteFile(manifestPath, manifest, 0o644); werr != nil {
			return nil, validationErr(http.StatusInternalServerError, validationCodeFailed,
				"cannot stage the scope manifest for validation")
		}
		argv = append(argv, "--scope-manifest", manifestPath)
	}
	env := findingValidatorEnv(os.Getenv("PATH"), cfg.ValidatorRoot, session, tmpDir, map[string]string{
		"PLAYWRIGHT_BROWSERS_PATH": os.Getenv("PLAYWRIGHT_BROWSERS_PATH"),
		"ARTEX_VALIDATOR_TIMEOUT":  os.Getenv("ARTEX_VALIDATOR_TIMEOUT"),
	})

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stdout, stderr, runErr := runner.runValidate(ctx, session, env, argv, findingJSON)
	if runErr != nil {
		if ctx.Err() != nil {
			// Cancelled client or deadline: the runner already tore down the
			// whole process group; nothing leaks.
			return nil, validationErr(http.StatusBadGateway, validationCodeFailed,
				"validator did not finish in time (process group killed)")
		}
		snippet := strings.TrimSpace(string(stderr))
		if len(snippet) > 400 {
			snippet = snippet[:400]
		}
		if snippet == "" {
			snippet = runErr.Error()
		}
		return nil, validationErr(http.StatusBadGateway, validationCodeFailed,
			"validator run failed: "+snippet)
	}

	raw := bytes.TrimSpace(stdout)
	if _, err := parseValidatorVerdict(raw); err != nil {
		return nil, validationErr(http.StatusBadGateway, validationCodeFailed,
			"validator verdict could not be verified: "+err.Error())
	}
	failed = false
	return raw, nil
}

// taskScopeManifestForValidation resolves the finding task's bound compiled
// scope manifest and re-verifies its staged artifact against the recorded
// SHA-256 (PR8 binding discipline, shared verifyStagedManifestForBinding).
// Returns nil bytes when the task has no binding (unscoped run — the verdict
// can never become report-ready).
func (s *Server) taskScopeManifestForValidation(ctx context.Context, taskID *int64) ([]byte, error) {
	if taskID == nil || *taskID <= 0 || s.m == nil || s.m.pg == nil {
		return nil, nil
	}
	var manifestID string
	if err := s.m.pg.QueryRowContext(ctx,
		`SELECT COALESCE(scope_manifest_id,'') FROM tasks WHERE id=$1 AND deleted_at IS NULL`,
		*taskID).Scan(&manifestID); err != nil {
		return nil, fmt.Errorf("task scope manifest binding: %w", err)
	}
	manifestID = strings.TrimSpace(manifestID)
	if manifestID == "" {
		return nil, nil
	}
	row, err := s.m.pg.GetScopeManifest(manifestID)
	if err != nil {
		return nil, fmt.Errorf("task scope manifest %s: %w", manifestID, err)
	}
	if row == nil {
		return nil, fmt.Errorf("task scope manifest %s: bound manifest row is missing", manifestID)
	}
	if err := verifyStagedManifestForBinding(row, s.scopeCompiler.StageRoot); err != nil {
		return nil, fmt.Errorf("task scope manifest %s: %w", manifestID, err)
	}
	rel := row.Path // re-checked by verifyStagedManifestForBinding: relative, clean, no ".."
	raw, err := os.ReadFile(filepath.Join(s.scopeCompiler.StageRoot, rel))
	if err != nil {
		return nil, fmt.Errorf("task scope manifest %s: staged read failed: %w", manifestID, err)
	}
	if _, err := sandbox.VerifyManifestBytes(raw); err != nil {
		return nil, fmt.Errorf("task scope manifest %s: %w", manifestID, err)
	}
	return raw, nil
}

// findingValidatorConfigured reports whether the validation endpoint is wired.
func (s *Server) findingValidatorConfigured() bool {
	return s.findingValidator.ValidatorRoot != "" && s.findingValidator.SessionRoot != ""
}

// autoValidateFinding is the best-effort PR16 auto-trigger: after a finding
// reaches verification_status='verified' with the validator wired, run the
// 5-gate validation in the background so platform_validation is populated
// automatically. Best-effort by contract: failures are logged, never fail
// the report save, and the session/verdict state machine stays consistent
// (a failed run leaves the previous verdict untouched).
func (s *Server) autoValidateFinding(findingID int64) {
	if !s.findingValidatorConfigured() || s.m == nil || s.m.pg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), s.validatorTimeout())
	defer cancel()
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil {
		log.Printf("[validation] auto finding %d: load failed: %v", findingID, err)
		return
	}
	raw, verr := s.runFindingValidation(ctx, s.findingValidator, f)
	if verr != nil {
		log.Printf("[validation] auto finding %d: %s", findingID, verr.Error())
		return
	}
	if _, err := parseValidatorVerdict(raw); err != nil {
		log.Printf("[validation] auto finding %d: verdict unparsable: %v", findingID, err)
		return
	}
	if err := s.m.pg.SetFindingPlatformValidation(ctx, findingID, json.RawMessage(raw)); err != nil {
		log.Printf("[validation] auto finding %d: persist failed: %v", findingID, err)
		return
	}
	log.Printf("[validation] auto finding %d: platform validation recorded", findingID)
}

func (s *Server) validatorTimeout() time.Duration {
	if t := s.findingValidator.Timeout; t > 0 {
		return t
	}
	return findingValidatorDefaultTimeout
}

// filterReportReady applies the PR16 export lock to a finding slice.
// Returns the report-ready findings and the blocked ones (with the first
// blocked verdict's rejection reasons, for the 422 body).
func filterReportReady(fs []*db.DBFinding) (ready, blocked []*db.DBFinding, blockReasons []string) {
	for _, f := range fs {
		if f.ReportReady() {
			ready = append(ready, f)
			continue
		}
		blocked = append(blocked, f)
		if len(blockReasons) == 0 && f.PlatformValidation != nil && len(f.PlatformValidation.RejectionReasons) > 0 {
			blockReasons = f.PlatformValidation.RejectionReasons
		}
	}
	return ready, blocked, blockReasons
}

// applyExportReportReadyGate is the PR16 lock for GET
// /api/exploration/findings/export. A specific-finding export (scope=selected)
// failing the gate is a 422; a filtered/batch export excludes non-ready
// findings and answers 422 only when ZERO findings qualify and at least one
// was blocked (clearly reporting the blocked reasons). Returns ok=false after
// writing the response when the request must stop.
func applyExportReportReadyGate(w http.ResponseWriter, requireGate bool, fs []*db.DBFinding, specificIDs bool) ([]*db.DBFinding, bool) {
	if !requireGate {
		return fs, true
	}
	ready, blocked, reasons := filterReportReady(fs)
	if specificIDs {
		if len(blocked) > 0 {
			writeReportNotReady(w, reasons)
			return nil, false
		}
		return ready, true
	}
	if len(ready) == 0 && len(blocked) > 0 {
		writeReportNotReady(w, reasons)
		return nil, false
	}
	return ready, true
}
