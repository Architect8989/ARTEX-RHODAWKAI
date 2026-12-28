package server

// scope_authority.go — task scope authority (Stage 2, PR8).
//
// PR7 made compiled scope manifests verifiable; PR8 makes them AUTHORITATIVE:
//
//   - POST /api/scope/compile persists every verified manifest (scope_manifests,
//     migration 0041) and returns its id;
//   - POST /api/tasks and PATCH /api/tasks/{id} accept scope_manifest_id (bind
//     the task to one manifest) or scope_opt_out + scope_opt_out_reason (record
//     an explicit operator opt-out);
//   - with ARTEX_REQUIRE_SCOPE_MANIFEST (WithRequireScopeManifest, default off
//     so every upstream task-creation test stays green), creating a task with
//     neither a valid manifest binding nor a recorded opt-out is refused with
//     HTTP 422 {"error": ..., "code": "SCOPE_REQUIRED"};
//   - binding re-verifies the staged artifact under os.Root containment against
//     the row's manifest_sha256 — any missing file or hash disagreement is
//     HTTP 502 SCOPE_COMPILER_TAMPERED (fail closed, zero fallback);
//   - the sandbox run info (PR9) loads the same staged bytes for the PEP boot
//     path, so the per-task PEP enforces exactly the bound manifest.

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Rhodawk-AI/platform/db"
	"github.com/Rhodawk-AI/platform/sandbox"
)

// scopeCodeRequired is the machine-readable code of the PR8 enforcement: the
// deployment requires a compiled manifest binding (or a recorded opt-out) and
// the request carries neither.
const scopeCodeRequired = "SCOPE_REQUIRED"

// WithRequireScopeManifest turns the PR8 creation gate on: POST /api/tasks
// without a scope_manifest_id and without a recorded opt-out answers 422
// SCOPE_REQUIRED. Default off (nil-request compatibility); compose enables it
// when PEP mode is active (ARTEX_REQUIRE_SCOPE_MANIFEST).
func WithRequireScopeManifest(v bool) Option {
	return func(s *Server) { s.requireScopeManifest = v }
}

// scopeAuthorityError carries the HTTP mapping of a binding failure.
type scopeAuthorityError struct {
	status int
	code   string
	msg    string
}

func (e *scopeAuthorityError) Error() string { return e.msg }

func scopeAuthErr(status int, code, msg string) *scopeAuthorityError {
	return &scopeAuthorityError{status: status, code: code, msg: msg}
}

// writeScopeAuthorityErr emits the fixed {"error", "code"} body.
func writeScopeAuthorityErr(w http.ResponseWriter, e *scopeAuthorityError) {
	writeScopeCompileErr(w, e.status, e.code, e.msg)
}

// requireDB answers on behalf of handlers that need the store when none is
// configured (DB-free unit tests and unwired deployments).
func (s *Server) scopeAuthorityDB() (*db.DB, *scopeAuthorityError) {
	if s.m == nil || s.m.pg == nil {
		return nil, scopeAuthErr(http.StatusServiceUnavailable, scopeCodeUnavailable,
			"scope manifests require a configured database")
	}
	return s.m.pg, nil
}

// resolveScopeManifestRow looks the manifest id up and re-verifies its staged
// artifact under os.Root containment of the compile staging root. Unknown id →
// 404; anything suspicious about the staged file → 502 SCOPE_COMPILER_TAMPERED.
func (s *Server) resolveScopeManifestRow(pg *db.DB, manifestID string) (*db.ScopeManifest, *scopeAuthorityError) {
	row, err := pg.GetScopeManifest(manifestID)
	if err != nil {
		return nil, scopeAuthErr(http.StatusInternalServerError, scopeCodeFailed,
			"scope manifest lookup failed")
	}
	if row == nil {
		return nil, scopeAuthErr(http.StatusNotFound, scopeCodeFailed,
			"scope manifest not found")
	}
	if err := verifyStagedManifestForBinding(row, s.scopeCompiler.StageRoot); err != nil {
		return nil, scopeAuthErr(http.StatusBadGateway, scopeCodeTampered,
			"bound scope manifest failed verification")
	}
	return row, nil
}

// verifyStagedManifestForBinding is the PR8 binding-side re-verification: the
// same os.Root + VerifyManifestBytes discipline the sandbox boot path (PR9)
// uses, so a manifest the API accepts is byte-identical to the one the PEP
// later enforces.
func verifyStagedManifestForBinding(row *db.ScopeManifest, stageRoot string) error {
	if row.ManifestSHA256 == "" || len(row.ManifestSHA256) != 64 {
		return errors.New("row has no full 64-hex manifest_sha256")
	}
	if stageRoot == "" {
		return errors.New("scope manifest staging is not configured")
	}
	rel := row.Path
	if rel == "" || filepath.IsAbs(rel) || rel == "." || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) ||
		filepath.Clean(rel) != rel {
		return errors.New("row carries an unsafe staged path")
	}
	root, err := os.OpenRoot(stageRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	// Lstat does not follow the final component: a symlink planted in the
	// staging tree is not a manifest.
	lfi, err := root.Lstat(rel)
	if err != nil {
		return err
	}
	if !lfi.Mode().IsRegular() || lfi.Size() <= 0 || lfi.Size() > sandbox.MaxScopeManifestBytes {
		return errors.New("staged file is not a manifest-sized regular file")
	}
	f, err := root.Open(rel)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	sha, err := sandbox.VerifyManifestBytes(raw)
	if err != nil {
		return err
	}
	if !strings.EqualFold(sha, row.ManifestSHA256) {
		return errors.New("staged hash does not match the recorded manifest_sha256")
	}
	return nil
}

// createScopeAuthority validates the optional scope fields of a task create
// request against the PR8 authority rules and returns what the store should
// persist. It writes the HTTP error itself and returns ok=false when the
// request must stop.
func (s *Server) createScopeAuthority(w http.ResponseWriter, r *http.Request, req *createTaskReq) (db.TaskScopeAuthority, bool) {
	reason := strings.TrimSpace(req.ScopeOptOutReason)
	manifestID := strings.TrimSpace(req.ScopeManifestID)
	out := db.TaskScopeAuthority{
		OptOut: req.ScopeOptOut,
		Reason: reason,
		By:     s.approver(r),
	}
	pg, dbErr := s.scopeAuthorityDB()
	if manifestID == "" && !req.ScopeOptOut {
		// Neither authority requested: only the creation gate decides.
		if s.requireScopeManifest {
			writeScopeCompileErr(w, http.StatusUnprocessableEntity, scopeCodeRequired,
				"this deployment requires a compiled scope manifest (scope_manifest_id) or a recorded opt-out (scope_opt_out + scope_opt_out_reason)")
			return db.TaskScopeAuthority{}, false
		}
		if dbErr != nil {
			return db.TaskScopeAuthority{}, true // no authority, no DB needed
		}
		return db.TaskScopeAuthority{}, true
	}
	if dbErr != nil {
		writeScopeAuthorityErr(w, dbErr)
		return db.TaskScopeAuthority{}, false
	}
	if manifestID != "" && req.ScopeOptOut {
		writeScopeAuthorityErr(w, scopeAuthErr(http.StatusBadRequest, scopeCodeFailed,
			"a scope manifest binding and a scope opt-out are mutually exclusive"))
		return db.TaskScopeAuthority{}, false
	}
	if req.ScopeOptOut {
		if reason == "" {
			writeScopeAuthorityErr(w, scopeAuthErr(http.StatusBadRequest, scopeCodeFailed,
				"scope_opt_out_reason is required when scope_opt_out is true"))
			return db.TaskScopeAuthority{}, false
		}
		out.OptOut, out.ManifestID = true, ""
		return out, true
	}
	row, err := s.resolveScopeManifestRow(pg, manifestID)
	if err != nil {
		writeScopeAuthorityErr(w, err)
		return db.TaskScopeAuthority{}, false
	}
	// L3 split-brain guard: every seeded target (goal host, whitelisted
	// intercept rules, credential domains) must sit inside the manifest the
	// task is about to be bound to, checked BEFORE the task row exists. A
	// bound task whose own targets the PEP would refuse is rejected here with
	// 422 TARGET_OUTSIDE_MANIFEST instead of failing (or worse, silently
	// retrying) once the run starts.
	if err := s.checkCreateTaskTargetsAgainstManifest(req, row); err != nil {
		writeScopeCompileErr(w, http.StatusUnprocessableEntity, scopeCodeTargetOutside,
			err.Error())
		return db.TaskScopeAuthority{}, false
	}
	out.ManifestID = row.ID
	out.OptOut = false
	out.Reason, out.By = "", ""
	return out, true
}

// stagedManifestForTargetCheck re-reads the bound manifest's staged artifact
// (the exact os.Root + VerifyManifestBytes + hash discipline
// verifyStagedManifestForBinding uses) and parses it, so target validation
// judges the SAME bytes the PEP will later enforce.
func stagedManifestForTargetCheck(row *db.ScopeManifest, stageRoot string) (*sandbox.CompiledScopeManifest, error) {
	if row.ManifestSHA256 == "" || len(row.ManifestSHA256) != 64 {
		return nil, errors.New("row has no full 64-hex manifest_sha256")
	}
	if stageRoot == "" {
		return nil, errors.New("scope manifest staging is not configured")
	}
	rel := row.Path
	if rel == "" || filepath.IsAbs(rel) || rel == "." || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) ||
		filepath.Clean(rel) != rel {
		return nil, errors.New("row carries an unsafe staged path")
	}
	root, err := os.OpenRoot(stageRoot)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	lfi, err := root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !lfi.Mode().IsRegular() || lfi.Size() <= 0 || lfi.Size() > sandbox.MaxScopeManifestBytes {
		return nil, errors.New("staged file is not a manifest-sized regular file")
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	sha, err := sandbox.VerifyManifestBytes(raw)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(sha, row.ManifestSHA256) {
		return nil, errors.New("staged hash does not match the recorded manifest_sha256")
	}
	return sandbox.ParseCompiledManifest(raw)
}

// taskSeedTarget is one seeded target with its provenance, for the 422 body.
type taskSeedTarget struct {
	Source string // goal | intercept_rule | credential
	Kind   string // intercept-rule kind when Source == "intercept_rule"
	Value  string
}

// collectCreateTaskSeedTargets gathers the request's seeded targets in
// deterministic order: the goal's primary host (only when the task would
// actually seed it — company-scoped tasks do not), the whitelisted
// intercept rules, and the credential domains. block rules are skipped: they
// narrow what the task may touch, they never widen it.
func collectCreateTaskSeedTargets(req *createTaskReq) []taskSeedTarget {
	targets := make([]taskSeedTarget, 0, 1+len(req.InterceptRules)+len(req.Credentials))
	if len(req.CompanyIDs) == 0 {
		androidTask := strings.EqualFold(req.CoverageProfile, "android_apk")
		if _, value, targetURL, ok := parseInitialGoalTarget(req.Goal, nil, androidTask); ok {
			v := targetURL
			if strings.TrimSpace(v) == "" {
				v = value
			}
			targets = append(targets, taskSeedTarget{Source: "goal", Value: v})
		}
	}
	for _, rule := range req.InterceptRules {
		if rule.Action != "allow" || strings.TrimSpace(rule.Pattern) == "" {
			continue
		}
		targets = append(targets, taskSeedTarget{Source: "intercept_rule", Kind: rule.Kind, Value: rule.Pattern})
	}
	for _, c := range req.Credentials {
		if strings.TrimSpace(c.Domain) == "" {
			continue
		}
		targets = append(targets, taskSeedTarget{Source: "credential", Value: c.Domain})
	}
	return targets
}

// checkTaskSeedTargetsAgainstManifest is the L3 core: the first seeded target
// outside the bound manifest is returned as the 422 reason; nil error = every
// seeded target is inside the manifest (or there are none to check).
func checkTaskSeedTargetsAgainstManifest(manifest *sandbox.CompiledScopeManifest, targets []taskSeedTarget) error {
	judge := newScopeManifestJudge(&ManifestPatterns{
		Allow:   manifest.AllowPatterns,
		Exclude: manifest.ExcludePatterns,
	})
	for _, t := range targets {
		var in bool
		var reason string
		if t.Source == "intercept_rule" {
			in, reason = judge.rulePatternInScope(t.Kind, t.Value)
		} else {
			in, reason = judge.targetInScope(t.Value)
		}
		if !in {
			return fmt.Errorf("seeded target %q (%s) is outside the bound scope manifest: %s",
				t.Value, t.Source, reason)
		}
	}
	return nil
}

// checkCreateTaskTargetsAgainstManifest runs the L3 guard on a create request
// against the freshly resolved bound manifest row.
func (s *Server) checkCreateTaskTargetsAgainstManifest(req *createTaskReq, row *db.ScopeManifest) error {
	manifest, err := stagedManifestForTargetCheck(row, s.scopeCompiler.StageRoot)
	if err != nil {
		// The staged artifact was just verified by resolveScopeManifestRow;
		// failing to re-read/parse it now is a tamper-grade inconsistency and
		// fails closed (502, same code family as the binding verifier).
		return scopeAuthErr(http.StatusBadGateway, scopeCodeTampered,
			"bound scope manifest could not be loaded for target validation")
	}
	return checkTaskSeedTargetsAgainstManifest(manifest, collectCreateTaskSeedTargets(req))
}

// taskPersistedSeedTargets loads a task's already-seeded targets from the
// store (its goal's primary host — parsed exactly like the creation-time
// seeding — enabled whitelisted intercept rules, credential domains) for
// rebind validation.
func (s *Server) taskPersistedSeedTargets(pg *db.DB, taskID int64) ([]taskSeedTarget, error) {
	targets := make([]taskSeedTarget, 0, 3)
	taskIDStr := strconv.FormatInt(taskID, 10)
	if t, ok := s.m.Task(taskIDStr); ok && t != nil && strings.TrimSpace(t.Goal) != "" {
		androidTask := strings.EqualFold(t.CoverageProfile, "android_apk")
		if _, value, targetURL, ok := parseInitialGoalTarget(t.Goal, nil, androidTask); ok {
			v := targetURL
			if strings.TrimSpace(v) == "" {
				v = value
			}
			targets = append(targets, taskSeedTarget{Source: "goal", Value: v})
		}
	}
	rules, err := pg.Assets().ListTaskInterceptRules(taskID)
	if err != nil {
		return nil, err
	}
	for _, rule := range rules {
		if rule.Action != "allow" || !rule.Enabled || strings.TrimSpace(rule.Pattern) == "" {
			continue
		}
		targets = append(targets, taskSeedTarget{Source: "intercept_rule", Kind: rule.Kind, Value: rule.Pattern})
	}
	creds, err := pg.TaskCredentials(taskID)
	if err != nil {
		return nil, err
	}
	for _, c := range creds {
		if strings.TrimSpace(c.Domain) == "" {
			continue
		}
		targets = append(targets, taskSeedTarget{Source: "credential", Value: c.Domain})
	}
	return targets, nil
}

// scopePatchAuthority validates the optional scope fields of a metadata patch.
// nil fields mean "leave unchanged" (patch semantics). taskID is the task id
// being patched (used to re-validate its persisted seeded targets against a
// NEW binding — a rebind that orphans the task's own targets is the same
// split-brain the creation guard rejects). Returns the resolved patch fields
// to persist plus ok=false after writing the HTTP error.
func (s *Server) scopePatchAuthority(w http.ResponseWriter, r *http.Request, taskID string, req *taskScopePatchReq) (*db.TaskPatch, bool) {
	patch := &db.TaskPatch{}
	nothing := req.ScopeManifestID == nil && req.ScopeOptOut == nil && req.ScopeOptOutReason == nil
	if nothing {
		return nil, true
	}
	pg, dbErr := s.scopeAuthorityDB()
	// Validation that needs no DB happens first (patch-shape errors are 400).
	if req.ScopeManifestID != nil && req.ScopeOptOut != nil && *req.ScopeOptOut {
		writeScopeAuthorityErr(w, scopeAuthErr(http.StatusBadRequest, scopeCodeFailed,
			"a scope manifest binding and a scope opt-out are mutually exclusive"))
		return nil, false
	}
	if req.ScopeOptOut != nil && *req.ScopeOptOut &&
		(req.ScopeOptOutReason == nil || strings.TrimSpace(*req.ScopeOptOutReason) == "") {
		writeScopeAuthorityErr(w, scopeAuthErr(http.StatusBadRequest, scopeCodeFailed,
			"scope_opt_out_reason is required when scope_opt_out is true"))
		return nil, false
	}
	if req.ScopeOptOut != nil && !*req.ScopeOptOut && req.ScopeManifestID == nil {
		writeScopeAuthorityErr(w, scopeAuthErr(http.StatusBadRequest, scopeCodeFailed,
			"scope_opt_out=false requires a scope_manifest_id to bind instead"))
		return nil, false
	}
	if dbErr != nil {
		writeScopeAuthorityErr(w, dbErr)
		return nil, false
	}
	if req.ScopeManifestID != nil {
		manifestID := strings.TrimSpace(*req.ScopeManifestID)
		if manifestID == "" {
			writeScopeAuthorityErr(w, scopeAuthErr(http.StatusBadRequest, scopeCodeFailed,
				"scope_manifest_id must not be empty (a binding is not removable; rebind to another manifest instead)"))
			return nil, false
		}
		row, err := s.resolveScopeManifestRow(pg, manifestID)
		if err != nil {
			writeScopeAuthorityErr(w, err)
			return nil, false
		}
		// L3 split-brain guard on rebind: the task's persisted seeded targets
		// must still sit inside the manifest it is being bound to.
		if taskIDNum, parseErr := strconv.ParseInt(strings.TrimSpace(taskID), 10, 64); parseErr == nil && taskIDNum > 0 {
			manifest, loadErr := stagedManifestForTargetCheck(row, s.scopeCompiler.StageRoot)
			if loadErr != nil {
				writeScopeCompileErr(w, http.StatusBadGateway, scopeCodeTampered,
					"bound scope manifest could not be loaded for target validation")
				return nil, false
			}
			targets, targetErr := s.taskPersistedSeedTargets(pg, taskIDNum)
			if targetErr != nil {
				writeScopeCompileErr(w, http.StatusInternalServerError, scopeCodeFailed,
					"rebind target validation failed to load the task's seeded targets")
				return nil, false
			}
			if checkErr := checkTaskSeedTargetsAgainstManifest(manifest, targets); checkErr != nil {
				writeScopeCompileErr(w, http.StatusUnprocessableEntity, scopeCodeTargetOutside,
					checkErr.Error())
				return nil, false
			}
		}
		patch.ScopeManifestID = &row.ID
		return patch, true
	}
	// Opt-out patch: record (or, with the field cleared, re-record) the reason.
	reason := ""
	if req.ScopeOptOutReason != nil {
		reason = strings.TrimSpace(*req.ScopeOptOutReason)
	}
	patch.ScopeOptOut = req.ScopeOptOut
	if req.ScopeOptOutReason != nil {
		patch.ScopeOptOutReason = &reason
	}
	return patch, true
}

// taskScopePatchReq is the scope fragment of PATCH /api/tasks/{id}. Pointer
// fields: nil = leave unchanged.
type taskScopePatchReq struct {
	ScopeManifestID   *string `json:"scope_manifest_id"`
	ScopeOptOut       *bool   `json:"scope_opt_out"`
	ScopeOptOutReason *string `json:"scope_opt_out_reason"`
}
