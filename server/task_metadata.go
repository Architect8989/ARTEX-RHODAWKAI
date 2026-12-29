package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/Rhodawk-AI/platform/db"
)

const (
	maxTaskNameRunes           = 200
	maxTaskMetadataRequestSize = 16 << 10
)

// updateTaskMetadata changes list-only task metadata. It intentionally does not
// touch lifecycle state, scheduling, or the task's immutable description/goal.
// PR8: it also accepts the scope-authority fragment (scope_manifest_id /
// scope_opt_out + scope_opt_out_reason) — a patch that binds a manifest has
// verified the staged artifact's SHA-256 before the store is ever reached.
func (s *Server) updateTaskMetadata(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if _, ok := s.m.Task(taskID); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskMetadataRequestSize)
	var request struct {
		Name          *string `json:"name"`
		Pinned        *bool   `json:"pinned"`
		PlanQuietMode *bool   `json:"plan_quiet_mode"`
		TargetGate    *bool   `json:"target_gate"`
		Turbo         *bool   `json:"turbo"`
		// MaxCostUSD (PR11) patches the task's hard USD cap; nil = unchanged,
		// a present value must be > 0 and finite (400 otherwise).
		MaxCostUSD *float64 `json:"max_cost_usd"`
		taskScopePatchReq
	}
	if err := decode(w, r, &request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	hasScopePatch := request.taskScopePatchReq != taskScopePatchReq{}
	if request.Name == nil && request.Pinned == nil && request.PlanQuietMode == nil && request.TargetGate == nil && request.Turbo == nil && request.MaxCostUSD == nil && !hasScopePatch {
		writeErr(w, http.StatusBadRequest, "at least one of name, pinned, plan_quiet_mode, target_gate, turbo, max_cost_usd or the scope authority fields must be provided")
		return
	}
	var patch db.TaskPatch
	if request.Name != nil {
		name := strings.TrimSpace(*request.Name)
		if name == "" {
			writeErr(w, http.StatusBadRequest, "task name cannot be empty")
			return
		}
		if utf8.RuneCountInString(name) > maxTaskNameRunes {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("task name must be at most %d characters", maxTaskNameRunes))
			return
		}
		request.Name = &name
	}
	patch = db.TaskPatch{Name: request.Name, Pinned: request.Pinned, PlanQuietMode: request.PlanQuietMode, TargetGate: request.TargetGate, Turbo: request.Turbo}
	// PR11: the optional hard-cost cap. <= 0 / NaN / Inf → 400.
	if request.MaxCostUSD != nil {
		maxCostUSD, ok := decodeMaxCostPatch(w, request.MaxCostUSD)
		if !ok {
			return
		}
		patch.MaxCostUSD = maxCostUSD
	}
	if patch.TargetGate != nil || patch.Turbo != nil {
		patch.ChangedBy = s.approver(r)
		patch.ClientIP = clientIP(r, s.trustedProxies)
	}
	// PR8: the scope-authority fragment. Verify before persisting: unknown
	// manifest → 404, staged hash mismatch → 502 SCOPE_COMPILER_TAMPERED.
	if hasScopePatch {
		scopePatch := request.taskScopePatchReq
		scopePatch.ScopeOptOutReason = normalizeScopeOptOutReasonPatch(scopePatch)
		resolved, ok := s.scopePatchAuthority(w, r, taskID, &scopePatch)
		if !ok {
			return
		}
		if resolved != nil {
			patch.ScopeManifestID = resolved.ScopeManifestID
			patch.ScopeOptOut = resolved.ScopeOptOut
			patch.ScopeOptOutReason = resolved.ScopeOptOutReason
			patch.ChangedBy = s.approver(r)
		}
	}
	task, err := s.m.UpdateTaskMetadata(taskID, patch)
	if err != nil {
		if errors.Is(err, db.ErrScopeOptOutRequiresReason) || errors.Is(err, db.ErrScopeBindingConflict) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	writeJSON(w, http.StatusOK, taskDTO(task, s.resolvedTaskStatus(task)))
}

// normalizeScopeOptOutReasonPatch keeps the reason and the opt-out flag in
// sync: scope_opt_out=true always carries the provided (validated non-empty)
// reason; scope_opt_out=false clears it.
func normalizeScopeOptOutReasonPatch(req taskScopePatchReq) *string {
	if req.ScopeOptOut != nil {
		if *req.ScopeOptOut {
			if req.ScopeOptOutReason != nil {
				return req.ScopeOptOutReason
			}
			return nil
		}
		reason := ""
		return &reason
	}
	return req.ScopeOptOutReason
}
