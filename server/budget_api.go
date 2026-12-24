package server

// budget_api.go — the PR11 budget endpoints: the per-task budget snapshot
// (GET /api/tasks/{id}/budget) and the platform USD summary for Screen 6
// (GET /api/usd/summary), plus the shared max_cost_usd validation for
// POST /api/tasks and PATCH /api/tasks/{id}.
//
// Both endpoints are registered as perm.Authenticated; an unknown task is a
// 404, an unreadable ledger is a 502, and the usd/summary window is
// ?days=1..90 (default 7) with 400 on anything that is not a positive
// integer.

import (
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/Rhodawk-AI/platform/db"
)

// taskBudget handles GET /api/tasks/{id}/budget.
func (s *Server) taskBudget(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if s.m == nil || s.engine == nil {
		writeErr(w, http.StatusServiceUnavailable, "backend not ready")
		return
	}
	if _, ok := s.m.Task(taskID); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	snap, err := s.usdGateSnapshotFor(r.Context(), taskID)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "usd ledger unavailable: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

// usdSummary handles GET /api/usd/summary?days=7.
func (s *Server) usdSummary(w http.ResponseWriter, r *http.Request) {
	days, ok := parseUSDSummaryDays(r.URL.Query().Get("days"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "days must be a positive integer (1-90)")
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "backend not ready")
		return
	}
	summary, err := s.m.pg.USDSummaryDaily(r.Context(), days)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "usd ledger unavailable: "+err.Error())
		return
	}
	if summary == nil {
		summary = &db.USDSummary{Days: days, Daily: []db.USDDay{}}
	}
	if summary.Daily == nil {
		summary.Daily = []db.USDDay{}
	}
	writeJSON(w, http.StatusOK, summary)
}

// parseUSDSummaryDays validates the ?days= window: empty = the 7-day default;
// otherwise a positive integer inside [1, 90]. Anything else (non-integer,
// zero, negative, > 90, garbage) reports !ok → HTTP 400.
func parseUSDSummaryDays(raw string) (int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 7, true
	}
	days, err := strconv.Atoi(raw)
	if err != nil {
		return 0, false
	}
	if days < db.MinUSDSummaryDays || days > db.MaxUSDSummaryDays {
		return 0, false
	}
	return days, true
}

// validMaxCostUSD validates an optional max_cost_usd candidate: nil = unset
// (leave unchanged / use the platform default), otherwise it must be a
// positive finite number of US dollars.
func validMaxCostUSD(v *float64) (*float64, bool) {
	if v == nil {
		return nil, true
	}
	if math.IsNaN(*v) || math.IsInf(*v, 0) || *v <= 0 {
		return nil, false
	}
	return v, true
}

// decodeMaxCostPatch validates the optional max_cost_usd of a create/patch
// request and writes the 400 response itself when the value is invalid.
// Returns (value, keepGoing).
func decodeMaxCostPatch(w http.ResponseWriter, v *float64) (*float64, bool) {
	value, ok := validMaxCostUSD(v)
	if !ok {
		writeErr(w, http.StatusBadRequest, db.ErrTaskMaxCostInvalid.Error())
		return nil, false
	}
	return value, true
}
