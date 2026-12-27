package server

// verify_api.go — the PR19 verification-receipt endpoints (Stage 4):
//
//      POST /api/verify/run            {"kind": "chaos"|"pi", "count": 120}
//      GET  /api/verify/receipts       newest-first receipt listing
//      GET  /api/verify/receipts/{id}  one stored receipt (os.Root contained)
//
// All three are perm.Authenticated. The runner is wired with
// WithVerifyRunner; an unwired deployment answers 503 and spawns nothing
// (the same fail-closed wiring discipline as PR7 scope-compile and PR16
// finding-validation). POST /api/verify/run is synchronous: the vendored
// hermetic harnesses finish in seconds and the receipt is the response —
// no job queue, no polling.

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/Rhodawk-AI/platform/verify"
)

// VerifyRunnerConfig wires the PR19 endpoints plus the background
// scheduler. PepRoot/ReceiptsRoot empty = not wired: 503, no subprocesses.
type VerifyRunnerConfig struct {
	// PepRoot is the directory containing the vendored rhodawk/ python
	// package (repo pep/ default).
	PepRoot string
	// ReceiptsRoot is the receipts storage root
	// (<data>/receipts by default; ARTEX_VERIFY_RECEIPTS_ROOT).
	ReceiptsRoot string
	// PythonBin overrides the interpreter (tests inject fixtures).
	PythonBin string
	// Timeout bounds one harness run (ARTEX_VERIFY_TIMEOUT; default 300s).
	Timeout time.Duration
	// ChaosMode is "hermetic" (default) or "enclave" (gated on the Docker
	// socket being present — clean failure otherwise).
	ChaosMode string
	// Interval is the background scheduler cadence (ARTEX_VERIFY_INTERVAL,
	// e.g. 168h weekly in compose). Zero/empty disables the scheduler so
	// tests and bare runs never spawn unexpected background jobs.
	Interval time.Duration
}

// WithVerifyRunner wires POST /api/verify/run, GET /api/verify/receipts and
// GET /api/verify/receipts/{id} (Stage 4, PR19) and, when cfg.Interval > 0,
// starts the background verification scheduler on the server context.
func WithVerifyRunner(cfg VerifyRunnerConfig) Option {
	return func(s *Server) {
		if cfg.PepRoot == "" || cfg.ReceiptsRoot == "" {
			// Not wired up in this deployment: fail closed, spawn nothing.
			return
		}
		runner := verify.NewRunner(verify.Config{
			PepRoot:      cfg.PepRoot,
			ReceiptsRoot: cfg.ReceiptsRoot,
			PythonBin:    cfg.PythonBin,
			Timeout:      cfg.Timeout,
			ChaosMode:    cfg.ChaosMode,
		})
		s.verifyRunner = runner
		runner.StartScheduler(s.ctx, cfg.Interval)
	}
}

// verifyRun handles POST /api/verify/run: body {"kind":"chaos"|"pi",
// "count":120} → 200 with the stored receipt JSON. Invalid kind/count is a
// 400; an unwired runner is a 503; a completed harness run (any exit code)
// is a 200 receipt (a failed containment run is an auditable receipt with
// passed=false, never a silent error).
func (s *Server) verifyRun(w http.ResponseWriter, r *http.Request) {
	if s.verifyRunner == nil {
		writeErr(w, http.StatusServiceUnavailable, "verification runner is not configured on this deployment")
		return
	}
	var req struct {
		Kind  string `json:"kind"`
		Count *int   `json:"count"`
	}
	// The verify body is a two-field JSON document; bounded like every
	// other JSON request payload (64 KiB discipline).
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	kind := verify.Kind(req.Kind)
	if kind != verify.KindChaos && kind != verify.KindPI {
		writeErr(w, http.StatusBadRequest, "kind must be \"chaos\" or \"pi\"")
		return
	}
	count := verify.DefaultCount
	if req.Count != nil {
		count = *req.Count
		if count < verify.MinCount || count > verify.MaxCount {
			writeErr(w, http.StatusBadRequest, "count must be within 1..500")
			return
		}
	}
	rec, err := s.verifyRunner.Run(r.Context(), kind, count)
	if err != nil {
		// Infrastructure failure before the harness could run (e.g. the
		// receipts root is unusable, enclave mode without the Docker
		// socket): 502 with the actionable reason, no fabricated receipt.
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

// verifyReceiptsList handles GET /api/verify/receipts: every stored receipt
// newest-first (each entry is the full receipt: metadata + passed + gates +
// the safe id — receipts carry no host paths by construction).
func (s *Server) verifyReceiptsList(w http.ResponseWriter, r *http.Request) {
	if s.verifyRunner == nil {
		writeErr(w, http.StatusServiceUnavailable, "verification runner is not configured on this deployment")
		return
	}
	receipts, err := s.verifyRunner.Receipts()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "receipt listing failed: "+err.Error())
		return
	}
	if receipts == nil {
		receipts = []*verify.Receipt{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"receipts": receipts})
}

// verifyReceiptGet handles GET /api/verify/receipts/{id}: the full stored
// receipt. Invalid ids are 400, unknown ids 404, tampered content 500
// (fail closed — a receipt whose hash no longer matches is never served).
func (s *Server) verifyReceiptGet(w http.ResponseWriter, r *http.Request) {
	if s.verifyRunner == nil {
		writeErr(w, http.StatusServiceUnavailable, "verification runner is not configured on this deployment")
		return
	}
	rec, err := s.verifyRunner.Receipt(r.PathValue("id"))
	switch {
	case err == nil:
	case errors.Is(err, verify.ErrInvalidReceiptID):
		writeErr(w, http.StatusBadRequest, "invalid receipt id")
		return
	case errors.Is(err, os.ErrNotExist):
		writeErr(w, http.StatusNotFound, "receipt not found")
		return
	case errors.Is(err, verify.ErrReceiptTampered):
		writeErr(w, http.StatusInternalServerError, "receipt tampered: content does not match its receipt_sha256")
		return
	default:
		writeErr(w, http.StatusInternalServerError, "receipt read failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}
