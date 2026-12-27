package db

// finding_platform_validation.go — the 5-gate non-AI validator's verdict
// storage (Stage 3, PR16, migration 0043).
//
// The vendored validator (validation/rhodawk/tools/validate_core.py) prints a
// single JSON verdict object; the server persists it verbatim into
// findings.platform_validation (JSONB) together with findings.platform_validated_at.
// This file owns the typed Go mirror of that verdict, the report-ready
// predicate the export lock consults, and the read/write helpers.
//
// Report-ready is fail-closed by construction: a missing or unparsable
// verdict is never report-ready, and the predicate requires ALL of
// status == "validated_finding", scope_enforced, evidence_linked.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// Verdict statuses the vendored validator's CLI emits (the ARTEX report-gate
// enum). Only PlatformValidationValidated can ever be report-ready.
const (
	// PlatformValidationValidated — every gate passed: deterministic verifier
	// oracle fired, scope was enforced, evidence is linked.
	PlatformValidationValidated = "validated_finding"
	// PlatformValidationRejected — a never-submit / kill-signal gate fired
	// (e.g. CORS without Access-Control-Allow-Credentials:true).
	PlatformValidationRejected = "rejected"
	// PlatformValidationNeedsEvidence — technically confirmed by the oracle,
	// but no reproducible evidence record could be linked.
	PlatformValidationNeedsEvidence = "needs_evidence"
	// PlatformValidationScannerHit — everything else: unconfirmed, skipped,
	// or otherwise unproven. The vendored two-state schema value, surfaced.
	PlatformValidationScannerHit = "scanner_hit"
)

// PlatformValidation mirrors the validator verdict JSON (one object per run).
// The vendored contract owns the shape; unknown fields are kept in the stored
// raw document and simply not projected here.
type PlatformValidation struct {
	Status                string           `json:"status"`
	GateVerdict           string           `json:"gate_verdict"`
	TechnicallyConfirmed  bool             `json:"technically_confirmed"`
	ChainRequiredUnproven bool             `json:"chain_required_unproven"`
	ScopeEnforced         bool             `json:"scope_enforced"`
	EvidenceLinked        bool             `json:"evidence_linked"`
	RejectionReasons      []string         `json:"rejection_reasons"`
	VerifierTrace         []map[string]any `json:"verifier_trace"`
	VulnClass             string           `json:"vuln_class,omitempty"`
	EvidenceID            string           `json:"evidence_id,omitempty"`
	GeneratedAt           string           `json:"generated_at,omitempty"`
}

// IsReportReady is the single predicate the report/export lock consults
// (ARTEX_REQUIRE_PLATFORM_VALIDATION): the verdict must be a validated
// finding AND scope must have been enforced AND evidence must be linked.
// A nil verdict is never ready — callers treat a missing validation as
// not-ready (fail closed), never as ready.
func (p *PlatformValidation) IsReportReady() bool {
	if p == nil {
		return false
	}
	return p.Status == PlatformValidationValidated && p.ScopeEnforced && p.EvidenceLinked
}

// parsePlatformValidation decodes a stored verdict document. An empty or
// non-object document and a verdict without a status are rejected so a
// corrupted row can never masquerade as a verdict.
func parsePlatformValidation(raw []byte) (*PlatformValidation, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var pv PlatformValidation
	if err := json.Unmarshal(raw, &pv); err != nil {
		return nil, fmt.Errorf("platform_validation: %w", err)
	}
	if pv.Status == "" {
		return nil, errors.New("platform_validation verdict has no status")
	}
	return &pv, nil
}

// SetFindingPlatformValidation persists the verdict document verbatim and
// stamps platform_validated_at. The raw JSON must decode into
// PlatformValidation with a non-empty status (fail closed: a corrupted or
// status-less document is a storage bug, not a verdict).
func (d *DB) SetFindingPlatformValidation(ctx context.Context, findingID int64, raw json.RawMessage) error {
	if len(raw) == 0 {
		return errors.New("platform_validation: empty verdict document")
	}
	if _, err := parsePlatformValidation(raw); err != nil {
		return err
	}
	res, err := d.ExecContext(ctx,
		`UPDATE findings SET platform_validation=$2, platform_validated_at=NOW() WHERE id=$1`,
		findingID, []byte(raw))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrFindingNotFound
	}
	return nil
}

// GetFindingPlatformValidation returns the stored verdict for the finding.
// A nil result with a nil error means the finding either does not exist or
// has never been platform-validated (platform_validation IS NULL) — callers
// treat both as not report-ready.
func (d *DB) GetFindingPlatformValidation(ctx context.Context, findingID int64) (*PlatformValidation, error) {
	var raw []byte
	err := d.QueryRowContext(ctx,
		`SELECT platform_validation FROM findings WHERE id=$1`,
		findingID).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	pv, err := parsePlatformValidation(raw)
	return pv, err
}
