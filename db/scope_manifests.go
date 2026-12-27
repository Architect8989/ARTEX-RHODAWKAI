package db

// scope_manifests.go — the compiled scope manifest registry (Stage 2, PR8).
//
// A row is written ONLY by the scope-compile endpoint after its fail-closed
// Go hash verification (server/scope_compile.go), so every row in this table
// has a staged artifact whose SHA-256 was re-derived with the canonical
// verifier. Tasks bind to a row through tasks.scope_manifest_id (migration
// 0041); the sandbox run info (PR9) then loads the staged bytes under
// os.Root containment and re-verifies them against ManifestSHA256 before any
// PEP boots from them. Fail closed everywhere: an unknown id, a missing or
// tampered staged file, or a hash disagreement never resolves into a task
// running on an unverified manifest.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

// ScopeManifest is one row of scope_manifests.
type ScopeManifest struct {
	ID             string    `json:"id"`
	ProgramHandle  string    `json:"program_handle"`
	Platform       string    `json:"platform"`
	AuthMode       string    `json:"auth_mode"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	Path           string    `json:"path"`
	AllowCount     int       `json:"allow_count"`
	ExcludeCount   int       `json:"exclude_count"`
	DriftCount     int       `json:"drift_count"`
	CompiledAt     time.Time `json:"compiled_at"`
	CompiledBy     string    `json:"compiled_by"`
}

// newScopeManifestID returns a random 128-bit hex id (UUID-grade uniqueness
// without a UUID dependency; TEXT primary key per migration 0041).
func newScopeManifestID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// CreateScopeManifest persists one verified compiled manifest and returns its
// id. The caller has already verified the staged artifact; this only records
// the authoritative metadata.
func (d *DB) CreateScopeManifest(ctx context.Context, m ScopeManifest) (string, error) {
	if m.ProgramHandle == "" || m.AuthMode == "" || m.ManifestSHA256 == "" || m.Path == "" {
		return "", errors.New("scope manifest row is missing required fields")
	}
	id, err := newScopeManifestID()
	if err != nil {
		return "", err
	}
	_, err = d.ExecContext(ctx, `
INSERT INTO scope_manifests(id, program_handle, platform, auth_mode, manifest_sha256, path,
                            allow_count, exclude_count, drift_count, compiled_at, compiled_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,COALESCE($10,NOW()),$11)`,
		id, m.ProgramHandle, m.Platform, m.AuthMode, m.ManifestSHA256, m.Path,
		m.AllowCount, m.ExcludeCount, m.DriftCount, nullableTime(m.CompiledAt), m.CompiledBy)
	if err != nil {
		return "", err
	}
	return id, nil
}

// nullableTime maps a zero time to SQL NULL (compiled_at default NOW()).
func nullableTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}

const scopeManifestCols = `id, program_handle, platform, auth_mode, manifest_sha256, path,
allow_count, exclude_count, drift_count, compiled_at, compiled_by`

func scanScopeManifest(sc interface{ Scan(...any) error }) (*ScopeManifest, error) {
	var m ScopeManifest
	if err := sc.Scan(&m.ID, &m.ProgramHandle, &m.Platform, &m.AuthMode, &m.ManifestSHA256,
		&m.Path, &m.AllowCount, &m.ExcludeCount, &m.DriftCount, &m.CompiledAt, &m.CompiledBy); err != nil {
		return nil, err
	}
	return &m, nil
}

// GetScopeManifest returns one row (nil when the id is unknown).
func (d *DB) GetScopeManifest(id string) (*ScopeManifest, error) {
	m, err := scanScopeManifest(d.QueryRow(`SELECT `+scopeManifestCols+` FROM scope_manifests WHERE id=$1`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return m, nil
}

// ListScopeManifests returns the newest compiled manifests first, without any
// host filesystem path beyond the staging-relative safe ID each row stores.
func (d *DB) ListScopeManifests(ctx context.Context, limit int) ([]ScopeManifest, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.QueryContext(ctx, `SELECT `+scopeManifestCols+`
FROM scope_manifests ORDER BY compiled_at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScopeManifest
	for rows.Next() {
		m, err := scanScopeManifest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// Task scope authority (PR8): the optional binding recorded on a task row.
// Exactly one authority may be set — a bound manifest XOR an operator opt-out.

var (
	// ErrScopeOptOutRequiresReason: scope_opt_out=true without a non-empty reason.
	ErrScopeOptOutRequiresReason = errors.New("scope_opt_out_reason is required when scope_opt_out is true")
	// ErrScopeBindingConflict: a manifest binding and an opt-out in one request.
	ErrScopeBindingConflict = errors.New("a scope manifest binding and a scope opt-out are mutually exclusive")
)

// TaskScopeAuthority is the scope-authority payload of a task create request.
type TaskScopeAuthority struct {
	// ManifestID binds the task to a verified scope_manifests row ("" = none).
	ManifestID string
	// OptOut records an explicit operator decision to run without a compiled
	// manifest; it requires Reason and records By + At (UTC) on the task row.
	OptOut bool
	Reason string
	By     string
}

// normalizeTaskScopeAuthority validates the create-time authority combination.
func normalizeTaskScopeAuthority(a TaskScopeAuthority) (TaskScopeAuthority, error) {
	if a.ManifestID != "" && a.OptOut {
		return a, ErrScopeBindingConflict
	}
	if a.OptOut && a.Reason == "" {
		return a, ErrScopeOptOutRequiresReason
	}
	if !a.OptOut {
		a.Reason, a.By = "", ""
	}
	return a, nil
}
