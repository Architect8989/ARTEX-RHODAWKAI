-- 0041_scope_manifests.sql (Stage 2, PR8): compiled scope manifests become
-- the task scope authority. A manifest row is created by a successful
-- POST /api/scope/compile (fail-closed Go hash verification) and can be bound
-- to a task at create/patch time; PR9 then boots the per-task PEP from the
-- bound manifest's sealed bytes instead of a local recompile.
--
-- Strictly additive: two new tables/columns groups, no destructive change.

-- The compiled manifests themselves. `path` is the staging-relative safe ID
-- recorded by the compile endpoint (compile-<random>/compiled_scope.json) —
-- never an absolute host path; consumers resolve it under the configured
-- staging root with os.Root containment.
CREATE TABLE IF NOT EXISTS scope_manifests (
    id              TEXT PRIMARY KEY,
    program_handle  TEXT NOT NULL,
    platform        TEXT NOT NULL DEFAULT '',
    auth_mode       TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    path            TEXT NOT NULL,
    allow_count     INTEGER NOT NULL DEFAULT 0,
    exclude_count   INTEGER NOT NULL DEFAULT 0,
    drift_count     INTEGER NOT NULL DEFAULT 0,
    compiled_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    compiled_by     TEXT NOT NULL DEFAULT ''
);

-- The list endpoint serves the newest compile first.
CREATE INDEX IF NOT EXISTS idx_scope_manifests_compiled_at
    ON scope_manifests (compiled_at DESC);

-- Task binding (additive nullable columns). Exactly one of the two authorities
-- may be active: a bound manifest XOR a recorded operator opt-out.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS scope_manifest_id TEXT NULL REFERENCES scope_manifests(id);
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS scope_opt_out_reason TEXT NULL;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS scope_opt_out_by TEXT NULL;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS scope_opt_out_at TIMESTAMPTZ NULL;
