-- 0043_platform_validation.sql (Stage 3, PR16): the 5-gate non-AI validator's
-- verdict column. When a finding runs through the platform validator
-- (POST /api/exploration/findings/{id}/validate, or the auto-trigger after a
-- finding reaches verification_status='verified'), the single JSON verdict
-- object is persisted here together with the validation timestamp. Report
-- export is gated on the verdict being report-ready
-- (status='validated_finding' AND scope_enforced AND evidence_linked) while
-- ARTEX_REQUIRE_PLATFORM_VALIDATION is enabled.
--
-- Strictly additive: two nullable findings columns; no destructive change to
-- existing tables. The verdict JSON shape is owned by the vendored
-- validation/rhodawk/tools/validate_core.py contract (db.PlatformValidation
-- mirrors it in Go); older rows keep NULL until first validated.

ALTER TABLE findings ADD COLUMN IF NOT EXISTS platform_validation JSONB NULL;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS platform_validated_at TIMESTAMPTZ NULL;

-- The report gate answers "which findings are exportable, newest first" from
-- the findings page; a partial index keeps the common NULL-heavy table cheap.
CREATE INDEX IF NOT EXISTS idx_findings_platform_validated
    ON findings (platform_validated_at DESC)
    WHERE platform_validation IS NOT NULL;
