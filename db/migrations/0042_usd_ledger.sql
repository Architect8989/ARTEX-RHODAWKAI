-- 0042_usd_ledger.sql (Stage 2, PR10): the USD cost ledger and the per-task
-- hard-cost cap. Every metered LLM turn books one row (cost_usd = 0 with
-- status='error' for failed calls — BUG-007: never book token cost on a failed
-- completion), and the pre-turn hard breaker sums this ledger over a rolling
-- 24-hour window against tasks.max_cost_usd (per-task) or
-- PLATFORM_MAX_DAILY_COST_USD (platform default $5.00).
--
-- Strictly additive: one new table, its indexes, and one nullable tasks
-- column; no destructive change to existing tables.

CREATE TABLE IF NOT EXISTS usd_ledger (
    id            BIGSERIAL PRIMARY KEY,
    task_id       TEXT NOT NULL,
    profile_id    TEXT NOT NULL DEFAULT '',
    provider      TEXT NOT NULL DEFAULT '',
    model         TEXT NOT NULL DEFAULT '',
    input_tokens  BIGINT NOT NULL DEFAULT 0,
    output_tokens BIGINT NOT NULL DEFAULT 0,
    cost_usd      DOUBLE PRECISION NOT NULL DEFAULT 0,
    status        TEXT NOT NULL DEFAULT 'ok',
    error_msg     TEXT NOT NULL DEFAULT '',
    recorded_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- The pre-turn gate reads the rolling 24-hour window per task; the summary
-- endpoint and ops queries read the newest entries first.
CREATE INDEX IF NOT EXISTS idx_usd_ledger_task_recorded
    ON usd_ledger (task_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_usd_ledger_recorded
    ON usd_ledger (recorded_at DESC);

-- Per-task hard-cost cap (USD). NULL = unset: the platform env/default limit
-- applies. Patched through POST /api/tasks and PATCH /api/tasks/{id}; values
-- must be > 0 and finite (HTTP 400 otherwise).
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS max_cost_usd DOUBLE PRECISION NULL;
