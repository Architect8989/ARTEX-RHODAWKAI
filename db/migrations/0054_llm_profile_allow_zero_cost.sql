-- Unpriced-profile governance (P1/L2): a profile without per-1M USD pricing
-- is metered at the conservative ceiling rates so the USD hard breaker trips
-- deterministically. allow_zero_cost is the EXPLICIT operator opt-in ("this
-- endpoint is free/local"): only a true here keeps an unpriced profile at
-- $0.00 per turn. Default false = fail closed.
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS allow_zero_cost BOOLEAN NOT NULL DEFAULT FALSE;
