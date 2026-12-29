package budget

// pricing.go — turn-rate resolution policy (P1/L2). Historically a profile
// without per-1M pricing metered every turn at $0.00, so a runaway task on an
// unpriced custom/OpenAI-compatible endpoint (NVIDIA NIM, vLLM, ...) burned
// unlimited credits while the USD hard breaker stayed silent: its balance
// never moved. This file makes that case FAIL CLOSED:
//
//   - a profile with positive per-1M rates is metered at its own rates;
//   - a profile explicitly opted out (AllowZeroCost — the operator vouches
//     the endpoint is free/local) is metered at $0.00, as before;
//   - anything else (no rates, or an unresolvable profile) is metered at the
//     conservative Ceiling rates so every booked turn moves the breaker's
//     balance and a USD cap trips deterministically. The EUR usage-cost
//     projection keeps its unpriced-means-unpriced convention: only the USD
//     breaker hardening changes.
//
// The ceiling is deliberately HIGH (well above any realistic mainstream
// model's rates) so it is a fail-safe ceiling, not an estimate: legitimate
// priced profiles never see it, and an unpriced runaway hits the cap within
// a few turns instead of never.

// Ceiling rates metered for unpriced profiles without an explicit
// allow_zero_cost opt-in, USD per 1M tokens. Exported so operators and tests
// can compute the worst case: an unpriced profile books at most
// CeilingInputPerM/1M input + CeilingOutputPerM/1M output tokens per turn.
const (
	CeilingInputPerM  = 10.0
	CeilingOutputPerM = 30.0
)

// UnpricedModelProfileReason is the machine-readable reason carried in logs
// and budget events when the ceiling rates are applied (UNPRICED_MODEL_PROFILE).
const UnpricedModelProfileReason = "UNPRICED_MODEL_PROFILE"

// TurnPricing is one profile's resolved pricing posture. The server resolves
// it from the db.LLMProfile row (or the zero value when the row cannot be
// resolved — an unknown profile is an unpriced profile: fail closed).
type TurnPricing struct {
	// InputPerM/OutputPerM are the profile's configured per-1M USD rates.
	// Non-positive, NaN or Inf values mean "no usable rate configured".
	InputPerM  float64
	OutputPerM float64
	// AllowZeroCost is the explicit operator opt-in (llm_profiles.allow_zero_cost,
	// also accepted as local_free in the profile API): an unpriced profile
	// that an operator vouches is free (a local model) keeps metering $0.00.
	AllowZeroCost bool
}

// Priced reports whether at least one usable positive rate is configured.
func (p TurnPricing) Priced() bool {
	return sanitizePrice(p.InputPerM) > 0 || sanitizePrice(p.OutputPerM) > 0
}

// UnpricedAtCeiling reports whether RatesFor will meter the turn at the
// conservative ceiling rates (unpriced and not explicitly allowed to run
// free) — the UNPRICED_MODEL_PROFILE posture operators must be warned about.
func (p TurnPricing) UnpricedAtCeiling() bool {
	return !p.Priced() && !p.AllowZeroCost
}

// RatesFor returns the per-1M rates the turn is metered with:
//
//	priced, any AllowZeroCost  → the configured rates;
//	unpriced, AllowZeroCost    → 0, 0 (explicit free/local opt-in);
//	unpriced, no opt-in        → the conservative ceiling rates.
//
// Zero-value TurnPricing (no rates, no opt-in) therefore meters at the
// ceiling: the zero value fails closed.
func (p TurnPricing) RatesFor() (inPer1M, outPer1M float64) {
	if p.Priced() {
		return sanitizePrice(p.InputPerM), sanitizePrice(p.OutputPerM)
	}
	if p.AllowZeroCost {
		return 0, 0
	}
	return CeilingInputPerM, CeilingOutputPerM
}
