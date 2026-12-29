package budget

// pricing_test.go — the P1/L2 fail-closed pricing policy suite: an unpriced
// profile must meter at the conservative ceiling rates (so the USD breaker
// trips deterministically), and only the explicit allow_zero_cost opt-in keeps
// $0.00 metering. No PostgreSQL needed.

import (
	"context"
	"testing"
)

func TestTurnPricingRatesForMatrix(t *testing.T) {
	cases := []struct {
		name       string
		tp         TurnPricing
		wantIn     float64
		wantOut    float64
		wantUnpric bool // UnpricedAtCeiling
	}{
		{"zero value fails closed", TurnPricing{}, CeilingInputPerM, CeilingOutputPerM, true},
		{"zero rates fail closed", TurnPricing{InputPerM: 0, OutputPerM: 0}, CeilingInputPerM, CeilingOutputPerM, true},
		{"negative rates are unusable", TurnPricing{InputPerM: -1, OutputPerM: -2}, CeilingInputPerM, CeilingOutputPerM, true},
		{"explicit zero-cost opt-in stays free", TurnPricing{AllowZeroCost: true}, 0, 0, false},
		{"negative rates with opt-in stay free", TurnPricing{InputPerM: -5, AllowZeroCost: true}, 0, 0, false},
		{"priced input only", TurnPricing{InputPerM: 2.5}, 2.5, 0, false},
		{"priced output only", TurnPricing{OutputPerM: 7}, 0, 7, false},
		{"priced both", TurnPricing{InputPerM: 3, OutputPerM: 15}, 3, 15, false},
		{"priced wins over opt-in", TurnPricing{InputPerM: 1, OutputPerM: 2, AllowZeroCost: true}, 1, 2, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in, out := tc.tp.RatesFor()
			if in != tc.wantIn || out != tc.wantOut {
				t.Fatalf("RatesFor = (%v, %v), want (%v, %v)", in, out, tc.wantIn, tc.wantOut)
			}
			if got := tc.tp.UnpricedAtCeiling(); got != tc.wantUnpric {
				t.Fatalf("UnpricedAtCeiling = %v, want %v", got, tc.wantUnpric)
			}
		})
	}
}

func TestCeilingRatesAreConservative(t *testing.T) {
	// The ceiling is a fail-safe, not an estimate: it must sit well above any
	// mainstream per-1M rate so legitimate priced profiles never see it, and
	// an unpriced runaway must trip even the $5 default cap within a few
	// large turns.
	if CeilingInputPerM <= 0 || CeilingOutputPerM <= 0 {
		t.Fatalf("ceiling rates must be positive, got %v/%v", CeilingInputPerM, CeilingOutputPerM)
	}
	// A 100k-in / 10k-out turn at the ceiling: 100000*10/1e6 + 10000*30/1e6
	// = $1.30 — the $5.00 default cap trips on the 4th such turn.
	cost := CostUSD(100_000, 10_000, CeilingInputPerM, CeilingOutputPerM)
	if cost < 1.0 {
		t.Fatalf("one large turn at the ceiling = $%v, want >= $1.00 so the default cap trips within a few turns", cost)
	}
}

// TestUnpricedProfileTripsBreaker walks the fail-closed behavior end to end
// through the breaker: an unpriced profile's ceiling-priced bookings move the
// balance until CheckBeforeTurn refuses.
func TestUnpricedProfileTripsBreaker(t *testing.T) {
	store := &fakeStore{}
	b := NewBreaker(BreakerOptions{
		Limit:    limitConst(2.0, SourceTask),
		Spent24h: func(ctx context.Context) (float64, error) { return store.TaskUSDSpend24h(ctx, "42") },
	})
	tp := TurnPricing{} // the zero value: unpriced, no opt-in
	inP, outP := tp.RatesFor()

	// 50k in / 25k out at the $10/$30 ceiling = $1.25 per turn: the $2.00 cap
	// trips on the third pre-turn check, deterministically, from the profile's
	// own bookings alone.
	for turn := 1; turn <= 2; turn++ {
		if err := b.CheckBeforeTurn(context.Background()); err != nil {
			t.Fatalf("turn %d: breaker refused before its cap was reachable: %v", turn, err)
		}
		st := b.RecordTurn(CostUSD(50_000, 25_000, inP, outP))
		if st.TotalUSD <= 0 {
			t.Fatalf("turn %d: booking at the ceiling must move the balance, got %v", turn, st.TotalUSD)
		}
	}
	if err := b.CheckBeforeTurn(context.Background()); err == nil {
		t.Fatal("the breaker must trip once the ceiling-priced bookings cross the cap")
	}
}

// TestAllowZeroCostOptInNeverTrips pins the opt-in contract: an explicitly
// allowed free profile keeps metering $0.00 and never trips from its own
// spend (the operator vouches the endpoint is local/free).
func TestAllowZeroCostOptInNeverTrips(t *testing.T) {
	store := &fakeStore{}
	b := NewBreaker(BreakerOptions{
		Limit:    limitConst(2.0, SourceTask),
		Spent24h: func(ctx context.Context) (float64, error) { return store.TaskUSDSpend24h(ctx, "42") },
	})
	tp := TurnPricing{AllowZeroCost: true}
	inP, outP := tp.RatesFor()
	if inP != 0 || outP != 0 {
		t.Fatalf("opt-in rates = (%v, %v), want (0, 0)", inP, outP)
	}
	for turn := 1; turn <= 5; turn++ {
		if err := b.CheckBeforeTurn(context.Background()); err != nil {
			t.Fatalf("opt-in turn %d must never trip from its own $0.00 spend: %v", turn, err)
		}
		b.RecordTurn(CostUSD(1_000_000, 1_000_000, inP, outP))
	}
}

func TestUnpricedModelProfileReasonConstant(t *testing.T) {
	if UnpricedModelProfileReason != "UNPRICED_MODEL_PROFILE" {
		t.Fatalf("reason = %q, want UNPRICED_MODEL_PROFILE", UnpricedModelProfileReason)
	}
}
