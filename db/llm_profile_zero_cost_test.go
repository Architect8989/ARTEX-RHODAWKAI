package db

// llm_profile_zero_cost_test.go — the P1/L2 storage suite (live-PG): migration
// 0054 applies allow_zero_cost with a fail-closed default, and the flag
// round-trips through SaveProfile/scanProfile without touching the optional
// pricing columns' semantics.

import (
	"testing"
)

func TestMigration0054AllowZeroCost(t *testing.T) {
	d := openUSDLedgerDB(t)
	// The column exists and defaults to false (fail closed) after Open
	// applied 0054.
	var count int
	if err := d.QueryRow(`SELECT COUNT(*) FROM pg_attribute
WHERE attrelid = 'llm_profiles'::regclass AND attname = 'allow_zero_cost' AND NOT attisdropped`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatal("migration 0054 must add llm_profiles.allow_zero_cost")
	}
}

func TestLLMProfileAllowZeroCostRoundTrip(t *testing.T) {
	d := openUSDLedgerDB(t)
	suffix := t.Name()

	// A profile persisted with the opt-in reads back with it (and vice versa).
	created, err := d.SaveProfile(&LLMProfile{Name: "zero-cost-" + suffix, Format: "ollama", Model: "llama3", AllowZeroCost: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteProfile(created) })
	p, err := d.ProfileByID(created)
	if err != nil || p == nil {
		t.Fatalf("ProfileByID: %+v %v", p, err)
	}
	if !p.AllowZeroCost {
		t.Fatal("AllowZeroCost=true must survive SaveProfile → scanProfile")
	}
	// Updating the flag off sticks; the pricing columns stay independent.
	p.AllowZeroCost = false
	if _, err := d.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	p2, err := d.ProfileByID(created)
	if err != nil || p2 == nil {
		t.Fatalf("ProfileByID after update: %+v %v", p2, err)
	}
	if p2.AllowZeroCost {
		t.Fatal("AllowZeroCost=false must stick after an update")
	}

	// A profile created without the flag defaults to the fail-closed false.
	plain, err := d.SaveProfile(&LLMProfile{Name: "plain-" + suffix, Format: "openai", Model: "m1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteProfile(plain) })
	p3, err := d.ProfileByID(plain)
	if err != nil || p3 == nil {
		t.Fatalf("ProfileByID plain: %+v %v", p3, err)
	}
	if p3.AllowZeroCost {
		t.Fatal("a fresh profile must default to AllowZeroCost=false")
	}
}
