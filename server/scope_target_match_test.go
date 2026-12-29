package server

// scope_target_match_test.go — the L3 matcher's semantics suite. Every case
// mirrors a decision the Python PEP (pep/rhodawk/tools/scope_checker.py)
// makes at runtime: a target this Go guard accepts must be a target the PEP's
// DNS/HTTP planes let through, and vice versa. Pure functions: no PostgreSQL.

import (
	"testing"
)

func TestParseScopeTargetForms(t *testing.T) {
	cases := []struct {
		raw       string
		isIP      bool
		host      string
		port      int
		path      string
		inScopeOf string // "" = parse must fail
	}{
		{"api.acme.example", false, "api.acme.example", 443, "", "api.acme.example"},
		{"https://api.acme.example/scan", false, "api.acme.example", 443, "/scan", "api.acme.example"},
		{"http://api.acme.example:8080/x", false, "api.acme.example", 8080, "/x", "api.acme.example"},
		{"api.acme.example.", false, "api.acme.example", 443, "", "api.acme.example"},
		{"10.0.0.5", true, "10.0.0.5", 443, "", "10.0.0.5"},
		{"EXAMPLE.COM", false, "example.com", 443, "", "example.com"},
	}
	for _, tc := range cases {
		got, ok := parseScopeTarget(tc.raw)
		if tc.inScopeOf == "" {
			if ok {
				t.Fatalf("parseScopeTarget(%q) = %+v, want reject", tc.raw, got)
			}
			continue
		}
		if !ok {
			t.Fatalf("parseScopeTarget(%q) rejected, want %+v", tc.raw, tc)
		}
		if got.isIP != tc.isIP || got.host != tc.host || got.port != tc.port || got.path != tc.path {
			t.Fatalf("parseScopeTarget(%q) = %+v, want host=%s port=%d path=%s ip=%v", tc.raw, got, tc.host, tc.port, tc.path, tc.isIP)
		}
	}
	for _, bad := range []string{"", "https://evil.com\\@acme.example", "sub..acme.example", ".acme.example", "1.2.3", "acme.0x7f", "https://host:99999/", "https://host:bad/", "sp ace.example"} {
		if got, ok := parseScopeTarget(bad); ok {
			t.Fatalf("parseScopeTarget(%q) = %+v, want reject", bad, got)
		}
	}
}

func TestWildcardAndExclusionSemantics(t *testing.T) {
	judge := newScopeManifestJudge(&ManifestPatterns{
		Allow:   []string{"*.acme.example"},
		Exclude: []string{"vault.acme.example"},
	})
	cases := []struct {
		target string
		want   bool
	}{
		{"sub.acme.example", true},           // anchored subdomain
		{"a.b.acme.example", true},           // deep subdomain
		{"acme.example", false},              // the apex is NOT covered by *.acme.example
		{"evil-acme.example", false},         // the dotted-suffix guard
		{"vault.acme.example", false},        // excluded
		{"cdn.vault.acme.example", false},    // an exact exclusion covers subdomains
		{"https://sub.acme.example/x", true}, // URL targets parse to their host
		{"api.other.example", false},         // outside the allow list entirely
		{"", false},                          // malformed = out (fail closed)
	}
	for _, tc := range cases {
		got, _ := judge.targetInScope(tc.target)
		if got != tc.want {
			t.Fatalf("targetInScope(%q) = %v, want %v", tc.target, got, tc.want)
		}
	}
}

func TestApexAndWildcardCombination(t *testing.T) {
	// "target.com,*.target.com" (the PEP hint's own recommended spelling)
	// authorizes both the apex and the subdomain space.
	judge := newScopeManifestJudge(&ManifestPatterns{Allow: []string{"target.com", "*.target.com"}})
	for _, in := range []string{"target.com", "sub.target.com", "deep.sub.target.com"} {
		if got, reason := judge.targetInScope(in); !got {
			t.Fatalf("%q must be in scope (%s)", in, reason)
		}
	}
	if got, _ := judge.targetInScope("nottarget.com"); got {
		t.Fatal("nottarget.com must stay out of scope")
	}
}

func TestPortAndPathSemantics(t *testing.T) {
	judge := newScopeManifestJudge(&ManifestPatterns{Allow: []string{"api.acme.example:8443/hardened"}})
	cases := []struct {
		target string
		want   bool
	}{
		{"api.acme.example:8443/hardened/v1", true}, // explicit port + prefix path
		{"api.acme.example:8443", false},            // pattern path is mandatory
		{"api.acme.example", false},                 // effective port 443 != 8443
		{"api.acme.example:8443/hardenedx", false},  // no segment boundary crossing
		{"http://api.acme.example:8443/hardened", true},
	}
	for _, tc := range cases {
		if got, _ := judge.targetInScope(tc.target); got != tc.want {
			t.Fatalf("targetInScope(%q) = %v, want %v", tc.target, got, tc.want)
		}
	}
}

func TestIPAndCIDRSemantics(t *testing.T) {
	judge := newScopeManifestJudge(&ManifestPatterns{
		Allow:   []string{"10.0.0.0/24", "192.0.2.7"},
		Exclude: []string{"10.0.0.7"},
	})
	for _, in := range []string{"10.0.0.5", "192.0.2.7"} {
		if got, reason := judge.targetInScope(in); !got {
			t.Fatalf("%q must be in scope (%s)", in, reason)
		}
	}
	for _, out := range []string{"10.0.0.7", "10.0.1.5", "198.51.100.9"} {
		if got, _ := judge.targetInScope(out); got {
			t.Fatalf("%q must stay out of scope", out)
		}
	}
}

func TestCIDRRuleContainment(t *testing.T) {
	judge := newScopeManifestJudge(&ManifestPatterns{Allow: []string{"10.0.0.0/16"}})
	if got, reason := judge.rulePatternInScope("cidr", "10.0.5.0/24"); !got {
		t.Fatalf("a /24 inside the /16 must pass (%s)", reason)
	}
	if got, _ := judge.rulePatternInScope("cidr", "10.1.0.0/24"); got {
		t.Fatal("a /24 outside the /16 must fail")
	}
	if got, _ := judge.rulePatternInScope("cidr", "10.0.0.0/8"); got {
		t.Fatal("a /8 wider than the /16 allow must fail")
	}
	// Nested exclusions overlap the rule range.
	judge2 := newScopeManifestJudge(&ManifestPatterns{
		Allow:   []string{"10.0.0.0/16"},
		Exclude: []string{"10.0.9.0/24"},
	})
	if got, _ := judge2.rulePatternInScope("cidr", "10.0.0.0/16"); got {
		t.Fatal("a rule range overlapping an exclusion must fail")
	}
	if got, _ := judge2.rulePatternInScope("cidr", "10.0.8.0/24"); !got {
		t.Fatal("a non-overlapping /24 must pass")
	}
}

func TestSuffixRuleSemantics(t *testing.T) {
	// db.DomainSuffixPattern: "*.example.com" / ".example.com" / "example.com"
	// all mean example.com AND its subdomains — the apex included. A suffix
	// rule is therefore only in scope when the base AND the subdomain space
	// are both authorized.
	both := newScopeManifestJudge(&ManifestPatterns{Allow: []string{"acme.example", "*.acme.example"}})
	if got, reason := both.rulePatternInScope("domain_suffix", "*.acme.example"); !got {
		t.Fatalf("suffix rule over a fully authorized domain must pass (%s)", reason)
	}
	if got, reason := both.rulePatternInScope("domain_suffix", ".acme.example"); !got {
		t.Fatalf("dot-prefixed suffix spelling must behave identically (%s)", reason)
	}
	wildOnly := newScopeManifestJudge(&ManifestPatterns{Allow: []string{"*.acme.example"}})
	if got, _ := wildOnly.rulePatternInScope("domain_suffix", "*.acme.example"); got {
		t.Fatal("a suffix rule over an apex that the manifest excludes must fail (apex not authorized)")
	}
	if got, _ := wildOnly.rulePatternInScope("fuzzy_domain", "sub.acme.example"); !got {
		t.Fatal("a fuzzy rule over an in-scope base with its subdomain space authorized must pass")
	}
	if got, _ := wildOnly.rulePatternInScope("domain_suffix", "other.example"); got {
		t.Fatal("a suffix rule over an unrelated domain must fail")
	}
}

func TestRulePatternUnknownKindFailsClosed(t *testing.T) {
	judge := newScopeManifestJudge(&ManifestPatterns{Allow: []string{"*.acme.example"}})
	if got, _ := judge.rulePatternInScope("future_kind", "https://sub.acme.example/x"); !got {
		t.Fatal("an unknown kind falls back to the plain-target judge")
	}
	if got, _ := judge.rulePatternInScope("exact_domain", "sub.acme.example"); !got {
		t.Fatal("exact_domain validates as a plain target")
	}
	if got, _ := judge.rulePatternInScope("exact_ip", "10.0.0.5"); got {
		t.Fatal("an IP outside the manifest's IP rules must fail")
	}
}

func TestParseScopePatternUnusableFailsClosed(t *testing.T) {
	p := parseScopePattern("not a scope pattern!!")
	if !p.unparsed {
		t.Fatalf("an unusable pattern must be flagged, got %+v", p)
	}
	allowed := compileScopePatterns([]string{"*.acme.example", "10.0.0.0/24", "api.acme.example:8443", "junk!!"})
	if !allowed[0].wild || allowed[0].isIP {
		t.Fatalf("wildcard parse: %+v", allowed[0])
	}
	if !allowed[1].isIP || allowed[1].ipNet.String() != "10.0.0.0/24" {
		t.Fatalf("cidr parse: %+v", allowed[1])
	}
	if allowed[2].port != 8443 {
		t.Fatalf("port parse: %+v", allowed[2])
	}
	if !allowed[3].unparsed {
		t.Fatalf("junk parse: %+v", allowed[3])
	}
}
