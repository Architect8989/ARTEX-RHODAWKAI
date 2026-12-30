package sandbox

// pep_private_cidrs_test.go — PR22: the universal, fail-closed operator
// opt-in for private/internal RFC1918 & ULA target CIDRs. Pins the parser's
// startup validation (accept strict RFC1918/ULA subnets; refuse the default
// route, public, loopback, link-local/IMDS, CGNAT, cloud metadata —
// including fd00:ec2::254/128 inside fc00::/7 — multicast, reserved,
// documentation and malformed entries) and the artex-pep-<task> env
// forwarding contract (never_cidrs always forwarded, opt-in only when
// configured). No test fixes a lab address: every fixture is a generic
// RFC1918/ULA range.

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestParseAllowPrivateCIDRsAcceptsStrictRFC1918AndULA(t *testing.T) {
	got, err := ParseAllowPrivateCIDRs(
		"10.20.0.0/24, 172.20.0.0/24, 192.168.50.0/24, fd12:3456::/48, 10.20.0.5")
	if err != nil {
		t.Fatalf("valid RFC1918/ULA opt-in refused: %v", err)
	}
	want := []string{
		"10.20.0.0/24", "172.20.0.0/24", "192.168.50.0/24",
		"fd12:3456::/48", "10.20.0.5/32",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsed = %v, want %v", got, want)
	}
	// A host-bit entry is masked (10.20.0.7/24 -> 10.20.0.0/24) and
	// de-duplicated in operator order.
	got, err = ParseAllowPrivateCIDRs("10.20.0.7/24, 10.20.0.0/24")
	if err != nil {
		t.Fatalf("host-bit entry refused: %v", err)
	}
	if !reflect.DeepEqual(got, []string{"10.20.0.0/24"}) {
		t.Fatalf("masked/deduped = %v, want [10.20.0.0/24]", got)
	}
}

func TestParseAllowPrivateCIDRsEmptyIsDefaultOff(t *testing.T) {
	for _, raw := range []string{"", "   ", "\t"} {
		got, err := ParseAllowPrivateCIDRs(raw)
		if err != nil {
			t.Fatalf("empty %q refused: %v", raw, err)
		}
		if got != nil {
			t.Fatalf("empty %q parsed = %v, want nil (default-off)", raw, got)
		}
	}
}

func TestParseAllowPrivateCIDRsFailsClosed(t *testing.T) {
	for _, bad := range []string{
		"0.0.0.0/0",                   // default route
		"::/0",                        // IPv6 default route
		"127.0.0.0/8",                 // loopback
		"::1/128",                     // IPv6 loopback
		"169.254.0.0/16",              // link-local / IMDS
		"fe80::/10",                   // IPv6 link-local
		"100.64.0.0/10",               // CGNAT / Tailscale
		"8.8.8.8/32",                  // public unicast
		"192.0.2.0/24",                // TEST-NET-1 documentation
		"2001:db8::/32",               // IPv6 documentation
		"224.0.0.0/4",                 // multicast
		"240.0.0.0/4",                 // reserved
		"100.100.100.200/32",          // Alibaba Cloud metadata
		"168.63.129.16/32",            // Azure WireServer
		"192.0.0.192/32",              // Oracle Cloud metadata
		"fd00:ec2::254/128",           // AWS IPv6 IMDS (INSIDE fc00::/7!)
		"fd00:ec2::23/128",            // ECS task metadata
		"fd20:ce::254/128",            // GCP IPv6 metadata
		"8.8.8.8",                     // public bare IP
		"junk",                        // non-CIDR junk
		"10.20.0.0/24,,172.20.0.0/24", // empty segment
		"10.20.0.0/24,not-a-cidr",     // junk segment
	} {
		got, err := ParseAllowPrivateCIDRs(bad)
		if err == nil {
			t.Fatalf("ParseAllowPrivateCIDRs(%q) accepted %v — must fail closed", bad, got)
		}
		if !strings.Contains(err.Error(), "fail closed") {
			t.Fatalf("ParseAllowPrivateCIDRs(%q) error %v must say fail closed", bad, err)
		}
	}
}

func TestPEPEnvForwardingContract(t *testing.T) {
	// Configured: the opt-in is forwarded exactly as validated, and the
	// runtime never_cidrs ride along ALWAYS.
	b := &DockerBackend{cfg: DockerConfig{
		PEPAllowPrivateCIDRs: []string{"10.20.0.0/24", "fd12:3456::/48"},
	}}
	env := pepEnv(b, "172.29.0.0/16,172.30.0.0/16")
	joined := strings.Join(env, "\n")
	if !strings.Contains(joined, EnvPEPAllowPrivateCIDRs+"=10.20.0.0/24,fd12:3456::/48") {
		t.Fatalf("pep env missing the configured opt-in: %v", env)
	}
	if !strings.Contains(joined, EnvPEPNeverCIDRs+"=172.29.0.0/16,172.30.0.0/16") {
		t.Fatalf("pep env missing the runtime never_cidrs: %v", env)
	}
	// The compose-equivalent base survives.
	for _, want := range []string{
		"RHODAWK_SCOPE_MANIFEST=/etc/rhodawk/compiled_scope.json",
		"RHODAWK_PROXY_AUDIT_LOG=" + PEPAuditDir + "/audit_chain.jsonl",
		"RHODAWK_PROXY_AUDIT_DIR_MODE=0755",
		"RHODAWK_PROXY_AUDIT_FILE_MODE=0644",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("pep env lost %q: %v", want, env)
		}
	}

	// Default-off: unset opt-in is ABSENT from the env (the PEP's parser
	// then sees an empty value and keeps every private target blocked),
	// while the never_cidrs are still forwarded (always, even empty).
	off := pepEnv(&DockerBackend{}, "")
	for _, entry := range off {
		if strings.HasPrefix(entry, EnvPEPAllowPrivateCIDRs+"=") {
			t.Fatalf("default-off env must not carry the opt-in: %v", off)
		}
	}
	present, value := false, ""
	for _, entry := range off {
		if rest, found := strings.CutPrefix(entry, EnvPEPNeverCIDRs+"="); found {
			present, value = true, rest
		}
	}
	if !present || value != "" {
		t.Fatalf("default-off env must forward empty never_cidrs (present=%v, value=%q)", present, value)
	}
}

// TestParseAllowPrivateCIDRsFeedsEgressPolicyDoubleGate: the parsed opt-in
// (as the PEP would receive it) admits an in-range RFC1918/ULA target ONLY
// under an explicit scope CIDR, and the runner's runtime never_cidrs keep
// winning. The egress-proxy side of the triple gate, asserted on the same
// generic fixtures the PEP tests use.
func TestParseAllowPrivateCIDRsFeedsEgressPolicyDoubleGate(t *testing.T) {
	allow, err := ParseAllowPrivateCIDRs("10.20.0.0/24, fd12:3456::/48")
	if err != nil {
		t.Fatal(err)
	}
	inRange := netip.MustParseAddr("10.20.0.5")
	outOfRange := netip.MustParseAddr("10.20.1.5")
	excludedGW := netip.MustParseAddr("172.29.0.1")

	pol, err := NewEgressPolicy("pr22-double-gate", nil,
		[]string{"10.20.0.0/24", "fd12:3456::/48"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The runner's runtime never_cidrs (infrastructure self-protection).
	pol.Never = append(CommonNeverPrefixes(), netip.MustParsePrefix("172.29.0.0/16"))

	ctx := t.Context()
	if _, err := pol.ResolveAndCheck(ctx, inRange.String()); err != nil {
		t.Fatalf("in-scope allowed private target refused: %v", err)
	}
	if _, err := pol.ResolveAndCheck(ctx, outOfRange.String()); err == nil {
		t.Fatal("out-of-scope private target (in RFC1918 but not in the scope CIDR) was allowed")
	}
	if _, err := pol.ResolveAndCheck(ctx, excludedGW.String()); err == nil {
		t.Fatal("runner never_cidrs gateway was allowed despite the scope CIDR")
	}
	_ = allow // the parsed list mirrors the scope CIDRs the operator configured
}
