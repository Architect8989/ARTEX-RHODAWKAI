package sandbox

import (
	"fmt"
	"net/netip"
	"strings"
)

// PR22: the universal, fail-closed operator opt-in for private/internal
// (RFC1918 & IPv6 ULA) target CIDRs. Configuration is deployment-only —
// the artex-runner reads EnvPEPAllowPrivateCIDRs, validates it strictly
// here, reports it on /v1/health, and forwards it into every spawned
// artex-pep-<task> container. It is NEVER a worker env var, CLI flag or
// task/scope API parameter, and it is off by default: an unset or empty
// variable keeps the historical all-private-blocked behavior byte for byte.
const (
	// EnvPEPAllowPrivateCIDRs carries the operator's comma-separated
	// RFC1918/ULA allowlist into the runner and on into each PEP.
	EnvPEPAllowPrivateCIDRs = "RHODAWK_PEP_ALLOW_PRIVATE_CIDRS"
	// EnvPEPNeverCIDRs carries the runner's dynamically computed runtime
	// never_cidrs (Docker bridge gateways, control-plane subnets, host
	// addresses) into each PEP. Always forwarded, never hardcoded.
	EnvPEPNeverCIDRs = "RHODAWK_PEP_NEVER_CIDRS"
)

// pepAllowablePrivatePrefixes bounds the opt-in: only strict subnets of
// RFC1918 or IPv6 ULA may ever be allowed. Everything else — default route,
// public, loopback, link-local/IMDS, CGNAT/Tailscale, multicast, reserved,
// documentation — fails validation.
var pepAllowablePrivatePrefixes = mustParsePrefixes([]string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"fc00::/7",
})

// pepForbiddenPrivatePrefixes are cloud instance-metadata endpoints that sit
// INSIDE the allowable space (fd00:ec2::/32 is inside fc00::/7). An entry
// equal to one of them is refused at startup even though containment alone
// would accept it — the PEP's runtime guard blocks them regardless, and the
// boot refusal makes the misconfiguration impossible to miss. Mirrors the
// runner's internal/managementnet metadata list.
var pepForbiddenPrivatePrefixes = mustParsePrefixes([]string{
	"fd00:ec2::254/128",      // AWS IMDS over IPv6
	"fd00:ec2::23/128",       // ECS task metadata / EKS Pod Identity over IPv6
	"fd20:ce::254/128",       // GCP workload metadata server over IPv6
	"fd00:c1::a9fe:a9fe/128", // Oracle Cloud Infrastructure over IPv6
	"fd00:42::42/128",        // Scaleway over IPv6
	"fd00:a9fe:a9fe::1/128",  // Akamai (Linode) over IPv6
	"fd00:100::100:200/128",  // reported for Alibaba Cloud over IPv6
	"100.100.100.200/32",     // Alibaba Cloud metadata (outside RFC1918, listed for the message)
	"168.63.129.16/32",       // Azure WireServer (outside RFC1918, listed for the message)
	"192.0.0.192/32",         // Oracle Cloud Infrastructure Classic (outside RFC1918, listed for the message)
})

// ParseAllowPrivateCIDRs parses and validates the operator's
// RHODAWK_PEP_ALLOW_PRIVATE_CIDRS value. Empty/whitespace input yields nil
// (the fail-closed default: every RFC1918/ULA target stays blocked). Each
// comma-separated entry must parse as an IPv4/IPv6 CIDR (a bare IP is
// normalized to /32 or /128, host bits are masked), must be strictly
// contained in RFC1918 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) or IPv6
// ULA (fc00::/7), and must not be a cloud instance-metadata endpoint.
// Anything else is an error: the runner refuses to start rather than widen
// containment on a bad configuration. Returns the canonical masked prefixes
// in operator order, de-duplicated.
func ParseAllowPrivateCIDRs(raw string) ([]string, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return nil, nil
	}
	var (
		out  []string
		seen = map[netip.Prefix]bool{}
	)
	for _, entry := range strings.Split(text, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return nil, fmt.Errorf("%s: empty CIDR entry in %q (fail closed)",
				EnvPEPAllowPrivateCIDRs, text)
		}
		pfx, err := netip.ParsePrefix(entry)
		if err != nil {
			// A bare IP is an operator-friendly host route.
			addr, aerr := netip.ParseAddr(entry)
			if aerr != nil {
				return nil, fmt.Errorf("%s: malformed CIDR entry %q: %w (fail closed)",
					EnvPEPAllowPrivateCIDRs, entry, aerr)
			}
			bits := 32
			if addr.Is6() && !addr.Is4In6() {
				bits = 128
			}
			pfx = netip.PrefixFrom(addr.Unmap(), bits)
		}
		pfx = pfx.Masked()
		if !pfx.IsValid() {
			return nil, fmt.Errorf("%s: invalid CIDR entry %q (fail closed)",
				EnvPEPAllowPrivateCIDRs, entry)
		}
		contained := false
		for _, big := range pepAllowablePrivatePrefixes {
			if big.Bits() <= pfx.Bits() && big.Contains(pfx.Addr()) &&
				big.Addr().Is4() == pfx.Addr().Is4() {
				contained = true
				break
			}
		}
		if !contained {
			return nil, fmt.Errorf(
				"%s: entry %q (normalized %s) is not strictly contained in RFC1918 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) or IPv6 ULA (fc00::/7) — refusing to start (fail closed)",
				EnvPEPAllowPrivateCIDRs, entry, pfx)
		}
		for _, bad := range pepForbiddenPrivatePrefixes {
			if pfx == bad {
				return nil, fmt.Errorf(
					"%s: entry %q is a cloud instance-metadata endpoint and must never be allowed (fail closed)",
					EnvPEPAllowPrivateCIDRs, entry)
			}
		}
		if !seen[pfx] {
			seen[pfx] = true
			out = append(out, pfx.String())
		}
	}
	return out, nil
}
