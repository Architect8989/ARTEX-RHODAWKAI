package server

// scope_target_match.go — the L3 split-brain guard.
//
// PR8 made compiled scope manifests authoritative for task binding, but the
// binding only verified the staged artifact's bytes: a task could be created
// bound to a manifest while its seeded targets (the goal's primary host, the
// whitelisted intercept rules, the credential domains) point at hosts the
// manifest never authorized — and the per-task PEP then refuses the very
// traffic the task was seeded to produce.
//
// This file validates every seeded target against the bound manifest's
// allow/exclude patterns BEFORE the task row is persisted (POST /api/tasks)
// or a rebind lands (PATCH /api/tasks/{id}), answering 422
// TARGET_OUTSIDE_MANIFEST on the first target the manifest does not cover.
//
// The matching semantics mirror the Python PEP's runtime gate
// (pep/rhodawk/tools/scope_checker.py) exactly, so a target this file accepts
// is a target the PEP's DNS/HTTP planes will let through, and vice versa:
//
//   - exclusions win over allows; an exact exclusion covers the host AND all
//     its subdomains, a "*." exclusion keeps anchored subdomain semantics;
//   - allow patterns match exactly ("target.com") or anchored-subdomain-only
//     ("*.target.com" never matches the apex itself);
//   - pattern ports must equal the target's effective port (explicit, else
//     443 for https — the PEP's default for scheme-less hosts — else 80);
//   - pattern paths match as prefix with a segment boundary;
//   - IP targets must fall inside an allow IP/CIDR and outside every excluded
//     one;
//   - anything unparseable is out of scope (fail closed), both as target and
//     as pattern.

import (
	"net/netip"
	"net/url"
	"strings"
)

// scopeTarget is one parsed candidate target (scope_checker._normalize_and_parse).
type scopeTarget struct {
	isIP    bool
	host    string // lowercase hostname, trailing dot stripped (IP literal for isIP)
	ip      netip.Addr
	port    int  // effective port: explicit, else 443 (https) / 80 (http)
	hasPort bool // the target spelled an explicit :port
	path    string
}

// scopeCodeTargetOutside is the machine-readable code of the L3 guard.
const scopeCodeTargetOutside = "TARGET_OUTSIDE_MANIFEST"

// forbiddenTargetChars mirrors scope_checker._FORBIDDEN_URL_CHARS: control
// chars, space, DEL/C1, backslash (browsers treat "\" as "/", urlsplit does
// not — the whole candidate is rejected when one is present).
func forbiddenTargetChars(r rune) bool {
	return r <= 0x20 || (r >= 0x7f && r <= 0x9f) || r == '\\'
}

// parseScopeTarget parses a bare host, IP/CIDR-free address or URL into a
// target the manifest matcher can judge. Scheme-less input defaults to https
// (the PEP's own default), so a bare "sub.acme.example" and a pasted
// "https://sub.acme.example/x" behave identically. ok=false = out of scope.
func parseScopeTarget(raw string) (scopeTarget, bool) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" || strings.ContainsFunc(s, forbiddenTargetChars) {
		return scopeTarget{}, false
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return scopeTarget{}, false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return scopeTarget{}, false
	}
	// One trailing FQDN root dot is canonicalized ("target.com." == "target.com").
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return scopeTarget{}, false
	}
	hasPort := u.Port() != ""
	port := 0
	if hasPort {
		// Go's url.Parse already validates port syntax; the range check
		// (<=65535) mirrors Python's urlsplit().port ValueError → reject.
		p := parseDecimalPort(u.Port())
		if p <= 0 {
			return scopeTarget{}, false
		}
		port = p
	}
	t := scopeTarget{host: host, hasPort: hasPort, port: port, path: u.Path}
	switch {
	case strings.Contains(host, ":"): // IPv6 literal
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return scopeTarget{}, false
		}
		t.isIP, t.ip = true, ip
	case digitTerminated(host): // dotted-quad-ish: must parse as IPv4
		ip, err := netip.ParseAddr(host)
		if err != nil {
			if lastLabelDecimal(host) {
				return scopeTarget{}, false // ambiguous IP encoding, mirroring the PEP
			}
			// falls through to the domain checks below
		} else {
			t.isIP, t.ip = true, ip
			break
		}
		if !validScopeHostname(host) {
			return scopeTarget{}, false
		}
	case !validScopeHostname(host):
		return scopeTarget{}, false
	}
	if !t.isIP {
		if lastLabelIsHexPrefixed(host) {
			return scopeTarget{}, false // "0x..." final label: ambiguous encoding
		}
	}
	if t.port == 0 && !t.hasPort {
		if u.Scheme == "http" {
			t.port = 80
		} else {
			t.port = 443
		}
	}
	return t, true
}

func digitTerminated(host string) bool {
	if host == "" {
		return false
	}
	return host[len(host)-1] >= '0' && host[len(host)-1] <= '9'
}

func lastLabelDecimal(host string) bool {
	if i := strings.LastIndexByte(host, '.'); i >= 0 {
		return isDecimalPort(host[i+1:])
	}
	return isDecimalPort(host)
}

func lastLabelIsHexPrefixed(host string) bool {
	if i := strings.LastIndexByte(host, '.'); i >= 0 {
		return strings.HasPrefix(host[i+1:], "0x")
	}
	return strings.HasPrefix(host, "0x")
}

func isDecimalPort(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func parseDecimalPort(s string) int {
	if !isDecimalPort(s) {
		return 0
	}
	v := 0
	for _, r := range s {
		v = v*10 + int(r-'0')
	}
	if v > 65535 {
		return 0
	}
	return v
}

// validScopeHostname mirrors _HOSTNAME_CHARS plus the empty-label guards.
func validScopeHostname(host string) bool {
	if host == "" || host[0] == '.' || strings.Contains(host, "..") {
		return false
	}
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
		default:
			return false
		}
	}
	if strings.HasSuffix(host, ".") {
		return false
	}
	return true
}

// scopePattern is one parsed manifest pattern (scope_checker._parse_pattern).
type scopePattern struct {
	raw      string
	isIP     bool
	ipNet    netip.Prefix
	host     string // wildcard-free host form ("*.target.com" keeps the "*." prefix)
	wild     bool   // "*." anchored-subdomain pattern
	port     int    // 0 = any
	path     string // "" = any
	unparsed bool   // unusable pattern: never matches (fail closed), like the PEP's warnings
}

// compileScopePatterns pre-parses a manifest's pattern list once. Unusable
// patterns are flagged (never match) instead of aborting: the same fail-closed
// posture the Python PEP takes.
func compileScopePatterns(patterns []string) []scopePattern {
	out := make([]scopePattern, 0, len(patterns))
	for _, raw := range patterns {
		out = append(out, parseScopePattern(raw))
	}
	return out
}

func parseScopePattern(raw string) scopePattern {
	p := scopePattern{raw: raw}
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		p.unparsed = true
		return p
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	// IP or CIDR first ("/" is a prefix separator, not only a path one).
	if addr, err := netip.ParseAddr(s); err == nil {
		p.isIP = true
		p.ipNet = netip.PrefixFrom(addr, addr.BitLen())
		return p
	}
	if prefix, err := netip.ParsePrefix(s); err == nil {
		p.isIP = true
		p.ipNet = prefix.Masked()
		return p
	}
	// domain[:port][/path]
	if i := strings.IndexByte(s, '/'); i >= 0 {
		hostPort, path := s[:i], s[i:]
		s = hostPort
		p.path = path
	}
	host := s
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		portS := host[i+1:]
		v := parseDecimalPort(portS)
		if v <= 0 {
			p.unparsed = true // invalid port: pattern never matches
			return p
		}
		p.port = v
		host = host[:i]
	}
	host = strings.TrimSuffix(host, ".")
	// A bare IP that arrived with a port or path routes back to an IP rule
	// (ports/paths are unsupported on IP patterns and dropped, like the PEP).
	if addr, err := netip.ParseAddr(host); err == nil {
		p.isIP = true
		p.ipNet = netip.PrefixFrom(addr, addr.BitLen())
		return p
	}
	if strings.HasPrefix(host, "*.") {
		base := host[2:]
		if base == "" || strings.Contains(base, "*") || !validScopeHostname(base) || !strings.Contains(base, ".") {
			p.unparsed = true
			return p
		}
		p.host, p.wild = host, true
		return p
	}
	if strings.Contains(host, "*") || !validScopeHostname(host) {
		p.unparsed = true
		return p
	}
	p.host = host
	return p
}

// scopeDomainMatches mirrors _domain_matches: "*.target.com" matches anchored
// subdomains only (the apex excluded); a bare pattern matches exactly.
func scopeDomainMatches(hostname, pattern string) bool {
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".target.com"
		return strings.HasSuffix(hostname, suffix) && hostname != suffix[1:]
	}
	return hostname == pattern
}

// scopeExclusionMatches mirrors _exclusion_matches: an exact exclusion covers
// the host AND its subdomains; a wildcard exclusion keeps anchored semantics.
func scopeExclusionMatches(hostname, pattern string) bool {
	if strings.HasPrefix(pattern, "*.") {
		return scopeDomainMatches(hostname, pattern)
	}
	return hostname == pattern || strings.HasSuffix(hostname, "."+pattern)
}

// scopePathMatches mirrors _path_matches: prefix match with a segment
// boundary; an empty or "/" pattern path matches any path.
func scopePathMatches(urlPath, patternPath string) bool {
	if patternPath == "" || patternPath == "/" {
		return true
	}
	up := urlPath
	if up == "" {
		up = "/"
	}
	if strings.HasSuffix(patternPath, "/") {
		return up == patternPath[:len(patternPath)-1] || strings.HasPrefix(up, patternPath)
	}
	return up == patternPath || strings.HasPrefix(up, patternPath+"/")
}

// scopeManifestJudge is one manifest's compiled, reusable target judge.
type scopeManifestJudge struct {
	allows   []scopePattern
	excludes []scopePattern
}

func newScopeManifestJudge(m *ManifestPatterns) *scopeManifestJudge {
	return &scopeManifestJudge{
		allows:   compileScopePatterns(m.Allow),
		excludes: compileScopePatterns(m.Exclude),
	}
}

// ManifestPatterns is the minimal manifest view the judge needs (kept
// structural so tests can build it directly from a parsed manifest).
type ManifestPatterns struct {
	Allow   []string
	Exclude []string
}

// inScope decides one parsed target with the PEP's decision order:
// exclusions first, then allows (domain: host+port+path; IP: CIDR contains).
// Returns (inScope, reason).
func (j *scopeManifestJudge) inScope(t scopeTarget) (bool, string) {
	if t.isIP {
		for _, e := range j.excludes {
			if e.isIP && e.ipNet.Contains(t.ip) {
				return false, "inside excluded range " + e.raw
			}
		}
		for _, a := range j.allows {
			if a.isIP && a.ipNet.Contains(t.ip) {
				return true, "matches in-scope IP rule " + a.raw
			}
		}
		return false, "matches no in-scope IP/CIDR rule"
	}
	host := t.host
	for _, e := range j.excludes {
		if e.isIP || e.unparsed {
			continue
		}
		if scopeExclusionMatches(host, e.host) {
			return false, "matches exclusion " + e.raw
		}
	}
	for _, a := range j.allows {
		if a.isIP || a.unparsed {
			continue
		}
		if !scopeDomainMatches(host, a.host) {
			continue
		}
		if a.port != 0 && a.port != t.port {
			continue
		}
		if !scopePathMatches(t.path, a.path) {
			continue
		}
		return true, "matches in-scope rule " + a.raw
	}
	return false, "matches no in-scope rule"
}

// targetInScope parses raw and judges it; unparseable targets are out of
// scope (fail closed), mirroring is_in_scope's malformed-input posture.
func (j *scopeManifestJudge) targetInScope(raw string) (bool, string) {
	t, ok := parseScopeTarget(raw)
	if !ok {
		return false, "target is malformed or ambiguous"
	}
	return j.inScope(t)
}

// rulePatternInScope judges one intercept-rule pattern against the manifest
// under the rule's own runtime breadth (db.EvaluateAssetGate semantics):
//
//	exact_domain / exact_url  → the pattern as a concrete target;
//	exact_ip                  → the IP as a concrete target;
//	cidr                      → the whole range must sit inside one allow
//	                            prefix and overlap no exclusion;
//	domain_suffix / fuzzy_domain → suffix rules cover the apex AND every
//	                            subdomain (db.DomainSuffixPattern), fuzzy is
//	                            broader still, so the base must be in scope
//	                            AND the subdomain space must be allowed;
//	fuzzy_ip                  → parsed like an IP, else fail closed.
//
// A rule whose match set reaches outside the manifest is exactly the
// split-brain this guard exists for, even when the rule is disabled.
func (j *scopeManifestJudge) rulePatternInScope(kind, pattern string) (bool, string) {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return true, ""
	}
	switch kind {
	case "exact_domain", "exact_url":
		return j.targetInScope(p)
	case "exact_ip", "fuzzy_ip":
		return j.targetInScope(p)
	case "cidr":
		return j.cidrInScope(p)
	case "domain_suffix", "fuzzy_domain":
		base := strings.TrimSpace(p)
		if rest, ok := strings.CutPrefix(base, "*."); ok {
			base = rest
		} else {
			base = strings.TrimPrefix(base, ".")
		}
		if in, reason := j.targetInScope(base); !in {
			return false, "suffix rule base " + base + " " + reason
		}
		// The subdomain space: one wildcard allow must cover it ("probe."
		// is a stand-in subdomain; an exact apex allow does not match it).
		probe := "probe." + base
		for _, a := range j.allows {
			if !a.isIP && !a.unparsed && scopeDomainMatches(probe, a.host) {
				return true, "suffix rule base " + base + " and its subdomains are allowed by " + a.raw
			}
		}
		return false, "suffix rule " + p + " covers subdomains of " + base + " that no allow pattern authorizes"
	default:
		// Unknown kind: treat the pattern as a plain target (fail closed on
		// anything unparseable).
		return j.targetInScope(p)
	}
}

// cidrInScope validates a CIDR rule range: CIDR-aligned containment math on
// masked prefixes (both sides are Masked(), so allow ⊇ range iff allow's
// length is <= the range's and they share the range's first allow-length bits;
// overlap is the same test in either nesting direction).
func (j *scopeManifestJudge) cidrInScope(raw string) (bool, string) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		// Bare IPs are already handled by the exact_ip branch; anything
		// unparseable as a range fails closed.
		return false, "cidr rule " + raw + " is malformed or ambiguous"
	}
	rng := prefix.Masked()
	for _, e := range j.excludes {
		if !e.isIP {
			continue
		}
		if j.prefixesOverlap(rng, e.ipNet) {
			return false, "cidr rule " + raw + " overlaps excluded range " + e.raw
		}
	}
	for _, a := range j.allows {
		if !a.isIP {
			continue
		}
		if a.ipNet.Bits() <= rng.Bits() && netip.PrefixFrom(rng.Addr(), a.ipNet.Bits()).Masked() == a.ipNet {
			return true, "cidr rule " + raw + " sits inside in-scope range " + a.raw
		}
	}
	return false, "cidr rule " + raw + " is not inside any in-scope IP/CIDR rule"
}

// prefixesOverlap reports whether two masked CIDR prefixes share any address.
func (j *scopeManifestJudge) prefixesOverlap(a, b netip.Prefix) bool {
	if a.Bits() > b.Bits() {
		a, b = b, a
	}
	// a is the shorter (broader) prefix: they overlap iff b sits inside a.
	return netip.PrefixFrom(b.Addr(), a.Bits()).Masked() == a
}
