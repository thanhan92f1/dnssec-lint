package dnsseclint

import (
	"fmt"

	"github.com/miekg/dns"
)

// NSEC3IterationsInsecureLimit is the iteration count from which RFC 9276
// (section 3.2) allows validating resolvers to treat NSEC3 responses as
// insecure or bogus; several popular resolvers do so.
const NSEC3IterationsInsecureLimit = 100

// AlgorithmName returns the IANA mnemonic of a DNSSEC signing algorithm.
func AlgorithmName(alg uint8) string {
	if n, ok := dns.AlgorithmToString[alg]; ok {
		return fmt.Sprintf("%s(%d)", n, alg)
	}
	return fmt.Sprintf("ALG%d", alg)
}

// DigestName returns the IANA mnemonic of a DS digest type.
func DigestName(t uint8) string {
	switch t {
	case dns.SHA1:
		return "SHA-1(1)"
	case dns.SHA256:
		return "SHA-256(2)"
	case dns.GOST94:
		return "GOST R 34.11-94(3)"
	case dns.SHA384:
		return "SHA-384(4)"
	}
	return fmt.Sprintf("DIGEST%d", t)
}

// AlgorithmPolicy grades a DNSSEC signing algorithm for use in a zone (that is,
// for signing, not for validation) following the recommendations of RFC 8624
// section 3.1, as moved to the IANA registry by RFC 9904 and updated by
// RFC 9905 (SHA-1 based algorithms are MUST NOT for signing).
func AlgorithmPolicy(alg uint8) (Severity, string) {
	switch alg {
	case dns.RSASHA256, dns.ECDSAP256SHA256:
		return Pass, "MUST for signing (RFC 8624)"
	case dns.ED25519:
		return Pass, "RECOMMENDED for signing (RFC 8624)"
	case dns.ECDSAP384SHA384, dns.ED448:
		return Pass, "MAY be used for signing (RFC 8624)"
	case dns.RSASHA512:
		return Info, "NOT RECOMMENDED for signing (RFC 8624); prefer ECDSAP256SHA256 or ED25519"
	case dns.RSASHA1, dns.RSASHA1NSEC3SHA1:
		return Error, "MUST NOT be used for signing (RFC 9905); validators that disable SHA-1 treat the zone as insecure or bogus"
	case dns.RSAMD5, dns.DSA, dns.DSANSEC3SHA1, dns.ECCGOST:
		return Error, "MUST NOT be used for signing (RFC 8624); most validators no longer support it"
	case dns.INDIRECT, dns.PRIVATEDNS, dns.PRIVATEOID:
		return Warning, "private or indirect algorithm; public validators will treat the zone as insecure"
	}
	return Warning, "unassigned or unknown algorithm; validators will treat the zone as insecure"
}

// DigestPolicy grades a DS digest type following RFC 8624 section 3.3 as
// updated by RFC 9905 (SHA-1 is MUST NOT for delegation).
func DigestPolicy(t uint8) (Severity, string) {
	switch t {
	case dns.SHA256:
		return Pass, "MUST (RFC 8624)"
	case dns.SHA384:
		return Pass, "MAY (RFC 8624)"
	case dns.SHA1:
		return Warning, "MUST NOT be used in new DS records (RFC 9905); publish a SHA-256 DS instead"
	case dns.GOST94:
		return Warning, "MUST NOT be used (RFC 8624); most validators ignore it"
	}
	return Warning, "unknown digest type; validators will ignore this DS"
}

// NSEC3Params holds the NSEC3 hashing parameters of a zone.
type NSEC3Params struct {
	Hash       uint8
	Flags      uint8
	Iterations uint16
	// Salt is hex encoded, empty for no salt.
	Salt string
}

// String formats p in zone-file presentation order.
func (p NSEC3Params) String() string {
	salt := p.Salt
	if salt == "" {
		salt = "-"
	}
	return fmt.Sprintf("%d %d %d %s", p.Hash, p.Flags, p.Iterations, salt)
}

// NSEC3Policy checks NSEC3 parameters against RFC 9276. server is copied into
// the findings.
func NSEC3Policy(p NSEC3Params, server string) []Finding {
	var out []Finding
	add := func(sev Severity, code, format string, args ...any) {
		out = append(out, Finding{Severity: sev, Code: code, Message: fmt.Sprintf(format, args...), Server: server})
	}
	if p.Hash != dns.SHA1 {
		add(Error, CodeNSEC3Hash, "NSEC3 hash algorithm %d is not SHA-1(1), the only defined algorithm; validators cannot use it", p.Hash)
	}
	switch {
	case p.Iterations >= NSEC3IterationsInsecureLimit:
		add(Error, CodeNSEC3Iterations,
			"NSEC3 uses %d additional iterations; RFC 9276 requires 0 and resolvers may treat %d or more as insecure or SERVFAIL",
			p.Iterations, NSEC3IterationsInsecureLimit)
	case p.Iterations > 0:
		add(Warning, CodeNSEC3Iterations,
			"NSEC3 uses %d additional iterations; RFC 9276 section 3.1 says it MUST be 0", p.Iterations)
	}
	if p.Salt != "" {
		add(Warning, CodeNSEC3Salt,
			"NSEC3 uses a salt (%s); RFC 9276 section 3.1 says operators SHOULD NOT use a salt", p.Salt)
	}
	if p.Flags&1 == 1 {
		add(Info, CodeNSEC3OptOut,
			"NSEC3 opt-out is set; RFC 9276 recommends it only for very large, delegation-centric zones")
	}
	return out
}
