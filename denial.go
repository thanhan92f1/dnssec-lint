package dnsseclint

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

// canonicalCompare orders two domain names in the canonical DNS name order of
// RFC 4034 section 6.1: labels are compared right to left as octet strings
// with ASCII letters lower-cased, and a name sorts before the names below it.
func canonicalCompare(a, b string) int {
	la, lb := wireLabels(a), wireLabels(b)
	i, j := len(la)-1, len(lb)-1
	for i >= 0 && j >= 0 {
		if c := bytes.Compare(la[i], lb[j]); c != 0 {
			return c
		}
		i--
		j--
	}
	switch {
	case len(la) < len(lb):
		return -1
	case len(la) > len(lb):
		return 1
	}
	return 0
}

// wireLabels returns the labels of name in wire form (escapes such as \001
// decoded), lower-cased for ASCII letters only.
func wireLabels(name string) [][]byte {
	buf := make([]byte, 256)
	n, err := dns.PackDomainName(dns.Fqdn(name), buf, 0, nil, false)
	if err != nil {
		// Not a valid name; fall back to the presentation labels.
		var out [][]byte
		for _, l := range dns.SplitDomainName(name) {
			out = append(out, asciiLower([]byte(l)))
		}
		return out
	}
	var out [][]byte
	for i := 0; i < n && buf[i] != 0; {
		l := int(buf[i])
		if i+1+l > n {
			break
		}
		out = append(out, asciiLower(buf[i+1:i+1+l]))
		i += 1 + l
	}
	return out
}

func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// nsecCovers reports whether the NSEC record proves that name does not exist,
// that is owner < name < next in canonical order, accounting for the last
// NSEC of the zone whose next name wraps around to the apex.
func nsecCovers(n *dns.NSEC, name string) bool {
	owner, next := n.Hdr.Name, n.NextDomain
	if canonicalCompare(owner, next) < 0 {
		return canonicalCompare(owner, name) < 0 && canonicalCompare(name, next) < 0
	}
	// Last NSEC in the chain (or a single-name zone).
	return canonicalCompare(owner, name) < 0 || canonicalCompare(name, next) < 0
}

func parentName(n string) string {
	i, end := dns.NextLabel(n, 0)
	if end || i >= len(n) {
		return "."
	}
	return n[i:]
}

// commonAncestor returns the longest common suffix of a and b in whole labels.
func commonAncestor(a, b string) string {
	n := dns.CompareDomainName(a, b)
	if n == 0 {
		return "."
	}
	labels := dns.SplitDomainName(a)
	return dns.Fqdn(strings.Join(labels[len(labels)-n:], "."))
}

// checkDenial validates the negative answer r for the nonexistent name qname.
// It returns the findings and, when NSEC3 is in use, the NSEC3 parameters.
func checkDenial(qname, zone string, r *dns.Msg, keys []*dns.DNSKEY, t timing, server string) ([]Finding, *NSEC3Params) {
	var fs []Finding
	add := func(sev Severity, code, format string, args ...any) {
		fs = append(fs, Finding{Severity: sev, Code: code, Message: fmt.Sprintf(format, args...), Server: server})
	}
	switch {
	case r.Rcode == dns.RcodeSuccess && len(r.Answer) > 0:
		add(Info, CodeWildcard, "the random name %s received an answer (a wildcard?); denial of existence was not tested", qname)
		return fs, nil
	case r.Rcode != dns.RcodeNameError && r.Rcode != dns.RcodeSuccess:
		add(Error, CodeServerRcode, "answered %s for the nonexistent name %s", dns.RcodeToString[r.Rcode], qname)
		return fs, nil
	case r.Rcode == dns.RcodeSuccess:
		add(Info, CodeDenialInvalid, "answered NOERROR without data for the random name %s (empty non-terminal or wildcard?)", qname)
	}

	// Verify every NSEC/NSEC3 RRset and the SOA in the authority section.
	var nsecs []*dns.NSEC
	var nsec3s []*dns.NSEC3
	checked := map[string]bool{}
	for _, rr := range r.Ns {
		h := rr.Header()
		switch v := rr.(type) {
		case *dns.NSEC:
			nsecs = append(nsecs, v)
		case *dns.NSEC3:
			nsec3s = append(nsec3s, v)
		case *dns.SOA:
		default:
			continue
		}
		key := dns.CanonicalName(h.Name) + "/" + dns.TypeToString[h.Rrtype]
		if checked[key] {
			continue
		}
		checked[key] = true
		set, sigs := rrsetOf(r.Ns, h.Name, h.Rrtype)
		vf, _ := verifyRRset(set, sigs, keys, zone, t, server)
		for _, f := range vf {
			if f.Severity != Pass {
				fs = append(fs, f)
			}
		}
	}

	switch {
	case len(nsecs) == 0 && len(nsec3s) == 0:
		add(Error, CodeDenialMissing, "negative answer for %s carries no NSEC or NSEC3 records; validating resolvers will answer SERVFAIL", qname)
		return fs, nil
	case len(nsec3s) > 0:
		nf, p := checkNSEC3Denial(qname, zone, r.Rcode, nsec3s, server)
		return append(fs, nf...), p
	}

	var cover *dns.NSEC
	for _, n := range nsecs {
		if equalNames(n.Hdr.Name, qname) {
			if r.Rcode == dns.RcodeNameError {
				add(Error, CodeDenialInvalid, "NXDOMAIN for %s but an NSEC record proves the name exists", qname)
				return fs, nil
			}
			cover = n
			break
		}
		if nsecCovers(n, qname) {
			cover = n
			break
		}
	}
	if cover == nil {
		add(Error, CodeDenialInvalid, "no NSEC record covers %s", qname)
		return fs, nil
	}
	if r.Rcode == dns.RcodeNameError {
		ce := commonAncestor(qname, cover.Hdr.Name)
		if alt := commonAncestor(qname, cover.NextDomain); dns.CountLabel(alt) > dns.CountLabel(ce) {
			ce = alt
		}
		wildcard := "*." + ce
		if ce == "." {
			wildcard = "*."
		}
		wildOK := false
		for _, n := range nsecs {
			if nsecCovers(n, wildcard) {
				wildOK = true
				break
			}
		}
		if !wildOK {
			add(Error, CodeDenialInvalid, "NXDOMAIN for %s does not prove that the wildcard %s does not exist", qname, wildcard)
			return fs, nil
		}
	}
	add(Pass, CodeDenialOK, "nonexistence of %s is proven with NSEC", qname)
	return fs, nil
}

func checkNSEC3Denial(qname, zone string, rcode int, nsec3s []*dns.NSEC3, server string) ([]Finding, *NSEC3Params) {
	var fs []Finding
	add := func(sev Severity, code, format string, args ...any) {
		fs = append(fs, Finding{Severity: sev, Code: code, Message: fmt.Sprintf(format, args...), Server: server})
	}
	first := nsec3s[0]
	params := &NSEC3Params{Hash: first.Hash, Flags: first.Flags, Iterations: first.Iterations, Salt: strings.ToUpper(first.Salt)}
	for _, n := range nsec3s[1:] {
		if n.Hash != first.Hash || n.Iterations != first.Iterations || !strings.EqualFold(n.Salt, first.Salt) {
			add(Error, CodeDenialInvalid, "NSEC3 records in one answer use different hash parameters")
			return fs, params
		}
		params.Flags |= n.Flags & 1
	}
	if first.Hash != dns.SHA1 {
		// Hashing is impossible; the policy check reports the algorithm.
		return fs, params
	}
	matches := func(name string) bool {
		for _, n := range nsec3s {
			if n.Match(name) {
				return true
			}
		}
		return false
	}
	covers := func(name string) bool {
		for _, n := range nsec3s {
			if n.Cover(name) {
				return true
			}
		}
		return false
	}
	if rcode == dns.RcodeNameError && matches(qname) {
		add(Error, CodeDenialInvalid, "NXDOMAIN for %s but an NSEC3 record matches the name", qname)
		return fs, params
	}
	// Closest encloser proof (RFC 5155 section 7.2.1).
	var nextCloser, ce string
	for n := qname; dns.IsSubDomain(zone, n) && n != "."; n = parentName(n) {
		p := parentName(n)
		if !dns.IsSubDomain(zone, p) {
			break
		}
		if matches(p) {
			ce, nextCloser = p, n
			break
		}
	}
	if ce == "" {
		add(Error, CodeDenialInvalid, "no NSEC3 record matches a closest encloser of %s", qname)
		return fs, params
	}
	if rcode == dns.RcodeNameError {
		if !covers(nextCloser) {
			add(Error, CodeDenialInvalid, "no NSEC3 record covers the next closer name %s", nextCloser)
			return fs, params
		}
		if !covers("*." + ce) {
			add(Error, CodeDenialInvalid, "NXDOMAIN for %s does not prove that the wildcard *.%s does not exist", qname, ce)
			return fs, params
		}
	}
	add(Pass, CodeDenialOK, "nonexistence of %s is proven with NSEC3 (%s)", qname, params)
	return fs, params
}
