package dnsseclint

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Defaults used when the corresponding Options field is zero.
const (
	DefaultTimeout       = 5 * time.Second
	DefaultUDPSize       = 1232
	DefaultExpiryWarning = 7 * 24 * time.Hour
	DefaultClockSkew     = 5 * time.Minute
	DefaultPort          = "53"
)

// Sample is an extra RRset whose signatures should be validated on every
// server, for example www.example.com/A.
type Sample struct {
	Name string
	Type uint16
}

// String formats s as NAME/TYPE.
func (s Sample) String() string { return s.Name + "/" + dns.TypeToString[s.Type] }

// ParseSample parses "NAME/TYPE", for example "www/A" or "example.com./MX".
// The name may be "@" for the zone apex; names are made absolute relative to
// the zone by Check.
func ParseSample(s string) (Sample, error) {
	i := strings.LastIndex(s, "/")
	if i <= 0 || i == len(s)-1 {
		return Sample{}, fmt.Errorf("sample %q: want NAME/TYPE, for example www/A", s)
	}
	t, ok := dns.StringToType[strings.ToUpper(s[i+1:])]
	if !ok {
		return Sample{}, fmt.Errorf("sample %q: unknown RR type %q", s, s[i+1:])
	}
	if _, ok := dns.IsDomainName(s[:i]); !ok && s[:i] != "@" {
		return Sample{}, fmt.Errorf("sample %q: invalid name", s)
	}
	return Sample{Name: s[:i], Type: t}, nil
}

// Options configures Check. The zero value is not usable on its own: set
// Resolver, or both Servers and ParentServers.
type Options struct {
	// Resolver is a recursive resolver ("host:port") used to find the
	// zone's nameservers, their addresses and the parent zone.
	Resolver string
	// Servers, when set, are the authoritative servers ("host:port") to
	// check instead of the ones listed in the NS RRset.
	Servers []string
	// ParentServers, when set, are asked for the DS RRset instead of the
	// discovered parent servers.
	ParentServers []string
	// Port is used for discovered nameservers. Default "53".
	Port string
	// Family restricts discovered nameserver addresses to IPv4 or IPv6.
	Family IPFamily
	// Timeout applies to each query. Default 5s.
	Timeout time.Duration
	// UDPSize is the advertised EDNS0 buffer size. Default 1232.
	UDPSize uint16
	// TCPOnly sends every query over TCP.
	TCPOnly bool
	// ExpiryWarning is how long before expiry a signature is reported as
	// expiring. Default 7 days.
	ExpiryWarning time.Duration
	// ClockSkew is how far in the future a signature inception may be before
	// it is an error rather than a warning. Default 5 minutes.
	ClockSkew time.Duration
	// Samples are extra RRsets to validate on every server.
	Samples []Sample
	// Now returns the current time; it defaults to time.Now.
	Now func() time.Time
}

type checker struct {
	zone string
	opts Options
	q    *querier
	t    timing
	rep  *Report
}

// serverData is what one authoritative server returned.
type serverData struct {
	addr      string
	reachable bool
	keys      []*dns.DNSKEY
	soaSerial *uint32
	ns        []string
	nsec3prm  string
	cds       []string
	cdnskey   []string
	cdsRRs    []*dns.CDS
	cdnsRRs   []*dns.CDNSKEY
	nsec3     *NSEC3Params
	findings  []Finding
}

func (s *serverData) add(sev Severity, code, format string, args ...any) {
	s.findings = append(s.findings, Finding{Severity: sev, Code: code, Message: fmt.Sprintf(format, args...), Server: s.addr})
}

// Check runs all checks against zone and returns the report. An error is
// returned only for unusable input; problems with the zone or its servers are
// reported as findings.
func Check(ctx context.Context, zone string, opts Options) (*Report, error) {
	zone = strings.TrimSpace(zone)
	if _, ok := dns.IsDomainName(zone); !ok || zone == "" {
		return nil, fmt.Errorf("invalid zone name %q", zone)
	}
	zone = dns.CanonicalName(zone)
	if zone == "." {
		return nil, errors.New("the root zone is anchored by the trust anchor, not a DS record; it is not supported")
	}
	if opts.Resolver == "" && (len(opts.Servers) == 0 || len(opts.ParentServers) == 0) {
		return nil, errors.New("a resolver is required unless both Servers and ParentServers are given")
	}
	if opts.Port == "" {
		opts.Port = DefaultPort
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.UDPSize == 0 {
		opts.UDPSize = DefaultUDPSize
	}
	if opts.ExpiryWarning <= 0 {
		opts.ExpiryWarning = DefaultExpiryWarning
	}
	if opts.ClockSkew <= 0 {
		opts.ClockSkew = DefaultClockSkew
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	now := opts.Now()
	c := &checker{
		zone: zone,
		opts: opts,
		q:    &querier{timeout: opts.Timeout, udpSize: opts.UDPSize, tcpOnly: opts.TCPOnly},
		t:    timing{now: now, expiryWarn: opts.ExpiryWarning, clockSkewTol: opts.ClockSkew},
		rep:  &Report{Zone: zone, CheckedAt: now.UTC(), Findings: []Finding{}},
	}
	c.run(ctx)
	c.rep.sortFindings()
	return c.rep, nil
}

func (c *checker) run(ctx context.Context) {
	servers := c.opts.Servers
	if len(servers) == 0 {
		names, addrs, err := c.discoverServers(ctx)
		if err != nil {
			c.rep.add(Error, CodeNoNameservers, "", "cannot find the nameservers of %s: %v", c.zone, err)
			return
		}
		if len(addrs) == 0 {
			c.rep.add(Error, CodeNoNameservers, "", "none of the nameservers (%s) has a usable address", strings.Join(names, ", "))
			return
		}
		servers = addrs
	}
	c.rep.Servers = append([]string(nil), servers...)

	ds, dsKnown := c.fetchDS(ctx)
	qname := randomName(c.zone)

	data := make([]*serverData, len(servers))
	var wg sync.WaitGroup
	for i, s := range servers {
		wg.Add(1)
		go func(i int, s string) {
			defer wg.Done()
			data[i] = c.checkServer(ctx, s, ds, qname)
		}(i, s)
	}
	wg.Wait()

	var live []*serverData
	for _, d := range data {
		c.rep.addAll(d.findings)
		if d.reachable {
			live = append(live, d)
		}
	}
	if len(live) == 0 {
		c.rep.add(Error, CodeServerUnreachable, "", "no authoritative server answered")
		return
	}
	c.zoneChecks(ds, dsKnown, live)
}

func randomName(zone string) string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand does not fail on supported platforms; fall back to time.
		return fmt.Sprintf("dnssec-lint-%x.%s", time.Now().UnixNano(), zone)
	}
	return "dnssec-lint-" + hex.EncodeToString(b) + "." + zone
}

// answer sends one authoritative query and records transport-level findings.
func (c *checker) answer(ctx context.Context, d *serverData, name string, qtype uint16) (*dns.Msg, bool) {
	r, err := c.q.query(ctx, d.addr, name, qtype, false)
	if err != nil {
		d.add(Error, CodeServerUnreachable, "query %s failed: %v", rrsetLabel(name, qtype), err)
		return nil, false
	}
	d.reachable = true
	// NXDOMAIN is acceptable for sample names below the apex.
	if r.Rcode != dns.RcodeSuccess && (r.Rcode != dns.RcodeNameError || name == c.zone) {
		d.add(Error, CodeServerRcode, "answered %s to %s", dns.RcodeToString[r.Rcode], rrsetLabel(name, qtype))
		return r, false
	}
	return r, true
}

func (c *checker) checkServer(ctx context.Context, addr string, ds []*dns.DS, qname string) *serverData {
	d := &serverData{addr: addr}

	r, ok := c.answer(ctx, d, c.zone, dns.TypeDNSKEY)
	if r == nil {
		return d
	}
	if !r.Authoritative {
		d.add(Error, CodeNotAuthoritative, "is not authoritative for %s (AA bit not set)", c.zone)
	}
	if r.IsEdns0() == nil {
		d.add(Warning, CodeNoEDNS, "does not support EDNS0; DNSSEC answers need it (RFC 4035 section 3)")
	}
	if !ok {
		return d
	}
	keySet, keySigs := rrsetOf(r.Answer, c.zone, dns.TypeDNSKEY)
	for _, rr := range keySet {
		d.keys = append(d.keys, rr.(*dns.DNSKEY))
	}
	signed := len(d.keys) > 0
	if !signed && len(ds) > 0 {
		d.add(Error, CodeDNSKEYMissing, "serves no DNSKEY RRset although the parent publishes DS records; validation will fail")
	}
	if signed {
		vf, signers := verifyRRset(keySet, keySigs, d.keys, c.zone, c.t, addr)
		d.findings = append(d.findings, vf...)
		d.findings = append(d.findings, coverage(keySet, signers, d.keys, addr)...)
		if len(ds) > 0 {
			d.findings = append(d.findings, checkChain(ds, d.keys, signers, addr)...)
		}
	}

	samples := []Sample{{c.zone, dns.TypeSOA}, {c.zone, dns.TypeNS}}
	for _, s := range c.opts.Samples {
		samples = append(samples, Sample{Name: c.absName(s.Name), Type: s.Type})
	}
	for _, s := range samples {
		r, ok := c.answer(ctx, d, s.Name, s.Type)
		if !ok {
			continue
		}
		set, sigs := rrsetOf(r.Answer, s.Name, s.Type)
		switch {
		case len(set) == 0 && s.Name == c.zone && (s.Type == dns.TypeSOA || s.Type == dns.TypeNS):
			d.add(Error, CodeServerRcode, "returned no %s RRset at the apex", dns.TypeToString[s.Type])
			continue
		case len(set) == 0:
			d.add(Info, CodeServerRcode, "no data for sample %s", rrsetLabel(s.Name, s.Type))
			continue
		}
		switch s.Type {
		case dns.TypeSOA:
			if s.Name == c.zone {
				serial := set[0].(*dns.SOA).Serial
				d.soaSerial = &serial
			}
		case dns.TypeNS:
			if s.Name == c.zone {
				for _, rr := range set {
					d.ns = append(d.ns, dns.CanonicalName(rr.(*dns.NS).Ns))
				}
				sort.Strings(d.ns)
			}
		}
		if signed {
			vf, signers := verifyRRset(set, sigs, d.keys, c.zone, c.t, addr)
			d.findings = append(d.findings, vf...)
			d.findings = append(d.findings, coverage(set, signers, d.keys, addr)...)
		}
	}
	if !signed {
		return d
	}

	// RRsets that may legitimately be absent.
	for _, qt := range []uint16{dns.TypeCDS, dns.TypeCDNSKEY, dns.TypeNSEC3PARAM} {
		r, ok := c.answer(ctx, d, c.zone, qt)
		if !ok {
			continue
		}
		set, sigs := rrsetOf(r.Answer, c.zone, qt)
		if len(set) == 0 {
			continue
		}
		vf, _ := verifyRRset(set, sigs, d.keys, c.zone, c.t, addr)
		d.findings = append(d.findings, vf...)
		var strs []string
		for _, rr := range set {
			strs = append(strs, rdataString(rr))
			switch v := rr.(type) {
			case *dns.CDS:
				d.cdsRRs = append(d.cdsRRs, v)
			case *dns.CDNSKEY:
				d.cdnsRRs = append(d.cdnsRRs, v)
			}
		}
		sort.Strings(strs)
		switch qt {
		case dns.TypeCDS:
			d.cds = strs
		case dns.TypeCDNSKEY:
			d.cdnskey = strs
		case dns.TypeNSEC3PARAM:
			d.nsec3prm = strings.Join(strs, "; ")
		}
	}

	// Authenticated denial of existence for a random name.
	if r, err := c.q.query(ctx, addr, qname, dns.TypeA, false); err != nil {
		d.add(Error, CodeServerUnreachable, "query for the nonexistent name %s failed: %v", qname, err)
	} else {
		fs, p := checkDenial(qname, c.zone, r, d.keys, c.t, addr)
		d.findings = append(d.findings, fs...)
		d.nsec3 = p
	}
	return d
}

// absName makes a sample name absolute relative to the zone.
func (c *checker) absName(n string) string {
	if n == "@" {
		return c.zone
	}
	f := dns.CanonicalName(n)
	if dns.IsSubDomain(c.zone, f) {
		return f
	}
	return dns.CanonicalName(strings.TrimSuffix(n, ".") + "." + c.zone)
}

// coverage checks that every algorithm present among the usable zone keys
// signs the RRset (RFC 4035 section 2.2).
func coverage(set []dns.RR, signers, keys []*dns.DNSKEY, server string) []Finding {
	if len(set) == 0 || len(signers) == 0 {
		return nil
	}
	signedBy := map[uint8]bool{}
	for _, k := range signers {
		signedBy[k.Algorithm] = true
	}
	var missing []string
	seen := map[uint8]bool{}
	for _, k := range keys {
		if k.Flags&dns.ZONE == 0 || k.Flags&dns.REVOKE != 0 || seen[k.Algorithm] {
			continue
		}
		seen[k.Algorithm] = true
		if !signedBy[k.Algorithm] {
			missing = append(missing, AlgorithmName(k.Algorithm))
		}
	}
	if len(missing) == 0 {
		return nil
	}
	h := set[0].Header()
	msg := fmt.Sprintf("%s is not signed with %s although the DNSKEY RRset contains such keys (RFC 4035 section 2.2)",
		rrsetLabel(h.Name, h.Rrtype), strings.Join(missing, ", "))
	return []Finding{{Severity: Warning, Code: CodeAlgorithmCoverage, Message: msg, Server: server}}
}

// rdataString returns the presentation form of the RDATA of rr.
func rdataString(rr dns.RR) string {
	s := rr.String()
	h := rr.Header().String()
	return strings.TrimSpace(strings.TrimPrefix(s, h))
}

func keyFingerprints(keys []*dns.DNSKEY) string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, fmt.Sprintf("%d/%s/%d", k.KeyTag(), AlgorithmName(k.Algorithm), k.Flags))
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func (c *checker) zoneChecks(ds []*dns.DS, dsKnown bool, live []*serverData) {
	signed := false
	for _, d := range live {
		if len(d.keys) > 0 {
			signed = true
		}
	}
	switch {
	case !signed && len(ds) == 0 && dsKnown:
		c.rep.add(Info, CodeUnsigned, "", "%s is not DNSSEC signed (no DS at the parent, no DNSKEY at the servers)", c.zone)
	case !signed && len(ds) == 0:
		c.rep.add(Info, CodeUnsigned, "", "%s serves no DNSKEY RRset", c.zone)
	case signed && len(ds) == 0 && dsKnown:
		c.rep.add(Warning, CodeNoDS, "", "%s publishes DNSKEY records but the parent has no DS; resolvers treat the zone as insecure (island of security)", c.zone)
	}

	// Algorithm policy for every algorithm in use, once per zone.
	algs := map[uint8]bool{}
	for _, d := range live {
		for _, k := range d.keys {
			if k.Flags&dns.ZONE != 0 {
				algs[k.Algorithm] = true
			}
		}
	}
	for _, a := range sortedKeys(algs) {
		sev, why := AlgorithmPolicy(a)
		c.rep.add(sev, CodeAlgorithm, "", "DNSKEY algorithm %s: %s", AlgorithmName(a), why)
	}
	for _, x := range ds {
		sev, why := DigestPolicy(x.DigestType)
		c.rep.add(sev, CodeDigest, "", "DS %d digest type %s: %s", x.KeyTag, DigestName(x.DigestType), why)
		if asev, awhy := AlgorithmPolicy(x.Algorithm); asev > Pass && !algs[x.Algorithm] {
			c.rep.add(asev, CodeAlgorithm, "", "DS %d algorithm %s: %s", x.KeyTag, AlgorithmName(x.Algorithm), awhy)
		}
	}

	// NSEC3 parameters, once per zone (from the first server that used NSEC3).
	for _, d := range live {
		if d.nsec3 != nil {
			c.rep.addAll(NSEC3Policy(*d.nsec3, ""))
			break
		}
	}

	c.consistency(live)
	c.cdsChecks(live)
}

func sortedKeys(m map[uint8]bool) []uint8 {
	out := make([]uint8, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// differ groups servers by a value and reports a finding if they disagree.
func (c *checker) differ(live []*serverData, sev Severity, code, what string, value func(*serverData) (string, bool)) {
	groups := map[string][]string{}
	var order []string
	for _, d := range live {
		v, ok := value(d)
		if !ok {
			continue
		}
		if _, seen := groups[v]; !seen {
			order = append(order, v)
		}
		groups[v] = append(groups[v], d.addr)
	}
	if len(groups) < 2 {
		return
	}
	parts := make([]string, 0, len(order))
	for _, v := range order {
		shown := v
		if shown == "" {
			shown = "(none)"
		}
		parts = append(parts, fmt.Sprintf("%s: %s", strings.Join(groups[v], ", "), shown))
	}
	c.rep.add(sev, code, "", "servers disagree on %s: %s", what, strings.Join(parts, " | "))
}

func (c *checker) consistency(live []*serverData) {
	if len(live) < 2 {
		return
	}
	c.differ(live, Error, CodeInconsistentDNSKEY, "the DNSKEY RRset", func(d *serverData) (string, bool) {
		return keyFingerprints(d.keys), true
	})
	c.differ(live, Warning, CodeInconsistentSOA, "the SOA serial", func(d *serverData) (string, bool) {
		if d.soaSerial == nil {
			return "", false
		}
		return fmt.Sprint(*d.soaSerial), true
	})
	c.differ(live, Warning, CodeInconsistentNS, "the NS RRset", func(d *serverData) (string, bool) {
		return strings.Join(d.ns, " "), len(d.ns) > 0
	})
	c.differ(live, Warning, CodeInconsistentNSEC3PARAM, "NSEC3PARAM", func(d *serverData) (string, bool) {
		return d.nsec3prm, len(d.keys) > 0
	})
	c.differ(live, Warning, CodeInconsistentCDS, "the CDS RRset (RFC 7344 section 4.1 requires all servers to agree)", func(d *serverData) (string, bool) {
		return strings.Join(d.cds, "; "), len(d.keys) > 0
	})
	c.differ(live, Warning, CodeInconsistentCDS, "the CDNSKEY RRset (RFC 7344 section 4.1 requires all servers to agree)", func(d *serverData) (string, bool) {
		return strings.Join(d.cdnskey, "; "), len(d.keys) > 0
	})
}

// cdsChecks reports CDS/CDNSKEY content (RFC 7344, RFC 8078, RFC 9615) from
// the first server that publishes any.
func (c *checker) cdsChecks(live []*serverData) {
	for _, d := range live {
		if len(d.cdsRRs) == 0 && len(d.cdnsRRs) == 0 {
			continue
		}
		c.rep.add(Info, CodeCDS, "", "zone publishes %d CDS and %d CDNSKEY records for automated DS maintenance (RFC 7344/RFC 8078; RFC 9615 for authenticated bootstrapping)",
			len(d.cdsRRs), len(d.cdnsRRs))
		for _, cds := range d.cdsRRs {
			if cds.Algorithm == 0 {
				c.rep.add(Info, CodeCDSDelete, "", "CDS requests removal of the DS RRset (RFC 8078 section 4)")
				continue
			}
			found := false
			for _, k := range d.keys {
				if dsMatches(&cds.DS, k) {
					found = true
					break
				}
			}
			if !found {
				c.rep.add(Warning, CodeCDSNoMatch, d.addr, "CDS %d %s does not match any DNSKEY; a parent acting on it would break the chain",
					cds.KeyTag, AlgorithmName(cds.Algorithm))
			}
		}
		for _, ck := range d.cdnsRRs {
			if ck.Algorithm == 0 {
				c.rep.add(Info, CodeCDSDelete, "", "CDNSKEY requests removal of the DS RRset (RFC 8078 section 4)")
				continue
			}
			found := false
			for _, k := range d.keys {
				if k.Flags == ck.Flags && k.Algorithm == ck.Algorithm && k.Protocol == ck.Protocol && k.PublicKey == ck.PublicKey {
					found = true
					break
				}
			}
			if !found {
				c.rep.add(Warning, CodeCDSNoMatch, d.addr, "CDNSKEY with algorithm %s does not match any DNSKEY", AlgorithmName(ck.Algorithm))
			}
		}
		return
	}
}
