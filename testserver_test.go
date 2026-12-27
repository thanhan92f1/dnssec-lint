package dnsseclint

import (
	"crypto"
	"errors"
	"net"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// This file builds signed test zones with freshly generated keys and serves
// them from in-process DNS servers on 127.0.0.1.

const testZoneName = "example.com."

type testKey struct {
	key  *dns.DNSKEY
	priv crypto.Signer
}

func newKey(t *testing.T, zone string, flags uint16, alg uint8) testKey {
	t.Helper()
	bits := 256
	switch alg {
	case dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512:
		bits = 2048
	case dns.ECDSAP384SHA384:
		bits = 384
	}
	for {
		k := &dns.DNSKEY{
			Hdr:       dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
			Flags:     flags,
			Protocol:  3,
			Algorithm: alg,
		}
		priv, err := k.Generate(bits)
		if err != nil {
			t.Fatalf("generate %s key: %v", AlgorithmName(alg), err)
		}
		signer, ok := priv.(crypto.Signer)
		if !ok {
			t.Fatalf("%T is not a crypto.Signer", priv)
		}
		if k.KeyTag() == 0 {
			continue // RRSIG.Sign rejects key tag 0
		}
		return testKey{key: k, priv: signer}
	}
}

type zoneConfig struct {
	ksk, zsk    testKey
	extraKeys   []testKey // published but not signing
	unsignedZ   bool      // no DNSKEY, no signatures, no NSEC
	serial      uint32
	inception   time.Time
	expiration  time.Time
	nsec3       bool
	iterations  uint16
	salt        string
	unsigned    map[uint16]bool // RR types served without RRSIG
	noDenial    bool
	extraRRs    []dns.RR
	extraSigner *testKey // if set, also signs every RRset (algorithm coverage)
}

type testZone struct {
	zone   string
	rrsets map[string][]dns.RR
	sigs   map[string][]dns.RR
	names  map[string]bool
	denial []dns.RR
}

func rrKey(name string, t uint16) string { return dns.CanonicalName(name) + "/" + dns.TypeToString[t] }

func hdr(name string, t uint16, ttl uint32) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: t, Class: dns.ClassINET, Ttl: ttl}
}

func (z *testZone) addRR(rr dns.RR) {
	h := rr.Header()
	k := rrKey(h.Name, h.Rrtype)
	z.rrsets[k] = append(z.rrsets[k], rr)
	z.names[dns.CanonicalName(h.Name)] = true
}

func (z *testZone) typesAt(name string) []uint16 {
	var out []uint16
	for k, set := range z.rrsets {
		if strings.HasPrefix(k, dns.CanonicalName(name)+"/") {
			out = append(out, set[0].Header().Rrtype)
		}
	}
	return out
}

func sortedTypes(ts ...uint16) []uint16 {
	seen := map[uint16]bool{}
	var out []uint16
	for _, t := range ts {
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func signSet(t *testing.T, k testKey, set []dns.RR, inc, exp time.Time) *dns.RRSIG {
	t.Helper()
	sig := &dns.RRSIG{
		Hdr:        dns.RR_Header{Ttl: set[0].Header().Ttl},
		Algorithm:  k.key.Algorithm,
		KeyTag:     k.key.KeyTag(),
		SignerName: k.key.Hdr.Name,
		Inception:  uint32(inc.Unix()),
		Expiration: uint32(exp.Unix()),
	}
	if err := sig.Sign(k.priv, set); err != nil {
		t.Fatalf("sign %s: %v", rrsetLabel(set[0].Header().Name, set[0].Header().Rrtype), err)
	}
	return sig
}

func buildZone(t *testing.T, cfg zoneConfig) *testZone {
	t.Helper()
	apex := testZoneName
	now := time.Now()
	if cfg.inception.IsZero() {
		cfg.inception = now.Add(-time.Hour)
	}
	if cfg.expiration.IsZero() {
		cfg.expiration = now.Add(30 * 24 * time.Hour)
	}
	if cfg.serial == 0 {
		cfg.serial = 2026010101
	}
	z := &testZone{zone: apex, rrsets: map[string][]dns.RR{}, sigs: map[string][]dns.RR{}, names: map[string]bool{}}
	ns1, www := "ns1."+apex, "www."+apex
	z.addRR(&dns.SOA{Hdr: hdr(apex, dns.TypeSOA, 3600), Ns: ns1, Mbox: "hostmaster." + apex,
		Serial: cfg.serial, Refresh: 7200, Retry: 3600, Expire: 1209600, Minttl: 300})
	z.addRR(&dns.NS{Hdr: hdr(apex, dns.TypeNS, 3600), Ns: ns1})
	z.addRR(&dns.A{Hdr: hdr(ns1, dns.TypeA, 3600), A: net.ParseIP("127.0.0.1")})
	z.addRR(&dns.A{Hdr: hdr(www, dns.TypeA, 3600), A: net.ParseIP("192.0.2.10")})
	for _, rr := range cfg.extraRRs {
		z.addRR(rr)
	}
	if cfg.unsignedZ {
		return z
	}
	keys := append([]testKey{cfg.ksk, cfg.zsk}, cfg.extraKeys...)
	if cfg.extraSigner != nil {
		keys = append(keys, *cfg.extraSigner)
	}
	for _, k := range keys {
		z.addRR(k.key)
	}
	if cfg.nsec3 {
		z.addRR(&dns.NSEC3PARAM{Hdr: hdr(apex, dns.TypeNSEC3PARAM, 0), Hash: dns.SHA1,
			Iterations: cfg.iterations, SaltLength: uint8(len(cfg.salt) / 2), Salt: cfg.salt})
	}

	sign := func(set []dns.RR) []dns.RR {
		signer := cfg.zsk
		if set[0].Header().Rrtype == dns.TypeDNSKEY {
			signer = cfg.ksk
		}
		out := []dns.RR{signSet(t, signer, set, cfg.inception, cfg.expiration)}
		if cfg.extraSigner != nil {
			out = append(out, signSet(t, *cfg.extraSigner, set, cfg.inception, cfg.expiration))
		}
		return out
	}

	if !cfg.noDenial {
		names := make([]string, 0, len(z.names))
		for n := range z.names {
			names = append(names, n)
		}
		if cfg.nsec3 {
			type hashed struct{ hash, name string }
			hs := make([]hashed, 0, len(names))
			for _, n := range names {
				hs = append(hs, hashed{dns.HashName(n, dns.SHA1, cfg.iterations, cfg.salt), n})
			}
			sort.Slice(hs, func(i, j int) bool { return hs[i].hash < hs[j].hash })
			for i, h := range hs {
				types := z.typesAt(h.name)
				types = append(types, dns.TypeRRSIG)
				rr := &dns.NSEC3{
					Hdr:        hdr(strings.ToLower(h.hash)+"."+apex, dns.TypeNSEC3, 300),
					Hash:       dns.SHA1,
					Iterations: cfg.iterations,
					SaltLength: uint8(len(cfg.salt) / 2),
					Salt:       cfg.salt,
					HashLength: 20,
					NextDomain: hs[(i+1)%len(hs)].hash,
					TypeBitMap: sortedTypes(types...),
				}
				z.denial = append(z.denial, rr)
				z.denial = append(z.denial, sign([]dns.RR{rr})...)
			}
		} else {
			sort.Slice(names, func(i, j int) bool { return canonicalCompare(names[i], names[j]) < 0 })
			for i, n := range names {
				types := z.typesAt(n)
				types = append(types, dns.TypeRRSIG, dns.TypeNSEC)
				rr := &dns.NSEC{Hdr: hdr(n, dns.TypeNSEC, 300), NextDomain: names[(i+1)%len(names)], TypeBitMap: sortedTypes(types...)}
				z.denial = append(z.denial, rr)
				z.denial = append(z.denial, sign([]dns.RR{rr})...)
			}
		}
	}

	for k, set := range z.rrsets {
		if cfg.unsigned[set[0].Header().Rrtype] {
			continue
		}
		z.sigs[k] = sign(set)
	}
	return z
}

func (z *testZone) soaWithSig() []dns.RR {
	k := rrKey(z.zone, dns.TypeSOA)
	return append(append([]dns.RR{}, z.rrsets[k]...), z.sigs[k]...)
}

func (z *testZone) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	if len(r.Question) != 1 {
		m.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(m)
		return
	}
	q := r.Question[0]
	name := dns.CanonicalName(q.Name)
	k := rrKey(name, q.Qtype)
	switch {
	case !dns.IsSubDomain(z.zone, name):
		m.Authoritative = false
		m.Rcode = dns.RcodeRefused
	case z.rrsets[k] != nil:
		m.Answer = append(append(m.Answer, z.rrsets[k]...), z.sigs[k]...)
	case z.names[name]:
		m.Ns = z.soaWithSig()
	default:
		m.Rcode = dns.RcodeNameError
		m.Ns = append(z.soaWithSig(), z.denial...)
	}
	reply(w, r, m)
}

// reply adds EDNS0 and truncates UDP answers to the client's buffer size.
func reply(w dns.ResponseWriter, r, m *dns.Msg) {
	size, do := 512, false
	if o := r.IsEdns0(); o != nil {
		size, do = int(o.UDPSize()), o.Do()
		m.SetEdns0(4096, do)
	}
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		m.Compress = true
		m.Truncate(size)
	}
	_ = w.WriteMsg(m)
}

// staticHandler answers from a fixed name/type table (used as parent and as
// recursive resolver).
type staticHandler map[string][]dns.RR

func (s staticHandler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	m.RecursionAvailable = r.RecursionDesired
	q := r.Question[0]
	if rrs, ok := s[rrKey(q.Name, q.Qtype)]; ok {
		m.Answer = append(m.Answer, rrs...)
	} else {
		m.Rcode = dns.RcodeNameError
	}
	reply(w, r, m)
}

func dsHandler(t *testing.T, keys ...testKey) staticHandler {
	t.Helper()
	var rrs []dns.RR
	for _, k := range keys {
		ds := k.key.ToDS(dns.SHA256)
		if ds == nil {
			t.Fatal("ToDS returned nil")
		}
		rrs = append(rrs, ds)
	}
	return staticHandler{rrKey(testZoneName, dns.TypeDS): rrs}
}

// startServer serves h on 127.0.0.1 over UDP and TCP on the same random port.
// The test is skipped if the environment does not allow binding.
func startServer(t *testing.T, h dns.Handler) string {
	t.Helper()
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			lastErr = err
			break
		}
		addr := pc.LocalAddr().String()
		l, err := net.Listen("tcp", addr)
		if err != nil {
			_ = pc.Close()
			lastErr = err
			continue
		}
		udp := &dns.Server{PacketConn: pc, Handler: h}
		tcp := &dns.Server{Listener: l, Handler: h}
		ok := true
		for _, s := range []*dns.Server{udp, tcp} {
			started := make(chan struct{})
			errc := make(chan error, 1)
			s.NotifyStartedFunc = func() { close(started) }
			go func(s *dns.Server) { errc <- s.ActivateAndServe() }(s)
			select {
			case <-started:
			case err := <-errc:
				lastErr, ok = err, false
			case <-time.After(5 * time.Second):
				lastErr, ok = errTimeout, false
			}
		}
		if !ok {
			_ = pc.Close()
			_ = l.Close()
			continue
		}
		t.Cleanup(func() {
			_ = udp.Shutdown()
			_ = tcp.Shutdown()
		})
		return addr
	}
	t.Skipf("cannot run a local DNS server here: %v", lastErr)
	return ""
}

var errTimeout = errors.New("timed out starting the test server")
