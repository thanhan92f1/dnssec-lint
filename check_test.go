package dnsseclint

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type fixture struct {
	ksk, zsk testKey
}

func newFixture(t *testing.T, alg uint8) fixture {
	t.Helper()
	return fixture{
		ksk: newKey(t, testZoneName, dns.ZONE|dns.SEP, alg),
		zsk: newKey(t, testZoneName, dns.ZONE, alg),
	}
}

func (f fixture) cfg() zoneConfig { return zoneConfig{ksk: f.ksk, zsk: f.zsk} }

// runCheck serves each zone on its own server, serves the DS of dsKeys from a
// parent server and runs Check against them.
func runCheck(t *testing.T, dsKeys []testKey, zones ...*testZone) *Report {
	t.Helper()
	parent := startServer(t, dsHandler(t, dsKeys...))
	var servers []string
	for _, z := range zones {
		servers = append(servers, startServer(t, z))
	}
	opts := Options{
		Servers:       servers,
		ParentServers: []string{parent},
		Timeout:       3 * time.Second,
		Samples:       []Sample{{Name: "www", Type: dns.TypeA}},
	}
	rep, err := Check(context.Background(), "Example.COM", opts)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	return rep
}

func dump(t *testing.T, rep *Report) {
	t.Helper()
	var b strings.Builder
	_ = rep.WriteText(&b, Pass)
	t.Log("\n" + b.String())
}

func requireCode(t *testing.T, rep *Report, code string, sev Severity) {
	t.Helper()
	for _, f := range rep.Findings {
		if f.Code == code && f.Severity == sev {
			return
		}
	}
	dump(t, rep)
	t.Fatalf("expected a %s finding with code %s", sev, code)
}

func requireNoCode(t *testing.T, rep *Report, code string) {
	t.Helper()
	if rep.Has(code) {
		dump(t, rep)
		t.Fatalf("unexpected finding %s", code)
	}
}

func requireMax(t *testing.T, rep *Report, want Severity) {
	t.Helper()
	if got := rep.Max(); got != want {
		dump(t, rep)
		t.Fatalf("highest severity = %s, want %s", got, want)
	}
}

func TestCheckValidChainNSEC(t *testing.T) {
	f := newFixture(t, dns.ECDSAP256SHA256)
	z := buildZone(t, f.cfg())
	rep := runCheck(t, []testKey{f.ksk}, z, z)
	if rep.Max() > Info {
		dump(t, rep)
		t.Fatalf("valid zone reported %s", rep.Max())
	}
	requireCode(t, rep, CodeDSMatch, Pass)
	requireCode(t, rep, CodeSigValid, Pass)
	requireCode(t, rep, CodeDenialOK, Pass)
	requireCode(t, rep, CodeAlgorithm, Pass)
	requireCode(t, rep, CodeDigest, Pass)
	if rep.Zone != testZoneName || len(rep.Servers) != 2 || !strings.Contains(rep.DSSource, "parent servers") {
		t.Fatalf("unexpected report header: zone %q servers %v ds source %q", rep.Zone, rep.Servers, rep.DSSource)
	}
}

func TestCheckValidChainNSEC3Ed25519(t *testing.T) {
	f := newFixture(t, dns.ED25519)
	cfg := f.cfg()
	cfg.nsec3 = true
	rep := runCheck(t, []testKey{f.ksk}, buildZone(t, cfg))
	if rep.Max() > Info {
		dump(t, rep)
		t.Fatalf("valid NSEC3 zone reported %s", rep.Max())
	}
	requireCode(t, rep, CodeDenialOK, Pass)
	requireNoCode(t, rep, CodeNSEC3Iterations)
	requireNoCode(t, rep, CodeNSEC3Salt)
}

func TestCheckExpiredSignatures(t *testing.T) {
	f := newFixture(t, dns.ECDSAP256SHA256)
	cfg := f.cfg()
	cfg.inception = time.Now().Add(-40 * 24 * time.Hour)
	cfg.expiration = time.Now().Add(-2 * time.Hour)
	rep := runCheck(t, []testKey{f.ksk}, buildZone(t, cfg))
	requireMax(t, rep, Error)
	requireCode(t, rep, CodeSigExpired, Error)
	requireCode(t, rep, CodeRRsetBogus, Error)
	// The DS still matches, but the key cannot sign because its signature
	// over the DNSKEY RRset expired.
	requireCode(t, rep, CodeDSNoMatch, Error)
}

func TestCheckExpiringSignatures(t *testing.T) {
	f := newFixture(t, dns.ECDSAP256SHA256)
	cfg := f.cfg()
	cfg.expiration = time.Now().Add(48 * time.Hour)
	rep := runCheck(t, []testKey{f.ksk}, buildZone(t, cfg))
	requireMax(t, rep, Warning)
	requireCode(t, rep, CodeSigExpiring, Warning)
	requireCode(t, rep, CodeDSMatch, Pass)
}

func TestCheckFutureInception(t *testing.T) {
	f := newFixture(t, dns.ECDSAP256SHA256)
	cfg := f.cfg()
	cfg.inception = time.Now().Add(3 * time.Hour)
	rep := runCheck(t, []testKey{f.ksk}, buildZone(t, cfg))
	requireMax(t, rep, Error)
	requireCode(t, rep, CodeSigNotYetValid, Error)
}

func TestCheckDSMismatch(t *testing.T) {
	f := newFixture(t, dns.ECDSAP256SHA256)
	other := newKey(t, testZoneName, dns.ZONE|dns.SEP, dns.ECDSAP256SHA256)
	rep := runCheck(t, []testKey{other}, buildZone(t, f.cfg()))
	requireMax(t, rep, Error)
	requireCode(t, rep, CodeDSNoMatch, Error)
	requireCode(t, rep, CodeDSUnmatched, Info)
	requireNoCode(t, rep, CodeDSMatch)
}

func TestCheckRolloverStaleDSIsInfo(t *testing.T) {
	f := newFixture(t, dns.ECDSAP256SHA256)
	old := newKey(t, testZoneName, dns.ZONE|dns.SEP, dns.ECDSAP256SHA256)
	rep := runCheck(t, []testKey{f.ksk, old}, buildZone(t, f.cfg()))
	requireCode(t, rep, CodeDSMatch, Pass)
	requireCode(t, rep, CodeDSUnmatched, Info)
	requireNoCode(t, rep, CodeDSNoMatch)
}

func TestCheckDeprecatedAlgorithm(t *testing.T) {
	f := newFixture(t, dns.RSASHA1)
	rep := runCheck(t, []testKey{f.ksk}, buildZone(t, f.cfg()))
	requireCode(t, rep, CodeAlgorithm, Error)
	// Cryptographically the chain is fine (this also exercises the TCP
	// fallback: RSA answers exceed the 1232 byte UDP buffer).
	requireCode(t, rep, CodeDSMatch, Pass)
	requireCode(t, rep, CodeDenialOK, Pass)
	requireNoCode(t, rep, CodeRRsetBogus)
}

func TestCheckNSEC3IterationsAndSalt(t *testing.T) {
	f := newFixture(t, dns.ECDSAP256SHA256)
	cfg := f.cfg()
	cfg.nsec3 = true
	cfg.iterations = 10
	cfg.salt = "AABBCCDD"
	rep := runCheck(t, []testKey{f.ksk}, buildZone(t, cfg))
	requireMax(t, rep, Warning)
	requireCode(t, rep, CodeNSEC3Iterations, Warning)
	requireCode(t, rep, CodeNSEC3Salt, Warning)
	requireCode(t, rep, CodeDenialOK, Pass)
}

func TestCheckInconsistentServers(t *testing.T) {
	f := newFixture(t, dns.ECDSAP256SHA256)
	a := buildZone(t, f.cfg())
	cfgB := f.cfg()
	cfgB.extraKeys = []testKey{newKey(t, testZoneName, dns.ZONE, dns.ECDSAP256SHA256)}
	cfgB.serial = 2026010102
	b := buildZone(t, cfgB)
	rep := runCheck(t, []testKey{f.ksk}, a, b)
	requireMax(t, rep, Error)
	requireCode(t, rep, CodeInconsistentDNSKEY, Error)
	requireCode(t, rep, CodeInconsistentSOA, Warning)
	requireNoCode(t, rep, CodeInconsistentNS)
}

func TestCheckMissingSignature(t *testing.T) {
	f := newFixture(t, dns.ECDSAP256SHA256)
	cfg := f.cfg()
	cfg.unsigned = map[uint16]bool{dns.TypeA: true}
	rep := runCheck(t, []testKey{f.ksk}, buildZone(t, cfg))
	requireMax(t, rep, Error)
	requireCode(t, rep, CodeSigMissing, Error)
}

func TestCheckMissingDenial(t *testing.T) {
	f := newFixture(t, dns.ECDSAP256SHA256)
	cfg := f.cfg()
	cfg.noDenial = true
	rep := runCheck(t, []testKey{f.ksk}, buildZone(t, cfg))
	requireCode(t, rep, CodeDenialMissing, Error)
}

func TestCheckAlgorithmCoverage(t *testing.T) {
	f := newFixture(t, dns.ECDSAP256SHA256)
	cfg := f.cfg()
	// An Ed25519 key is published but signs nothing.
	cfg.extraKeys = []testKey{newKey(t, testZoneName, dns.ZONE, dns.ED25519)}
	rep := runCheck(t, []testKey{f.ksk}, buildZone(t, cfg))
	requireCode(t, rep, CodeAlgorithmCoverage, Warning)
}

func TestCheckCDS(t *testing.T) {
	f := newFixture(t, dns.ECDSAP256SHA256)
	other := newKey(t, testZoneName, dns.ZONE|dns.SEP, dns.ECDSAP256SHA256)
	good := f.ksk.key.ToDS(dns.SHA256)
	bad := other.key.ToDS(dns.SHA256)
	cfg := f.cfg()
	cfg.extraRRs = []dns.RR{
		&dns.CDS{DS: dns.DS{Hdr: hdr(testZoneName, dns.TypeCDS, 3600), KeyTag: good.KeyTag, Algorithm: good.Algorithm, DigestType: good.DigestType, Digest: good.Digest}},
		&dns.CDS{DS: dns.DS{Hdr: hdr(testZoneName, dns.TypeCDS, 3600), KeyTag: bad.KeyTag, Algorithm: bad.Algorithm, DigestType: bad.DigestType, Digest: bad.Digest}},
	}
	rep := runCheck(t, []testKey{f.ksk}, buildZone(t, cfg))
	requireCode(t, rep, CodeCDS, Info)
	requireCode(t, rep, CodeCDSNoMatch, Warning)
}

func TestCheckUnsignedZone(t *testing.T) {
	z := buildZone(t, zoneConfig{unsignedZ: true})
	rep := runCheck(t, nil, z)
	requireMax(t, rep, Info)
	requireCode(t, rep, CodeUnsigned, Info)
}

func TestCheckIslandOfSecurity(t *testing.T) {
	f := newFixture(t, dns.ECDSAP256SHA256)
	rep := runCheck(t, nil, buildZone(t, f.cfg()))
	requireCode(t, rep, CodeNoDS, Warning)
}

func TestCheckDiscoveryViaResolver(t *testing.T) {
	f := newFixture(t, dns.ECDSAP256SHA256)
	child := startServer(t, buildZone(t, f.cfg()))
	_, port, err := net.SplitHostPort(child)
	if err != nil {
		t.Fatal(err)
	}
	resolver := dsHandler(t, f.ksk)
	resolver[rrKey(testZoneName, dns.TypeNS)] = []dns.RR{&dns.NS{Hdr: hdr(testZoneName, dns.TypeNS, 3600), Ns: "ns1." + testZoneName}}
	resolver[rrKey("ns1."+testZoneName, dns.TypeA)] = []dns.RR{&dns.A{Hdr: hdr("ns1."+testZoneName, dns.TypeA, 3600), A: net.ParseIP("127.0.0.1")}}
	raddr := startServer(t, resolver)

	rep, err := Check(context.Background(), testZoneName, Options{Resolver: raddr, Port: port, Family: IPv4Only, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Servers) != 1 || rep.Servers[0] != net.JoinHostPort("127.0.0.1", port) {
		dump(t, rep)
		t.Fatalf("servers = %v", rep.Servers)
	}
	if !strings.HasPrefix(rep.DSSource, "resolver") {
		t.Fatalf("DS source = %q, want the resolver fallback", rep.DSSource)
	}
	requireCode(t, rep, CodeDSMatch, Pass)
	requireCode(t, rep, CodeDenialOK, Pass)
	if rep.Max() > Info {
		dump(t, rep)
		t.Fatalf("highest severity %s", rep.Max())
	}
}

func TestCheckUnreachableServer(t *testing.T) {
	f := newFixture(t, dns.ECDSAP256SHA256)
	good := startServer(t, buildZone(t, f.cfg()))
	parent := startServer(t, dsHandler(t, f.ksk))
	// Find a port with nothing listening.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot bind: %v", err)
	}
	dead := pc.LocalAddr().String()
	_ = pc.Close()

	rep, err := Check(context.Background(), testZoneName, Options{
		Servers:       []string{good, dead},
		ParentServers: []string{parent},
		Timeout:       500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	requireCode(t, rep, CodeServerUnreachable, Error)
	requireCode(t, rep, CodeDSMatch, Pass)
}

func TestCheckRejectsBadInput(t *testing.T) {
	for _, tc := range []struct {
		zone string
		opts Options
	}{
		{"", Options{Resolver: "192.0.2.1:53"}},
		{".", Options{Resolver: "192.0.2.1:53"}},
		{"example.com", Options{}},
		{"example.com", Options{Servers: []string{"192.0.2.1:53"}}},
	} {
		if _, err := Check(context.Background(), tc.zone, tc.opts); err == nil {
			t.Errorf("Check(%q, %+v) succeeded, want an error", tc.zone, tc.opts)
		}
	}
}
