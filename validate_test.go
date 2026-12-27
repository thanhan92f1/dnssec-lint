package dnsseclint

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

var testNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func TestSigTimeSerialArithmetic(t *testing.T) {
	if got := sigTime(uint32(testNow.Add(time.Hour).Unix()), testNow); !got.Equal(testNow.Add(time.Hour)) {
		t.Errorf("future: got %v", got)
	}
	if got := sigTime(uint32(testNow.Add(-time.Hour).Unix()), testNow); !got.Equal(testNow.Add(-time.Hour)) {
		t.Errorf("past: got %v", got)
	}
	// After 2106 the 32-bit counter wraps; serial arithmetic keeps working.
	late := time.Date(2107, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := sigTime(uint32(late.Add(24*time.Hour).Unix()), late); !got.Equal(late.Add(24 * time.Hour)) {
		t.Errorf("wrapped: got %v, want %v", got, late.Add(24*time.Hour))
	}
}

func sigAt(inc, exp time.Time, ttl uint32) *dns.RRSIG {
	return &dns.RRSIG{KeyTag: 4711, OrigTtl: ttl, Inception: uint32(inc.Unix()), Expiration: uint32(exp.Unix())}
}

func TestCheckSigTiming(t *testing.T) {
	tm := timing{now: testNow, expiryWarn: 7 * 24 * time.Hour, clockSkewTol: 5 * time.Minute}
	day := 24 * time.Hour
	tests := []struct {
		name   string
		sig    *dns.RRSIG
		wantOK bool
		want   map[string]Severity
	}{
		{"healthy", sigAt(testNow.Add(-day), testNow.Add(30*day), 3600), true, map[string]Severity{}},
		{"expired", sigAt(testNow.Add(-30*day), testNow.Add(-time.Minute), 3600), false, map[string]Severity{CodeSigExpired: Error}},
		{"expiring", sigAt(testNow.Add(-day), testNow.Add(3*day), 3600), true, map[string]Severity{CodeSigExpiring: Warning}},
		{"future inception", sigAt(testNow.Add(time.Hour), testNow.Add(30*day), 3600), false, map[string]Severity{CodeSigNotYetValid: Error}},
		{"small skew", sigAt(testNow.Add(2*time.Minute), testNow.Add(30*day), 3600), true, map[string]Severity{CodeSigNotYetValid: Warning}},
		{"ttl beyond expiry", sigAt(testNow.Add(-day), testNow.Add(10*day), 14*86400), true, map[string]Severity{CodeSigTTLMargin: Warning}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fs, ok := tm.checkSigTiming(tc.sig, "example.com./SOA", "")
			if ok != tc.wantOK {
				t.Errorf("ok = %v, want %v", ok, tc.wantOK)
			}
			got := codes(fs)
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", fs, tc.want)
			}
			for c, s := range tc.want {
				if got[c] != s {
					t.Errorf("%s = %s, want %s", c, got[c], s)
				}
			}
		})
	}
}

func testRRset() []dns.RR {
	return []dns.RR{&dns.A{Hdr: hdr("www."+testZoneName, dns.TypeA, 300), A: net.ParseIP("192.0.2.1")}}
}

func TestVerifyRRset(t *testing.T) {
	zsk := newKey(t, testZoneName, dns.ZONE, dns.ED25519)
	other := newKey(t, testZoneName, dns.ZONE, dns.ED25519)
	now := time.Now()
	tm := timing{now: now, expiryWarn: time.Hour, clockSkewTol: time.Minute}
	set := testRRset()
	sig := signSet(t, zsk, set, now.Add(-time.Hour), now.Add(48*time.Hour))
	keys := []*dns.DNSKEY{zsk.key}

	fs, good := verifyRRset(set, []*dns.RRSIG{sig}, keys, testZoneName, tm, "")
	if len(good) != 1 || codes(fs)[CodeSigValid] != Pass {
		t.Fatalf("valid signature rejected: %v", fs)
	}

	fs, good = verifyRRset(set, nil, keys, testZoneName, tm, "")
	if len(good) != 0 || codes(fs)[CodeSigMissing] != Error {
		t.Fatalf("missing signature: %v", fs)
	}

	fs, good = verifyRRset(set, []*dns.RRSIG{sig}, []*dns.DNSKEY{other.key}, testZoneName, tm, "")
	if len(good) != 0 || codes(fs)[CodeSigUnknownKey] != Warning || codes(fs)[CodeRRsetBogus] != Error {
		t.Fatalf("unknown key: %v", fs)
	}

	// Tamper with the data: the signature must no longer verify.
	tampered := []dns.RR{&dns.A{Hdr: hdr("www."+testZoneName, dns.TypeA, 300), A: net.ParseIP("192.0.2.2")}}
	fs, good = verifyRRset(tampered, []*dns.RRSIG{sig}, keys, testZoneName, tm, "")
	if len(good) != 0 || codes(fs)[CodeSigInvalid] != Error {
		t.Fatalf("tampered RRset accepted: %v", fs)
	}

	// A different TTL must not matter: validation uses the original TTL.
	lowered := []dns.RR{&dns.A{Hdr: hdr("www."+testZoneName, dns.TypeA, 17), A: net.ParseIP("192.0.2.1")}}
	if _, good = verifyRRset(lowered, []*dns.RRSIG{sig}, keys, testZoneName, tm, ""); len(good) != 1 {
		t.Fatal("decremented TTL broke validation")
	}
}

func TestCheckChain(t *testing.T) {
	ksk := newKey(t, testZoneName, dns.ZONE|dns.SEP, dns.ECDSAP256SHA256)
	standby := newKey(t, testZoneName, dns.ZONE|dns.SEP, dns.ECDSAP256SHA256)
	noSEP := newKey(t, testZoneName, dns.ZONE, dns.ECDSAP256SHA256)
	dsOf := func(k testKey, d uint8) *dns.DS { return k.key.ToDS(d) }
	keys := []*dns.DNSKEY{ksk.key, standby.key, noSEP.key}

	t.Run("match", func(t *testing.T) {
		got := codes(checkChain([]*dns.DS{dsOf(ksk, dns.SHA256)}, keys, []*dns.DNSKEY{ksk.key}, ""))
		if got[CodeDSMatch] != Pass || len(got) != 1 {
			t.Fatalf("got %v", got)
		}
	})
	t.Run("standby key with DS is info when another chain works", func(t *testing.T) {
		got := codes(checkChain([]*dns.DS{dsOf(ksk, dns.SHA256), dsOf(standby, dns.SHA256)}, keys, []*dns.DNSKEY{ksk.key}, ""))
		if got[CodeDSMatch] != Pass || got[CodeDSKeyNotSigner] != Info {
			t.Fatalf("got %v", got)
		}
	})
	t.Run("only a non-signing key matches", func(t *testing.T) {
		got := codes(checkChain([]*dns.DS{dsOf(standby, dns.SHA256)}, keys, []*dns.DNSKEY{ksk.key}, ""))
		if got[CodeDSKeyNotSigner] != Error || got[CodeDSNoMatch] != Error {
			t.Fatalf("got %v", got)
		}
	})
	t.Run("no SEP flag", func(t *testing.T) {
		got := codes(checkChain([]*dns.DS{dsOf(noSEP, dns.SHA256)}, keys, []*dns.DNSKEY{noSEP.key}, ""))
		if got[CodeDSKeyNoSEP] != Info || got[CodeDSMatch] != Pass {
			t.Fatalf("got %v", got)
		}
	})
	t.Run("sha1 only", func(t *testing.T) {
		got := codes(checkChain([]*dns.DS{dsOf(ksk, dns.SHA1)}, keys, []*dns.DNSKEY{ksk.key}, ""))
		if got[CodeDSMatch] != Pass || got[CodeDigest] != Warning {
			t.Fatalf("got %v", got)
		}
	})
	t.Run("digest case does not matter", func(t *testing.T) {
		ds := dsOf(ksk, dns.SHA256)
		lower := *ds
		lower.Digest = strings.ToLower(ds.Digest)
		if !dsMatches(&lower, ksk.key) {
			t.Fatal("lower-case digest did not match")
		}
	})
	t.Run("revoked", func(t *testing.T) {
		rk := newKey(t, testZoneName, dns.ZONE|dns.SEP, dns.ECDSAP256SHA256)
		revoked := *rk.key
		revoked.Flags |= dns.REVOKE
		// The key tag changes with the REVOKE bit, so build a DS for the
		// revoked key itself.
		ds := revoked.ToDS(dns.SHA256)
		got := codes(checkChain([]*dns.DS{ds}, []*dns.DNSKEY{&revoked}, []*dns.DNSKEY{&revoked}, ""))
		if got[CodeDSKeyRevoked] != Error {
			t.Fatalf("got %v", got)
		}
	})
}
