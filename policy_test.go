package dnsseclint

import (
	"testing"

	"github.com/miekg/dns"
)

func TestAlgorithmPolicy(t *testing.T) {
	cases := map[uint8]Severity{
		dns.RSAMD5:           Error,
		dns.DSA:              Error,
		dns.RSASHA1:          Error,
		dns.DSANSEC3SHA1:     Error,
		dns.RSASHA1NSEC3SHA1: Error,
		dns.RSASHA256:        Pass,
		dns.RSASHA512:        Info,
		dns.ECCGOST:          Error,
		dns.ECDSAP256SHA256:  Pass,
		dns.ECDSAP384SHA384:  Pass,
		dns.ED25519:          Pass,
		dns.ED448:            Pass,
		dns.PRIVATEDNS:       Warning,
		200:                  Warning,
	}
	for alg, want := range cases {
		got, why := AlgorithmPolicy(alg)
		if got != want {
			t.Errorf("AlgorithmPolicy(%s) = %s, want %s", AlgorithmName(alg), got, want)
		}
		if why == "" {
			t.Errorf("AlgorithmPolicy(%d) gave no reason", alg)
		}
	}
}

func TestDigestPolicy(t *testing.T) {
	cases := map[uint8]Severity{
		dns.SHA1:   Warning,
		dns.SHA256: Pass,
		dns.GOST94: Warning,
		dns.SHA384: Pass,
		9:          Warning,
	}
	for d, want := range cases {
		if got, _ := DigestPolicy(d); got != want {
			t.Errorf("DigestPolicy(%s) = %s, want %s", DigestName(d), got, want)
		}
	}
}

func TestNames(t *testing.T) {
	if got := AlgorithmName(dns.ECDSAP256SHA256); got != "ECDSAP256SHA256(13)" {
		t.Errorf("AlgorithmName(13) = %q", got)
	}
	if got := AlgorithmName(123); got != "ALG123" {
		t.Errorf("AlgorithmName(123) = %q", got)
	}
	if got := DigestName(2); got != "SHA-256(2)" {
		t.Errorf("DigestName(2) = %q", got)
	}
	if got := DigestName(77); got != "DIGEST77" {
		t.Errorf("DigestName(77) = %q", got)
	}
}

func codes(fs []Finding) map[string]Severity {
	m := map[string]Severity{}
	for _, f := range fs {
		m[f.Code] = f.Severity
	}
	return m
}

func TestNSEC3Policy(t *testing.T) {
	tests := []struct {
		name string
		p    NSEC3Params
		want map[string]Severity
	}{
		{"rfc9276 compliant", NSEC3Params{Hash: 1}, map[string]Severity{}},
		{"iterations", NSEC3Params{Hash: 1, Iterations: 5}, map[string]Severity{CodeNSEC3Iterations: Warning}},
		{"too many iterations", NSEC3Params{Hash: 1, Iterations: 150}, map[string]Severity{CodeNSEC3Iterations: Error}},
		{"limit is inclusive", NSEC3Params{Hash: 1, Iterations: NSEC3IterationsInsecureLimit}, map[string]Severity{CodeNSEC3Iterations: Error}},
		{"salt", NSEC3Params{Hash: 1, Salt: "ABCD"}, map[string]Severity{CodeNSEC3Salt: Warning}},
		{"opt-out", NSEC3Params{Hash: 1, Flags: 1}, map[string]Severity{CodeNSEC3OptOut: Info}},
		{"unknown hash", NSEC3Params{Hash: 2}, map[string]Severity{CodeNSEC3Hash: Error}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := codes(NSEC3Policy(tc.p, "192.0.2.53:53"))
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for c, s := range tc.want {
				if got[c] != s {
					t.Errorf("%s: got %s, want %s", c, got[c], s)
				}
			}
		})
	}
}

func TestNSEC3ParamsString(t *testing.T) {
	if got := (NSEC3Params{Hash: 1}).String(); got != "1 0 0 -" {
		t.Errorf("got %q", got)
	}
	if got := (NSEC3Params{Hash: 1, Flags: 1, Iterations: 10, Salt: "AB"}).String(); got != "1 1 10 AB" {
		t.Errorf("got %q", got)
	}
}
