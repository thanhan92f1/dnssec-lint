package dnsseclint

import (
	"sort"
	"testing"

	"github.com/miekg/dns"
)

func TestCanonicalOrder(t *testing.T) {
	// The example from RFC 4034 section 6.1.
	want := []string{
		"example.",
		"a.example.",
		"yljkjljk.a.example.",
		"Z.a.example.",
		"zABC.a.EXAMPLE.",
		"z.example.",
		"\\001.z.example.",
		"*.z.example.",
		"\\200.z.example.",
	}
	got := []string{want[5], want[8], want[0], want[3], want[1], want[7], want[2], want[6], want[4]}
	sort.Slice(got, func(i, j int) bool { return canonicalCompare(got[i], got[j]) < 0 })
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("canonical order mismatch at %d:\n got %v\nwant %v", i, got, want)
		}
	}
	if canonicalCompare("Example.COM.", "example.com.") != 0 {
		t.Error("comparison must be case-insensitive")
	}
}

func TestNSECCovers(t *testing.T) {
	mk := func(owner, next string) *dns.NSEC {
		return &dns.NSEC{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeNSEC}, NextDomain: next}
	}
	tests := []struct {
		owner, next, name string
		want              bool
	}{
		{"example.com.", "ns1.example.com.", "a.example.com.", true},
		{"example.com.", "ns1.example.com.", "*.example.com.", true},
		{"example.com.", "ns1.example.com.", "ns1.example.com.", false},
		{"example.com.", "ns1.example.com.", "example.com.", false},
		{"example.com.", "ns1.example.com.", "zzz.example.com.", false},
		// Last NSEC wraps to the apex.
		{"www.example.com.", "example.com.", "zzz.example.com.", true},
		{"www.example.com.", "example.com.", "a.www.example.com.", true},
		{"www.example.com.", "example.com.", "mail.example.com.", false},
	}
	for _, tc := range tests {
		if got := nsecCovers(mk(tc.owner, tc.next), tc.name); got != tc.want {
			t.Errorf("NSEC %s -> %s covers %s = %v, want %v", tc.owner, tc.next, tc.name, got, tc.want)
		}
	}
}

func TestNameHelpers(t *testing.T) {
	if got := parentName("a.b.example.com."); got != "b.example.com." {
		t.Errorf("parentName = %q", got)
	}
	if got := parentName("com."); got != "." {
		t.Errorf("parentName(com.) = %q", got)
	}
	if got := commonAncestor("x.a.example.com.", "y.a.example.com."); got != "a.example.com." {
		t.Errorf("commonAncestor = %q", got)
	}
	if got := commonAncestor("example.com.", "example.net."); got != "." {
		t.Errorf("commonAncestor = %q", got)
	}
	got := parentsOf("a.example.com.")
	want := []string{"example.com.", "com.", "."}
	if len(got) != len(want) {
		t.Fatalf("parentsOf = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("parentsOf = %v, want %v", got, want)
		}
	}
}

func TestCheckDenialRejectsBadAnswers(t *testing.T) {
	tm := timing{now: testNow}
	q := "nope.example.com."

	r := new(dns.Msg)
	r.Rcode = dns.RcodeServerFailure
	fs, _ := checkDenial(q, testZoneName, r, nil, tm, "")
	if codes(fs)[CodeServerRcode] != Error {
		t.Errorf("SERVFAIL: %v", fs)
	}

	r = new(dns.Msg)
	r.Rcode = dns.RcodeNameError
	fs, _ = checkDenial(q, testZoneName, r, nil, tm, "")
	if codes(fs)[CodeDenialMissing] != Error {
		t.Errorf("bare NXDOMAIN: %v", fs)
	}

	r = new(dns.Msg)
	r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q, Rrtype: dns.TypeA, Class: dns.ClassINET}}}
	fs, _ = checkDenial(q, testZoneName, r, nil, tm, "")
	if codes(fs)[CodeWildcard] != Info {
		t.Errorf("wildcard: %v", fs)
	}

	// An NSEC that does not cover the name.
	r = new(dns.Msg)
	r.Rcode = dns.RcodeNameError
	r.Ns = []dns.RR{&dns.NSEC{Hdr: dns.RR_Header{Name: "a.example.com.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET}, NextDomain: "b.example.com."}}
	fs, _ = checkDenial(q, testZoneName, r, nil, tm, "")
	m := codes(fs)
	if m[CodeDenialInvalid] != Error || m[CodeSigMissing] != Error {
		t.Errorf("uncovered NSEC: %v", fs)
	}
}
