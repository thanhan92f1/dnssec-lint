package dnsseclint

import (
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// sigTime converts an RRSIG timestamp (32-bit seconds since the epoch, compared
// with serial number arithmetic as required by RFC 4034 section 3.1.5) to the
// absolute time closest to now.
func sigTime(v uint32, now time.Time) time.Time {
	delta := int64(int32(v - uint32(now.Unix())))
	return now.Add(time.Duration(delta) * time.Second)
}

func rrsetLabel(name string, qtype uint16) string {
	return name + "/" + dns.TypeToString[qtype]
}

func keyLabel(k *dns.DNSKEY) string {
	return fmt.Sprintf("key %d (%s, flags %d)", k.KeyTag(), AlgorithmName(k.Algorithm), k.Flags)
}

// timing describes how the validity window of one RRSIG is graded.
type timing struct {
	now          time.Time
	expiryWarn   time.Duration
	clockSkewTol time.Duration
}

// checkSigTiming grades the validity period of sig. ok is false when the
// signature is outside its validity period and therefore unusable.
func (t timing) checkSigTiming(sig *dns.RRSIG, label, server string) (fs []Finding, ok bool) {
	inc := sigTime(sig.Inception, t.now)
	exp := sigTime(sig.Expiration, t.now)
	add := func(sev Severity, code, format string, args ...any) {
		fs = append(fs, Finding{Severity: sev, Code: code, Message: fmt.Sprintf(format, args...), Server: server})
	}
	ok = true
	switch {
	case !exp.After(t.now):
		add(Error, CodeSigExpired, "RRSIG over %s by key %d expired %s ago (at %s)",
			label, sig.KeyTag, roundDur(t.now.Sub(exp)), exp.UTC().Format(time.RFC3339))
		ok = false
	case exp.Sub(t.now) < t.expiryWarn:
		add(Warning, CodeSigExpiring, "RRSIG over %s by key %d expires in %s (at %s)",
			label, sig.KeyTag, roundDur(exp.Sub(t.now)), exp.UTC().Format(time.RFC3339))
	}
	if inc.After(t.now) {
		early := inc.Sub(t.now)
		sev := Error
		if early <= t.clockSkewTol {
			sev = Warning
		}
		add(sev, CodeSigNotYetValid, "RRSIG over %s by key %d only becomes valid in %s (inception %s); the signer's clock may be ahead",
			label, sig.KeyTag, roundDur(early), inc.UTC().Format(time.RFC3339))
		if sev == Error {
			ok = false
		}
	}
	if ok && exp.After(t.now) {
		ttl := time.Duration(sig.OrigTtl) * time.Second
		if remaining := exp.Sub(t.now); remaining < ttl {
			add(Warning, CodeSigTTLMargin,
				"RRSIG over %s by key %d expires in %s, sooner than the RRset TTL of %s; caches may keep serving it after expiry",
				label, sig.KeyTag, roundDur(remaining), roundDur(ttl))
		}
	}
	return fs, ok
}

func roundDur(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%.1f days", d.Hours()/24)
	case d >= time.Hour:
		return d.Round(time.Minute).String()
	}
	return d.Round(time.Second).String()
}

// verifyRRset validates rrset with the RRSIGs sigs against keys of zone. It
// returns findings and the keys whose signatures verified (and are within
// their validity period).
func verifyRRset(rrset []dns.RR, sigs []*dns.RRSIG, keys []*dns.DNSKEY, zone string, t timing, server string) ([]Finding, []*dns.DNSKEY) {
	if len(rrset) == 0 {
		return nil, nil
	}
	h := rrset[0].Header()
	label := rrsetLabel(h.Name, h.Rrtype)
	var fs []Finding
	add := func(sev Severity, code, format string, args ...any) {
		fs = append(fs, Finding{Severity: sev, Code: code, Message: fmt.Sprintf(format, args...), Server: server})
	}
	if len(sigs) == 0 {
		add(Error, CodeSigMissing, "%s is served without any RRSIG", label)
		return fs, nil
	}
	var good []*dns.DNSKEY
	for _, sig := range sigs {
		if !equalNames(sig.SignerName, zone) {
			add(Warning, CodeSigInvalid, "RRSIG over %s names signer %s instead of the zone %s", label, sig.SignerName, zone)
			continue
		}
		var candidates []*dns.DNSKEY
		for _, k := range keys {
			if k.KeyTag() == sig.KeyTag && k.Algorithm == sig.Algorithm {
				candidates = append(candidates, k)
			}
		}
		if len(candidates) == 0 {
			add(Warning, CodeSigUnknownKey, "RRSIG over %s by key %d (%s) has no matching DNSKEY",
				label, sig.KeyTag, AlgorithmName(sig.Algorithm))
			continue
		}
		var verified *dns.DNSKEY
		var lastErr error
		for _, k := range candidates {
			if err := sig.Verify(k, rrset); err != nil {
				lastErr = err
				continue
			}
			verified = k
			break
		}
		if verified == nil {
			add(Error, CodeSigInvalid, "RRSIG over %s by key %d does not verify: %v", label, sig.KeyTag, lastErr)
			continue
		}
		tf, ok := t.checkSigTiming(sig, label, server)
		fs = append(fs, tf...)
		if ok {
			good = append(good, verified)
		}
	}
	if len(good) == 0 {
		add(Error, CodeRRsetBogus, "%s has no valid signature; validating resolvers will answer SERVFAIL", label)
	} else {
		tags := make([]string, 0, len(good))
		for _, k := range good {
			tags = append(tags, fmt.Sprint(k.KeyTag()))
		}
		add(Pass, CodeSigValid, "%s is validly signed by key %s", label, strings.Join(tags, ", "))
	}
	return fs, good
}

// dsMatches reports whether ds is the digest of key.
func dsMatches(ds *dns.DS, key *dns.DNSKEY) bool {
	if ds.KeyTag != key.KeyTag() || ds.Algorithm != key.Algorithm {
		return false
	}
	calc := key.ToDS(ds.DigestType)
	if calc == nil {
		return false
	}
	return strings.EqualFold(calc.Digest, ds.Digest)
}

// checkChain grades the DS RRset against the DNSKEY RRset. dnskeySigners are
// the keys that produced valid signatures over the DNSKEY RRset.
//
// A DS that matches a key which cannot complete the chain (no Zone flag,
// revoked, or not signing the DNSKEY RRset) is an Error only when no other DS
// completes the chain; otherwise it is reported as Info, because standby keys
// and rollovers legitimately produce that situation.
func checkChain(dsSet []*dns.DS, keys, dnskeySigners []*dns.DNSKEY, server string) []Finding {
	var fs, deferred []Finding
	add := func(sev Severity, code, format string, args ...any) {
		fs = append(fs, Finding{Severity: sev, Code: code, Message: fmt.Sprintf(format, args...), Server: server})
	}
	defer1 := func(code, format string, args ...any) {
		deferred = append(deferred, Finding{Code: code, Message: fmt.Sprintf(format, args...), Server: server})
	}
	signs := func(k *dns.DNSKEY) bool {
		for _, s := range dnskeySigners {
			if s == k {
				return true
			}
		}
		return false
	}
	chains, usable := 0, 0
	matchedAny := false
	for _, ds := range dsSet {
		var match *dns.DNSKEY
		for _, k := range keys {
			if dsMatches(ds, k) {
				match = k
				break
			}
		}
		if match == nil {
			add(Info, CodeDSUnmatched, "DS %d %s %s matches no DNSKEY (normal only during a rollover)",
				ds.KeyTag, AlgorithmName(ds.Algorithm), DigestName(ds.DigestType))
			continue
		}
		matchedAny = true
		switch {
		case match.Flags&dns.ZONE == 0:
			defer1(CodeDSKeyNotSigner, "DS %d matches %s, which lacks the Zone Key flag and cannot sign", ds.KeyTag, keyLabel(match))
			continue
		case match.Flags&dns.REVOKE != 0:
			defer1(CodeDSKeyRevoked, "DS %d matches %s, which is revoked (RFC 5011)", ds.KeyTag, keyLabel(match))
			continue
		case !signs(match):
			defer1(CodeDSKeyNotSigner, "DS %d matches %s, but that key does not produce a valid signature over the DNSKEY RRset",
				ds.KeyTag, keyLabel(match))
			continue
		}
		if match.Flags&dns.SEP == 0 {
			add(Info, CodeDSKeyNoSEP, "DS %d matches %s, which does not have the SEP flag (allowed, but unusual)", ds.KeyTag, keyLabel(match))
		}
		chains++
		asev, _ := AlgorithmPolicy(ds.Algorithm)
		dsev, _ := DigestPolicy(ds.DigestType)
		if asev < Error && dsev == Pass {
			usable++
		}
		add(Pass, CodeDSMatch, "DS %d %s %s matches %s, which signs the DNSKEY RRset",
			ds.KeyTag, AlgorithmName(ds.Algorithm), DigestName(ds.DigestType), keyLabel(match))
	}
	sev := Error
	if chains > 0 {
		sev = Info
	}
	for _, f := range deferred {
		f.Severity = sev
		fs = append(fs, f)
	}
	switch {
	case !matchedAny:
		add(Error, CodeDSNoMatch, "no DS record at the parent matches any DNSKEY; the chain of trust is broken and validating resolvers will answer SERVFAIL")
	case chains == 0:
		add(Error, CodeDSNoMatch, "no DS record at the parent leads to a key that signs the DNSKEY RRset; the chain of trust is broken")
	case usable == 0:
		add(Warning, CodeDigest, "the chain of trust relies only on DS records with deprecated digest types or algorithms")
	}
	return fs
}
