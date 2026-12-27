# dnssec-lint

[![CI](https://github.com/thanhan92f1/dnssec-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/dnssec-lint/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/thanhan92f1/dnssec-lint.svg)](https://pkg.go.dev/github.com/thanhan92f1/dnssec-lint)

A scriptable DNSSEC health checker for a single zone. It asks the parent for
the DS RRset, asks every authoritative nameserver for DNSKEY, SOA, NS and
sample RRsets with the DO bit set, validates the signatures cryptographically
and reports problems with stable codes, text or JSON output and exit codes by
severity. One static binary, no DNSViz stack, no resolver configuration.

```console
$ dnssec-lint example.com          # illustrative output
zone:    example.com.
servers: 192.0.2.53:53, [2001:db8::53]:53
DS from: parent zone com. (198.51.100.30:53)

ERROR   RRSIG_EXPIRED: RRSIG over example.com./SOA by key 31589 expired 2.0h ago (at 2026-12-27T10:00:00Z) [192.0.2.53:53]
ERROR   RRSET_BOGUS: example.com./SOA has no valid signature; validating resolvers will answer SERVFAIL [192.0.2.53:53]
WARNING NSEC3_ITERATIONS: NSEC3 uses 10 additional iterations; RFC 9276 section 3.1 says it MUST be 0
INFO    CDS_PRESENT: zone publishes 1 CDS and 1 CDNSKEY records for automated DS maintenance (...)

summary: 2 error(s), 1 warning(s), 1 info, 24 passed
$ echo $?
2
```

## Why

DNSSEC failures are rarely subtle. A DS record at the parent that no longer
matches any DNSKEY after a key rollover, signatures that silently expired
because a signer stopped, or a deprecated algorithm turn a whole domain into
SERVFAIL for every validating resolver, and the fix is often slow because DS
records are cached for a day (see Slack's 2021 outage write-up and the
`.nz` rollover incident below). Existing options are a full analysis stack
(DNSViz), resolver-side validation that only says "bogus" (`delv`, `dig +dnssec`),
or monitoring plugins that only look at signature expiry. dnssec-lint is the
small checker in between that you can run from cron, CI or a monitoring
system and that tells you which server, which RRset and which rule.

Background reading:

* [What happened during Slack's DNSSEC rollout](https://slack.engineering/what-happened-during-slacks-dnssec-rollout/)
* [DNSSEC and .nz (APNIC blog)](https://blog.apnic.net/2024/04/18/dnssec-and-nz/)
* [Cloudflare: troubleshooting DNSSEC](https://developers.cloudflare.com/dns/dnssec/troubleshooting/)
* [RFC 9276: NSEC3 parameter guidance](https://www.rfc-editor.org/rfc/rfc9276.html),
  [RFC 9904](https://www.rfc-editor.org/rfc/rfc9904.html) and
  [RFC 9905](https://www.rfc-editor.org/rfc/rfc9905.html) (algorithm policy, SHA-1 deprecation)

## Install

Download a binary for Linux, macOS or Windows from the
[releases page](https://github.com/thanhan92f1/dnssec-lint/releases) and check
it against `SHA256SUMS`, or build from source with Go 1.22 or newer:

```sh
go install github.com/thanhan92f1/dnssec-lint/cmd/dnssec-lint@latest
```

## Usage

```text
dnssec-lint [flags] ZONE

  --resolver host[:port]     recursive resolver (default: first nameserver in /etc/resolv.conf)
  --server host:port         check this authoritative server instead of the NS RRset (repeatable)
  --parent-server host:port  ask this server for the DS RRset (repeatable)
  --port 53                  port for discovered nameservers
  --timeout 5s               per-query timeout
  -4 / -6                    use only IPv4 / IPv6 nameserver addresses
  --tcp                      send every query over TCP
  --bufsize 1232             EDNS0 UDP buffer size to advertise
  --sample NAME/TYPE         extra RRset to validate, e.g. www/A or @/MX (repeatable)
  --expiry-warning 7d        warn when a signature expires within this duration
  --clock-skew 5m            inception this far in the future is only a warning
  --format text|json, --json output format
  --min-severity info        hide findings below this severity in text output
  -v                         show passed checks too
  --fail-on warning          lowest severity that makes the exit status non-zero
  --version
```

Examples:

```sh
# Everything, verbose
dnssec-lint -v example.com

# Monitoring: only fail on errors, warn two weeks before signatures expire
dnssec-lint --fail-on error --expiry-warning 14d example.com

# Check a hidden primary and a new provider before switching the DS
dnssec-lint --server 192.0.2.53 --server [2001:db8::53] --parent-server 198.51.100.30 example.com

# JSON for scripts
dnssec-lint --json --sample www/A --sample @/MX example.com | jq '.findings[] | select(.severity == "error")'
```

On Windows there is no `/etc/resolv.conf`; pass `--resolver`.

### Exit status

| Status | Meaning |
|-------:|---------|
| 0 | nothing at or above `--fail-on` (default `warning`) |
| 1 | the highest finding is a warning (or info with `--fail-on info`) |
| 2 | at least one error |
| 3 | usage error or the check could not run |

### What is checked

| Area | Codes | Notes |
|------|-------|-------|
| Delegation | `DS_MATCH`, `DS_NO_MATCH`, `DS_UNMATCHED`, `DS_KEY_NOT_SIGNING`, `DS_KEY_NO_SEP`, `DS_KEY_REVOKED`, `NO_DS`, `ZONE_UNSIGNED`, `DNSKEY_MISSING` | DS digest is recomputed from each DNSKEY; the matched key must have the Zone flag, must not be revoked and must sign the DNSKEY RRset. A DS for a standby key is only info while another DS completes the chain. |
| Signatures | `RRSIG_VALID`, `RRSIG_MISSING`, `RRSIG_INVALID`, `RRSIG_UNKNOWN_KEY`, `RRSET_BOGUS` | Every RRSIG over DNSKEY, SOA, NS, CDS, CDNSKEY, NSEC3PARAM, NSEC/NSEC3 and `--sample` RRsets is verified. |
| Timing | `RRSIG_EXPIRED`, `RRSIG_EXPIRING`, `RRSIG_NOT_YET_VALID`, `RRSIG_TTL_MARGIN` | Serial-number arithmetic (RFC 4034 section 3.1.5); warns when the remaining validity is shorter than the original TTL. |
| Algorithms | `ALGORITHM_POLICY`, `DS_DIGEST_POLICY`, `ALGORITHM_COVERAGE` | RFC 8624 as updated by RFC 9904/RFC 9905: RSAMD5, DSA, ECC-GOST, RSASHA1 and RSASHA1-NSEC3-SHA1 are errors, RSASHA512 is info, SHA-1 and GOST DS digests are warnings. Every algorithm in the DNSKEY RRset must sign every RRset (RFC 4035 section 2.2). |
| Denial of existence | `DENIAL_OK`, `DENIAL_MISSING`, `DENIAL_INVALID`, `WILDCARD_ANSWER`, `NSEC3_ITERATIONS`, `NSEC3_SALT`, `NSEC3_OPTOUT`, `NSEC3_HASH` | A random name below the zone is queried; NSEC coverage and wildcard, or the NSEC3 closest encloser proof (RFC 5155 section 7.2.1), must hold. NSEC3 iterations > 0 and salts are warnings (RFC 9276), 100 or more iterations an error. |
| Consistency | `INCONSISTENT_DNSKEY`, `INCONSISTENT_SOA_SERIAL`, `INCONSISTENT_NS`, `INCONSISTENT_NSEC3PARAM`, `INCONSISTENT_CDS` | Compared across all servers that answered. |
| Automation | `CDS_PRESENT`, `CDS_DELETE`, `CDS_NO_MATCHING_KEY` | CDS/CDNSKEY (RFC 7344, RFC 8078, RFC 9615) are reported as info; a CDS that matches no DNSKEY is a warning. |
| Transport | `NO_NAMESERVERS`, `SERVER_UNREACHABLE`, `SERVER_RCODE`, `NOT_AUTHORITATIVE`, `NO_EDNS`, `PARENT_QUERY_FAILED` | UDP with EDNS0 and the DO bit, TCP fallback on truncation. |

## Library

```go
rep, err := dnsseclint.Check(ctx, "example.com", dnsseclint.Options{
	Resolver:      "192.0.2.1:53",
	ExpiryWarning: 14 * 24 * time.Hour,
})
if err != nil {
	log.Fatal(err) // invalid input only; zone problems are findings
}
for _, f := range rep.Findings {
	fmt.Println(f.Severity, f.Code, f.Server, f.Message)
}
```

Finding codes are part of the API and will not be renamed in minor releases.

## Limitations

* The DS RRset is taken from the parent but its own signature is not
  validated (that is the parent's chain, up to the root trust anchor).
  dnssec-lint checks one delegation, not the whole path from the root.
* NODATA proofs, wildcard expansion proofs and NSEC3 opt-out spans are not
  verified; only the NXDOMAIN proof for one random name is.
* Only the RRsets listed above plus `--sample` are validated, not the whole
  zone (no zone transfer).
* Results are a snapshot from where you run it; anycast servers may differ by
  location. EDNS compliance beyond "OPT present" is out of scope (see
  ednscomp).
* The DNS library is [github.com/miekg/dns](https://github.com/miekg/dns) v1,
  which is in maintenance mode while its successor lives at
  codeberg.org/miekg/dns. v1 was chosen because it is stable, widely deployed
  and still supports Go 1.22; a move to v2 can happen in a later release.

## Development

Tests sign throw-away zones with freshly generated keys and serve them from an
in-process DNS server on `127.0.0.1`; they never touch the network. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT, see [LICENSE](LICENSE).
