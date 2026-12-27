# dnssec-lint

A scriptable DNSSEC health checker for a single zone. It asks the parent for
the DS RRset, asks every authoritative nameserver for DNSKEY/SOA/NS and sample
RRsets with the DO bit set, validates the signatures cryptographically and
reports problems with stable codes, text or JSON output and severity-based exit
codes.

> Status: under construction. The first release will be v0.1.0.

## Why

DNSSEC failures are rarely subtle: a DS record at the parent that no longer
matches any DNSKEY after a key rollover, signatures that silently expired
because a signer stopped, or a deprecated algorithm turn a whole domain into
SERVFAIL for every validating resolver. Existing options are either a full
analysis stack (DNSViz), a resolver-side validation (`delv`), or monitoring
plugins that only look at signature expiry. dnssec-lint aims to be the small,
single-binary checker you can run from cron, CI or a monitoring system.

## License

MIT, see [LICENSE](LICENSE).
