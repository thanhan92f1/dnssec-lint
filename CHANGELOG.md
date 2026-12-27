# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- `Check` library entry point and `dnssec-lint` command.
- DS lookup at the parent's authoritative servers (with resolver fallback),
  nameserver discovery, UDP queries with the DO bit and TCP fallback.
- Cryptographic RRSIG validation for DNSKEY, SOA, NS, CDS, CDNSKEY,
  NSEC3PARAM and user-selected sample RRsets.
- DS to DNSKEY chain checks (digest match, Zone/SEP/REVOKE flags, the matched
  key signing the DNSKEY RRset, stale DS during rollovers).
- Signature timing: expired, expiring within a warning window, inception in the
  future (clock skew), remaining validity shorter than the TTL.
- Algorithm policy per RFC 8624 as updated by RFC 9904/RFC 9905, DS digest
  policy, algorithm coverage (RFC 4035 section 2.2).
- NSEC3 parameter policy per RFC 9276 and authenticated denial of existence
  (NSEC and NSEC3 closest encloser proof) for a random name.
- Consistency of DNSKEY, SOA serial, NS, NSEC3PARAM, CDS and CDNSKEY across
  servers; CDS/CDNSKEY reporting (RFC 7344, RFC 8078, RFC 9615).
- Text and JSON output, exit codes by severity, `--fail-on`.
- Release workflow publishing binaries for linux, darwin (amd64, arm64) and
  windows (amd64) with SHA256SUMS.

[Unreleased]: https://github.com/thanhan92f1/dnssec-lint/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/dnssec-lint/releases/tag/v0.1.0
