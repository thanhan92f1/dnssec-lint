# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/dnssec-lint/security/advisories/new)
("Security" tab, "Report a vulnerability"). Do not open a public issue.

You should get a first response within a week. Please include the command
line, the zone (or a reproduction with a test zone), and the output.

dnssec-lint only sends ordinary DNS queries and never modifies zones, but bugs
that make it report a broken zone as healthy (false negatives) are treated as
security relevant.
