# Contributing

Thanks for helping. Bug reports with the exact command line and the output of
`dnssec-lint --format json <zone>` are the most useful thing you can send.

## Development

```sh
go vet ./...
go test -race ./...
golangci-lint run
```

Tests sign throw-away zones with freshly generated keys and serve them from an
in-process DNS server on `127.0.0.1`. They never touch the network. If the
environment forbids binding a local UDP/TCP port the server-based tests are
skipped, not failed.

## Guidelines

* Keep the public API small; new checks should emit `Finding`s with a stable,
  documented `Code`.
* Every new check needs a test, ideally one that serves a deliberately broken
  zone.
* Cite the RFC section that motivates a finding in its message or in the code.
* Use documentation names and addresses only (`example.com`, `192.0.2.0/24`,
  `2001:db8::/32`).

## Pull requests

CI must be green (vet, golangci-lint, tests on Linux/macOS/Windows with Go
1.22, 1.23 and stable, gitleaks). Update `CHANGELOG.md` under "Unreleased".
