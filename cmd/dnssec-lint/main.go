// Command dnssec-lint checks the DNSSEC health of a DNS zone.
//
// Usage:
//
//	dnssec-lint [flags] ZONE
//
// Exit status: 0 when nothing at or above --fail-on was found, 1 for
// warnings, 2 for errors, 3 for usage or runtime problems.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	dnsseclint "github.com/thanhan92f1/dnssec-lint"
)

var version = "dev"

// Exit codes.
const (
	exitOK      = 0
	exitWarning = 1
	exitError   = 2
	exitUsage   = 3
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*s = append(*s, p)
		}
	}
	return nil
}

type config struct {
	zone        string
	opts        dnsseclint.Options
	format      string
	minimum     dnsseclint.Severity
	failOn      dnsseclint.Severity
	showVersion bool
}

// durationValue accepts Go durations plus a "d" (days) suffix.
type durationValue struct{ d *time.Duration }

func (v durationValue) String() string {
	if v.d == nil {
		return ""
	}
	return v.d.String()
}

func (v durationValue) Set(s string) error {
	d, err := parseDuration(s)
	if err != nil {
		return err
	}
	*v.d = d
	return nil
}

func parseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "d") {
		n, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(n * float64(24*time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	if d < 0 {
		return 0, fmt.Errorf("negative duration %q", s)
	}
	return d, nil
}

// withPort adds the default DNS port to a host or IP literal.
func withPort(s string) string {
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	return net.JoinHostPort(strings.Trim(s, "[]"), "53")
}

func parseArgs(args []string, stderr io.Writer) (*config, error) {
	cfg := &config{format: "text", failOn: dnsseclint.Warning}
	fs := flag.NewFlagSet("dnssec-lint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: dnssec-lint [flags] ZONE\n\nChecks the DNSSEC chain, signatures, algorithms, denial of existence and\nconsistency of ZONE across its authoritative servers.\n\nFlags:\n")
		fs.PrintDefaults()
		fmt.Fprintf(stderr, "\nExit status: 0 ok, 1 warnings, 2 errors, 3 usage or runtime problem.\n")
	}
	var (
		resolver, port, format, minimum, failOn string
		servers, parents, samples               stringList
		v4, v6, tcp, jsonOut, verbose           bool
		bufsize                                 uint
	)
	cfg.opts.Timeout = dnsseclint.DefaultTimeout
	cfg.opts.ExpiryWarning = dnsseclint.DefaultExpiryWarning
	cfg.opts.ClockSkew = dnsseclint.DefaultClockSkew
	fs.StringVar(&resolver, "resolver", "", "recursive resolver `host[:port]` (default: first nameserver in /etc/resolv.conf)")
	fs.Var(&servers, "server", "check this authoritative `host:port` instead of the NS RRset (repeatable)")
	fs.Var(&parents, "parent-server", "ask this `host:port` for the DS RRset instead of the parent's servers (repeatable)")
	fs.StringVar(&port, "port", dnsseclint.DefaultPort, "port for discovered nameservers")
	fs.Var(durationValue{&cfg.opts.Timeout}, "timeout", "per-query `duration`")
	fs.Var(durationValue{&cfg.opts.ExpiryWarning}, "expiry-warning", "warn when a signature expires within this `duration` (e.g. 7d, 36h)")
	fs.Var(durationValue{&cfg.opts.ClockSkew}, "clock-skew", "signature inception this far in the future is only a warning")
	fs.BoolVar(&v4, "4", false, "use IPv4 nameserver addresses only")
	fs.BoolVar(&v6, "6", false, "use IPv6 nameserver addresses only")
	fs.BoolVar(&tcp, "tcp", false, "send every query over TCP")
	fs.UintVar(&bufsize, "bufsize", dnsseclint.DefaultUDPSize, "EDNS0 UDP buffer size to advertise")
	fs.Var(&samples, "sample", "extra RRset `NAME/TYPE` to validate, e.g. www/A or @/MX (repeatable)")
	fs.StringVar(&format, "format", "text", "output format: text or json")
	fs.BoolVar(&jsonOut, "json", false, "shorthand for --format json")
	fs.StringVar(&minimum, "min-severity", "info", "hide findings below this severity in text output (pass, info, warning, error)")
	fs.BoolVar(&verbose, "v", false, "show passed checks too (same as --min-severity pass)")
	fs.StringVar(&failOn, "fail-on", "warning", "lowest severity that makes the exit status non-zero (info, warning, error)")
	fs.BoolVar(&cfg.showVersion, "version", false, "print the version and exit")

	// Allow flags after the zone name: parse repeatedly, collecting
	// positional arguments.
	var positional []string
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			return nil, err
		}
		rest = fs.Args()
		if len(rest) == 0 {
			break
		}
		positional = append(positional, rest[0])
		rest = rest[1:]
	}
	if cfg.showVersion {
		return cfg, nil
	}
	if len(positional) != 1 {
		return nil, errors.New("exactly one ZONE argument is required")
	}
	cfg.zone = positional[0]

	if v4 && v6 {
		return nil, errors.New("-4 and -6 are mutually exclusive")
	}
	switch {
	case v4:
		cfg.opts.Family = dnsseclint.IPv4Only
	case v6:
		cfg.opts.Family = dnsseclint.IPv6Only
	}
	if jsonOut {
		format = "json"
	}
	if format != "text" && format != "json" {
		return nil, fmt.Errorf("unknown format %q (want text or json)", format)
	}
	cfg.format = format
	if bufsize < 512 || bufsize > 65535 {
		return nil, fmt.Errorf("--bufsize must be between 512 and 65535, got %d", bufsize)
	}
	cfg.opts.UDPSize = uint16(bufsize)
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("invalid --port %q", port)
	}
	cfg.opts.Port = port
	cfg.opts.TCPOnly = tcp
	if cfg.opts.Timeout <= 0 {
		return nil, errors.New("--timeout must be positive")
	}

	var err error
	if cfg.minimum, err = dnsseclint.ParseSeverity(minimum); err != nil {
		return nil, fmt.Errorf("--min-severity: %w", err)
	}
	if verbose {
		cfg.minimum = dnsseclint.Pass
	}
	if cfg.failOn, err = dnsseclint.ParseSeverity(failOn); err != nil {
		return nil, fmt.Errorf("--fail-on: %w", err)
	}
	if cfg.failOn == dnsseclint.Pass {
		return nil, errors.New("--fail-on must be info, warning or error")
	}

	for _, s := range servers {
		cfg.opts.Servers = append(cfg.opts.Servers, withPort(s))
	}
	for _, s := range parents {
		cfg.opts.ParentServers = append(cfg.opts.ParentServers, withPort(s))
	}
	for _, s := range samples {
		smp, err := dnsseclint.ParseSample(s)
		if err != nil {
			return nil, err
		}
		cfg.opts.Samples = append(cfg.opts.Samples, smp)
	}
	if resolver != "" {
		cfg.opts.Resolver = withPort(resolver)
	}
	return cfg, nil
}

// systemResolver returns the first nameserver of /etc/resolv.conf.
func systemResolver() (string, error) {
	cc, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return "", fmt.Errorf("no system resolver found (%w); pass --resolver", err)
	}
	if len(cc.Servers) == 0 {
		return "", errors.New("/etc/resolv.conf lists no nameserver; pass --resolver")
	}
	return net.JoinHostPort(cc.Servers[0], cc.Port), nil
}

// exitCode maps the highest severity to the exit status, honouring --fail-on.
func exitCode(highest, failOn dnsseclint.Severity) int {
	if highest < failOn {
		return exitOK
	}
	switch highest {
	case dnsseclint.Error:
		return exitError
	case dnsseclint.Warning, dnsseclint.Info:
		return exitWarning
	}
	return exitOK
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	cfg, err := parseArgs(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	if err != nil {
		fmt.Fprintf(stderr, "dnssec-lint: %v\n", err)
		return exitUsage
	}
	if cfg.showVersion {
		fmt.Fprintf(stdout, "dnssec-lint %s\n", version)
		return exitOK
	}
	if cfg.opts.Resolver == "" && (len(cfg.opts.Servers) == 0 || len(cfg.opts.ParentServers) == 0) {
		r, err := systemResolver()
		if err != nil {
			fmt.Fprintf(stderr, "dnssec-lint: %v\n", err)
			return exitUsage
		}
		cfg.opts.Resolver = r
	}
	rep, err := dnsseclint.Check(ctx, cfg.zone, cfg.opts)
	if err != nil {
		fmt.Fprintf(stderr, "dnssec-lint: %v\n", err)
		return exitUsage
	}
	if cfg.format == "json" {
		err = rep.WriteJSON(stdout)
	} else {
		err = rep.WriteText(stdout, cfg.minimum)
	}
	if err != nil {
		fmt.Fprintf(stderr, "dnssec-lint: %v\n", err)
		return exitUsage
	}
	return exitCode(rep.Max(), cfg.failOn)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
