package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	dnsseclint "github.com/thanhan92f1/dnssec-lint"
)

func TestParseArgs(t *testing.T) {
	var stderr bytes.Buffer
	cfg, err := parseArgs([]string{
		"example.com", "--resolver", "192.0.2.53", "-4", "--json", "--timeout", "2s",
		"--expiry-warning", "3d", "--server", "192.0.2.1,[2001:db8::1]:5353", "--sample", "www/A",
		"--fail-on", "error", "--bufsize", "4096", "--tcp",
	}, &stderr)
	if err != nil {
		t.Fatalf("parseArgs: %v (%s)", err, stderr.String())
	}
	if cfg.zone != "example.com" || cfg.format != "json" || cfg.failOn != dnsseclint.Error {
		t.Errorf("unexpected config %+v", cfg)
	}
	o := cfg.opts
	if o.Resolver != "192.0.2.53:53" || o.Family != dnsseclint.IPv4Only || o.Timeout != 2*time.Second ||
		o.ExpiryWarning != 72*time.Hour || o.UDPSize != 4096 || !o.TCPOnly {
		t.Errorf("unexpected options %+v", o)
	}
	if len(o.Servers) != 2 || o.Servers[0] != "192.0.2.1:53" || o.Servers[1] != "[2001:db8::1]:5353" {
		t.Errorf("servers = %v", o.Servers)
	}
	if len(o.Samples) != 1 || o.Samples[0].Name != "www" {
		t.Errorf("samples = %v", o.Samples)
	}
}

func TestParseArgsDefaults(t *testing.T) {
	cfg, err := parseArgs([]string{"example.com"}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.format != "text" || cfg.minimum != dnsseclint.Info || cfg.failOn != dnsseclint.Warning {
		t.Errorf("defaults: %+v", cfg)
	}
	if cfg.opts.Timeout != dnsseclint.DefaultTimeout || cfg.opts.Port != "53" || cfg.opts.ExpiryWarning != dnsseclint.DefaultExpiryWarning {
		t.Errorf("default options: %+v", cfg.opts)
	}
}

func TestParseArgsErrors(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"a.example", "b.example"},
		{"example.com", "-4", "-6"},
		{"example.com", "--format", "xml"},
		{"example.com", "--timeout", "soon"},
		{"example.com", "--timeout", "0s"},
		{"example.com", "--expiry-warning", "-1d"},
		{"example.com", "--bufsize", "100"},
		{"example.com", "--port", "70000"},
		{"example.com", "--fail-on", "pass"},
		{"example.com", "--min-severity", "loud"},
		{"example.com", "--sample", "www"},
		{"example.com", "--no-such-flag"},
	} {
		if _, err := parseArgs(args, &bytes.Buffer{}); err == nil {
			t.Errorf("parseArgs(%q) succeeded", args)
		}
	}
}

func TestParseDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{"7d": 7 * 24 * time.Hour, "1.5d": 36 * time.Hour, "90m": 90 * time.Minute} {
		got, err := parseDuration(in)
		if err != nil || got != want {
			t.Errorf("parseDuration(%q) = %v, %v", in, got, err)
		}
	}
}

func TestWithPort(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1":        "192.0.2.1:53",
		"192.0.2.1:5353":   "192.0.2.1:5353",
		"2001:db8::1":      "[2001:db8::1]:53",
		"[2001:db8::1]":    "[2001:db8::1]:53",
		"[2001:db8::1]:54": "[2001:db8::1]:54",
		"ns.example.com":   "ns.example.com:53",
	} {
		if got := withPort(in); got != want {
			t.Errorf("withPort(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestExitCode(t *testing.T) {
	tests := []struct {
		max, failOn dnsseclint.Severity
		want        int
	}{
		{dnsseclint.Pass, dnsseclint.Warning, exitOK},
		{dnsseclint.Info, dnsseclint.Warning, exitOK},
		{dnsseclint.Warning, dnsseclint.Warning, exitWarning},
		{dnsseclint.Error, dnsseclint.Warning, exitError},
		{dnsseclint.Warning, dnsseclint.Error, exitOK},
		{dnsseclint.Error, dnsseclint.Error, exitError},
		{dnsseclint.Info, dnsseclint.Info, exitWarning},
	}
	for _, tc := range tests {
		if got := exitCode(tc.max, tc.failOn); got != tc.want {
			t.Errorf("exitCode(%s, %s) = %d, want %d", tc.max, tc.failOn, got, tc.want)
		}
	}
}

func TestRunVersionAndUsage(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"--version"}, &out, &errOut); code != exitOK || !strings.Contains(out.String(), "dnssec-lint") {
		t.Errorf("--version: code %d, out %q", code, out.String())
	}
	out.Reset()
	if code := run(context.Background(), []string{"-h"}, &out, &errOut); code != exitOK || !strings.Contains(errOut.String(), "Usage") {
		t.Errorf("-h: code %d, stderr %q", code, errOut.String())
	}
	if code := run(context.Background(), []string{}, &out, &errOut); code != exitUsage {
		t.Errorf("no zone: code %d", code)
	}
}
