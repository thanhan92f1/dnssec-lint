package dnsseclint

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Severity ranks a Finding. The zero value is Pass.
type Severity int

// Severities in increasing order of importance.
const (
	// Pass records a check that succeeded.
	Pass Severity = iota
	// Info is worth knowing but needs no action.
	Info
	// Warning will likely break validation in the future or for some
	// resolvers.
	Warning
	// Error breaks (or is very likely to break) DNSSEC validation now.
	Error
)

var severityNames = [...]string{"pass", "info", "warning", "error"}

// String returns the lower-case name of s.
func (s Severity) String() string {
	if s < Pass || s > Error {
		return fmt.Sprintf("severity(%d)", int(s))
	}
	return severityNames[s]
}

// MarshalText implements encoding.TextMarshaler.
func (s Severity) MarshalText() ([]byte, error) {
	if s < Pass || s > Error {
		return nil, fmt.Errorf("invalid severity %d", int(s))
	}
	return []byte(s.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// ParseSeverity parses a severity name such as "warning" (case-insensitive).
func ParseSeverity(name string) (Severity, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	for i, s := range severityNames {
		if n == s {
			return Severity(i), nil
		}
	}
	return Pass, fmt.Errorf("unknown severity %q (want pass, info, warning or error)", name)
}

// Finding is the result of one check.
type Finding struct {
	Severity Severity `json:"severity"`
	// Code is a stable, upper-case identifier such as "RRSIG_EXPIRED".
	Code    string `json:"code"`
	Message string `json:"message"`
	// Server is the nameserver address the finding applies to, or empty if
	// it applies to the zone as a whole.
	Server string `json:"server,omitempty"`
}

// Report is the outcome of Check.
type Report struct {
	Zone      string    `json:"zone"`
	CheckedAt time.Time `json:"checked_at"`
	// Servers lists the authoritative server addresses that were queried.
	Servers []string `json:"servers"`
	// DSSource describes where the DS RRset was obtained from.
	DSSource string    `json:"ds_source,omitempty"`
	Findings []Finding `json:"findings"`
}

// Max returns the highest severity among the findings (Pass if none).
func (r *Report) Max() Severity {
	highest := Pass
	for _, f := range r.Findings {
		if f.Severity > highest {
			highest = f.Severity
		}
	}
	return highest
}

// Count returns the number of findings with severity s.
func (r *Report) Count(s Severity) int {
	n := 0
	for _, f := range r.Findings {
		if f.Severity == s {
			n++
		}
	}
	return n
}

// Has reports whether any finding carries the given code.
func (r *Report) Has(code string) bool {
	for _, f := range r.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func (r *Report) add(sev Severity, code, server, format string, args ...any) {
	r.Findings = append(r.Findings, Finding{
		Severity: sev,
		Code:     code,
		Message:  fmt.Sprintf(format, args...),
		Server:   server,
	})
}

func (r *Report) addAll(fs []Finding) {
	r.Findings = append(r.Findings, fs...)
}

// sortFindings orders findings by descending severity, keeping the original
// order (which follows the check sequence) within a severity.
func (r *Report) sortFindings() {
	sort.SliceStable(r.Findings, func(i, j int) bool {
		return r.Findings[i].Severity > r.Findings[j].Severity
	})
}
