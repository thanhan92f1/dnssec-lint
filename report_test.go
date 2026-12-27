package dnsseclint

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestSeverityText(t *testing.T) {
	for _, s := range []Severity{Pass, Info, Warning, Error} {
		b, err := s.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var back Severity
		if err := back.UnmarshalText(b); err != nil || back != s {
			t.Errorf("round trip %s: got %s, %v", s, back, err)
		}
	}
	if _, err := ParseSeverity("fatal"); err == nil {
		t.Error("ParseSeverity accepted an unknown name")
	}
	if s, err := ParseSeverity(" WARNING "); err != nil || s != Warning {
		t.Errorf("ParseSeverity is not case-insensitive: %v %v", s, err)
	}
	if _, err := Severity(9).MarshalText(); err == nil {
		t.Error("invalid severity marshalled")
	}
	if Severity(9).String() != "severity(9)" {
		t.Error("String of an invalid severity")
	}
}

func sampleReport() *Report {
	r := &Report{Zone: testZoneName, CheckedAt: testNow, Servers: []string{"192.0.2.53:53"}, DSSource: "parent zone com."}
	r.add(Pass, CodeDSMatch, "192.0.2.53:53", "DS %d matches", 1)
	r.add(Warning, CodeSigExpiring, "192.0.2.53:53", "soon")
	r.add(Error, CodeDSNoMatch, "", "broken")
	r.add(Info, CodeCDS, "", "cds")
	r.sortFindings()
	return r
}

func TestReportAccessors(t *testing.T) {
	r := sampleReport()
	if r.Max() != Error {
		t.Errorf("Max = %s", r.Max())
	}
	if r.Count(Warning) != 1 || r.Count(Pass) != 1 {
		t.Error("Count is wrong")
	}
	if !r.Has(CodeCDS) || r.Has(CodeWildcard) {
		t.Error("Has is wrong")
	}
	if r.Findings[0].Severity != Error || r.Findings[len(r.Findings)-1].Severity != Pass {
		t.Errorf("findings not sorted by severity: %v", r.Findings)
	}
	if (&Report{}).Max() != Pass {
		t.Error("empty report must be Pass")
	}
}

func TestWriteJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := sampleReport().WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	type jsonFinding struct {
		Severity string `json:"severity"`
		Code     string `json:"code"`
		Server   string `json:"server"`
	}
	var back struct {
		Zone     string        `json:"zone"`
		Findings []jsonFinding `json:"findings"`
	}
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, buf.String())
	}
	if back.Zone != testZoneName || len(back.Findings) != 4 || back.Findings[0].Severity != "error" || back.Findings[0].Code != CodeDSNoMatch {
		t.Errorf("unexpected JSON: %s", buf.String())
	}
	var full Report
	if err := json.Unmarshal(buf.Bytes(), &full); err != nil || full.Findings[1].Severity != Warning {
		t.Errorf("JSON does not round-trip into Report: %v", err)
	}
}

func TestWriteText(t *testing.T) {
	var buf bytes.Buffer
	if err := sampleReport().WriteText(&buf, Info); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"zone:    example.com.", "ERROR   DS_NO_MATCH: broken", "WARNING RRSIG_EXPIRING: soon [192.0.2.53:53]", "summary: 1 error(s), 1 warning(s), 1 info, 1 passed"} {
		if !strings.Contains(out, want) {
			t.Errorf("text output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "DS_MATCH:") {
		t.Errorf("pass findings shown at minimum info:\n%s", out)
	}
	buf.Reset()
	r := &Report{Zone: testZoneName}
	_ = r.WriteText(&buf, Warning)
	if !strings.Contains(buf.String(), "no findings at or above warning") {
		t.Errorf("empty report text: %s", buf.String())
	}
}

func TestParseSample(t *testing.T) {
	good := map[string]Sample{
		"www/A":            {Name: "www", Type: dns.TypeA},
		"@/mx":             {Name: "@", Type: dns.TypeMX},
		"example.com./TXT": {Name: "example.com.", Type: dns.TypeTXT},
	}
	for in, want := range good {
		got, err := ParseSample(in)
		if err != nil || got != want {
			t.Errorf("ParseSample(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"www", "/A", "www/", "www/NOPE", "bad..name/A"} {
		if _, err := ParseSample(in); err == nil {
			t.Errorf("ParseSample(%q) succeeded", in)
		}
	}
	if s := (Sample{Name: "www.example.com.", Type: dns.TypeAAAA}).String(); s != "www.example.com./AAAA" {
		t.Errorf("String = %q", s)
	}
}

func TestAbsName(t *testing.T) {
	c := &checker{zone: testZoneName}
	for in, want := range map[string]string{
		"@":                "example.com.",
		"www":              "www.example.com.",
		"WWW.example.com":  "www.example.com.",
		"www.example.com.": "www.example.com.",
		"mail.":            "mail.example.com.",
	} {
		if got := c.absName(in); got != want {
			t.Errorf("absName(%q) = %q, want %q", in, got, want)
		}
	}
}
