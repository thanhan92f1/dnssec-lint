package dnsseclint

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// WriteJSON writes the report as indented JSON.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteText writes a human-readable report. Findings below minimum are
// omitted (use Pass to show everything).
func (r *Report) WriteText(w io.Writer, minimum Severity) error {
	var b strings.Builder
	fmt.Fprintf(&b, "zone:    %s\n", r.Zone)
	if len(r.Servers) > 0 {
		fmt.Fprintf(&b, "servers: %s\n", strings.Join(r.Servers, ", "))
	}
	if r.DSSource != "" {
		fmt.Fprintf(&b, "DS from: %s\n", r.DSSource)
	}
	b.WriteString("\n")
	shown := 0
	for _, f := range r.Findings {
		if f.Severity < minimum {
			continue
		}
		shown++
		fmt.Fprintf(&b, "%-7s %s: %s", strings.ToUpper(f.Severity.String()), f.Code, f.Message)
		if f.Server != "" {
			fmt.Fprintf(&b, " [%s]", f.Server)
		}
		b.WriteString("\n")
	}
	if shown == 0 {
		b.WriteString("no findings at or above " + minimum.String() + "\n")
	}
	fmt.Fprintf(&b, "\nsummary: %d error(s), %d warning(s), %d info, %d passed\n",
		r.Count(Error), r.Count(Warning), r.Count(Info), r.Count(Pass))
	_, err := io.WriteString(w, b.String())
	return err
}
