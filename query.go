package dnsseclint

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/miekg/dns"
)

// querier sends single DNS queries with EDNS0 and the DO bit set.
type querier struct {
	timeout time.Duration
	udpSize uint16
	tcpOnly bool
}

// query sends name/qtype to server ("host:port"). recursive selects RD=1 and
// CD=1 (used for the recursive resolver, so that broken zones still return
// data); otherwise RD=0 as for authoritative servers. UDP is tried first and
// TCP is used when the answer is truncated or UDP fails.
func (q *querier) query(ctx context.Context, server, name string, qtype uint16, recursive bool) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = recursive
	m.CheckingDisabled = recursive
	m.SetEdns0(q.udpSize, true)

	nets := []string{"udp", "tcp"}
	if q.tcpOnly {
		nets = nets[1:]
	}
	var lastErr error
	for _, network := range nets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c := &dns.Client{Net: network, Timeout: q.timeout, UDPSize: q.udpSize}
		r, _, err := c.ExchangeContext(ctx, m, server)
		if err != nil {
			lastErr = fmt.Errorf("%s %s/%s over %s: %w", server, name, dns.TypeToString[qtype], network, err)
			continue
		}
		if r.Truncated && network == "udp" {
			lastErr = fmt.Errorf("%s %s/%s: truncated UDP answer", server, name, dns.TypeToString[qtype])
			continue
		}
		if r.Id != m.Id {
			lastErr = fmt.Errorf("%s: answer ID mismatch", server)
			continue
		}
		return r, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no transport tried")
	}
	return nil, lastErr
}

// rrsetOf returns the records of type qtype owned by name from rrs, and the
// RRSIGs covering that type.
func rrsetOf(rrs []dns.RR, name string, qtype uint16) (set []dns.RR, sigs []*dns.RRSIG) {
	for _, rr := range rrs {
		h := rr.Header()
		if !equalNames(h.Name, name) {
			continue
		}
		if sig, ok := rr.(*dns.RRSIG); ok {
			if sig.TypeCovered == qtype {
				sigs = append(sigs, sig)
			}
			continue
		}
		if h.Rrtype == qtype {
			set = append(set, rr)
		}
	}
	return set, sigs
}

func equalNames(a, b string) bool {
	return dns.CanonicalName(a) == dns.CanonicalName(b)
}
