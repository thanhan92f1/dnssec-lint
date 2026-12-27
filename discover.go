package dnsseclint

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/miekg/dns"
)

// IPFamily restricts which address family is used for nameservers.
type IPFamily int

// Address family selections.
const (
	AnyFamily IPFamily = iota
	IPv4Only
	IPv6Only
)

func (f IPFamily) qtypes() []uint16 {
	switch f {
	case IPv4Only:
		return []uint16{dns.TypeA}
	case IPv6Only:
		return []uint16{dns.TypeAAAA}
	}
	return []uint16{dns.TypeA, dns.TypeAAAA}
}

func (f IPFamily) allows(ip net.IP) bool {
	switch f {
	case IPv4Only:
		return ip.To4() != nil
	case IPv6Only:
		return ip.To4() == nil
	}
	return true
}

// lookupNS asks the recursive resolver for the NS RRset of name and returns
// the sorted, lower-cased target names. It returns nil (and no error) if the
// name has no NS RRset of its own.
func (c *checker) lookupNS(ctx context.Context, name string) ([]string, error) {
	r, err := c.q.query(ctx, c.opts.Resolver, name, dns.TypeNS, true)
	if err != nil {
		return nil, err
	}
	if r.Rcode != dns.RcodeSuccess {
		if r.Rcode == dns.RcodeNameError {
			return nil, nil
		}
		return nil, fmt.Errorf("resolver answered %s for %s/NS", dns.RcodeToString[r.Rcode], name)
	}
	set, _ := rrsetOf(r.Answer, name, dns.TypeNS)
	var out []string
	for _, rr := range set {
		out = append(out, dns.CanonicalName(rr.(*dns.NS).Ns))
	}
	sort.Strings(out)
	return out, nil
}

// resolveHost resolves a nameserver name to "ip:port" addresses through the
// recursive resolver, honouring the address family selection.
func (c *checker) resolveHost(ctx context.Context, host string) ([]string, error) {
	var addrs []string
	var firstErr error
	for _, qt := range c.opts.Family.qtypes() {
		r, err := c.q.query(ctx, c.opts.Resolver, host, qt, true)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, rr := range r.Answer {
			var ip net.IP
			switch v := rr.(type) {
			case *dns.A:
				ip = v.A
			case *dns.AAAA:
				ip = v.AAAA
			default:
				continue
			}
			if c.opts.Family.allows(ip) {
				addrs = append(addrs, net.JoinHostPort(ip.String(), c.opts.Port))
			}
		}
	}
	if len(addrs) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return addrs, nil
}

// discoverServers finds the authoritative server addresses of the zone.
func (c *checker) discoverServers(ctx context.Context) ([]string, []string, error) {
	names, err := c.lookupNS(ctx, c.zone)
	if err != nil {
		return nil, nil, err
	}
	if len(names) == 0 {
		return nil, nil, fmt.Errorf("%s has no NS RRset according to resolver %s", c.zone, c.opts.Resolver)
	}
	seen := map[string]bool{}
	var addrs []string
	for _, n := range names {
		a, err := c.resolveHost(ctx, n)
		if err != nil {
			c.rep.add(Warning, CodeServerUnreachable, "", "cannot resolve nameserver %s: %v", n, err)
			continue
		}
		if len(a) == 0 {
			c.rep.add(Warning, CodeServerUnreachable, "", "nameserver %s has no usable address for the selected IP family", n)
		}
		for _, x := range a {
			if !seen[x] {
				seen[x] = true
				addrs = append(addrs, x)
			}
		}
	}
	return names, addrs, nil
}

// parentOf returns the candidate parent zones of zone, nearest first, ending
// with the root.
func parentsOf(zone string) []string {
	labels := dns.SplitDomainName(zone)
	var out []string
	for i := 1; i < len(labels); i++ {
		out = append(out, strings.Join(labels[i:], ".")+".")
	}
	if len(labels) > 0 {
		out = append(out, ".")
	}
	return out
}

// findParentServers walks up from the zone until it finds a name with its own
// NS RRset (the parent zone) and returns that zone and its server addresses.
func (c *checker) findParentServers(ctx context.Context) (string, []string, error) {
	for _, p := range parentsOf(c.zone) {
		names, err := c.lookupNS(ctx, p)
		if err != nil {
			return "", nil, err
		}
		if len(names) == 0 {
			continue
		}
		var addrs []string
		for _, n := range names {
			a, err := c.resolveHost(ctx, n)
			if err != nil {
				continue
			}
			addrs = append(addrs, a...)
		}
		if len(addrs) == 0 {
			return p, nil, fmt.Errorf("no usable address for any nameserver of parent zone %s", p)
		}
		return p, addrs, nil
	}
	return "", nil, fmt.Errorf("no parent zone found for %s", c.zone)
}

// fetchDS obtains the DS RRset of the zone. It prefers the parent's
// authoritative servers (explicit or discovered) and falls back to the
// recursive resolver with CD=1.
func (c *checker) fetchDS(ctx context.Context) ([]*dns.DS, bool) {
	servers := c.opts.ParentServers
	source := "parent servers " + strings.Join(servers, ", ")
	if len(servers) == 0 && c.opts.Resolver != "" {
		parent, addrs, err := c.findParentServers(ctx)
		if err != nil {
			c.rep.add(Info, CodeParentQuery, "", "could not locate the parent zone's servers (%v); asking the resolver instead", err)
		} else {
			servers = addrs
			source = "parent zone " + parent
		}
	}
	for _, s := range servers {
		r, err := c.q.query(ctx, s, c.zone, dns.TypeDS, false)
		if err != nil {
			c.rep.add(Info, CodeParentQuery, s, "DS query failed: %v", err)
			continue
		}
		if r.Rcode != dns.RcodeSuccess {
			c.rep.add(Info, CodeParentQuery, s, "parent answered %s to the DS query", dns.RcodeToString[r.Rcode])
			continue
		}
		c.rep.DSSource = source + " (" + s + ")"
		return dsFrom(r.Answer, c.zone), true
	}
	if c.opts.Resolver == "" {
		c.rep.add(Error, CodeParentQuery, "", "could not obtain the DS RRset from any parent server")
		return nil, false
	}
	r, err := c.q.query(ctx, c.opts.Resolver, c.zone, dns.TypeDS, true)
	if err != nil {
		c.rep.add(Error, CodeParentQuery, "", "could not obtain the DS RRset: %v", err)
		return nil, false
	}
	if r.Rcode != dns.RcodeSuccess {
		c.rep.add(Error, CodeParentQuery, "", "resolver answered %s to the DS query", dns.RcodeToString[r.Rcode])
		return nil, false
	}
	c.rep.DSSource = "resolver " + c.opts.Resolver
	return dsFrom(r.Answer, c.zone), true
}

func dsFrom(rrs []dns.RR, zone string) []*dns.DS {
	set, _ := rrsetOf(rrs, zone, dns.TypeDS)
	out := make([]*dns.DS, 0, len(set))
	for _, rr := range set {
		out = append(out, rr.(*dns.DS))
	}
	return out
}
