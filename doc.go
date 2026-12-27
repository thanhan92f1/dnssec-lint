// Package dnsseclint checks the DNSSEC health of a single DNS zone.
//
// Check asks the parent zone for the DS RRset, queries every authoritative
// nameserver of the zone (UDP with the DO bit set, falling back to TCP on
// truncation) for DNSKEY, SOA, NS, CDS, CDNSKEY, NSEC3PARAM and any extra
// sample RRsets, and validates what comes back:
//
//   - the DS to DNSKEY chain (digest match, zone and SEP flags, the matched
//     key actually signing the DNSKEY RRset);
//   - every RRSIG cryptographically, plus its validity window (expired,
//     expiring within a configurable warning window, inception in the future,
//     remaining validity shorter than the RRset TTL);
//   - the signing and DS digest algorithms against RFC 8624 as updated by
//     RFC 9904/RFC 9905;
//   - NSEC3 parameters against RFC 9276;
//   - authenticated denial of existence for a random nonexistent name;
//   - consistency of DNSKEY, SOA serial, NS, NSEC3PARAM and CDS/CDNSKEY
//     between the nameservers.
//
// Results are returned as a Report holding Findings with a Severity and a
// stable Code. The package never modifies anything; it only sends queries.
package dnsseclint
