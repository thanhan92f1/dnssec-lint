package dnsseclint

// Finding codes. They are part of the public API: they will not be renamed in
// a minor release.
const (
	// Discovery and transport.
	CodeNoNameservers     = "NO_NAMESERVERS"
	CodeServerUnreachable = "SERVER_UNREACHABLE"
	CodeServerRcode       = "SERVER_RCODE"
	CodeNotAuthoritative  = "NOT_AUTHORITATIVE"
	CodeNoEDNS            = "NO_EDNS"
	CodeParentQuery       = "PARENT_QUERY_FAILED"

	// Delegation and chain of trust.
	CodeUnsigned       = "ZONE_UNSIGNED"
	CodeNoDS           = "NO_DS"
	CodeDSMatch        = "DS_MATCH"
	CodeDSNoMatch      = "DS_NO_MATCH"
	CodeDSUnmatched    = "DS_UNMATCHED"
	CodeDSKeyNotSigner = "DS_KEY_NOT_SIGNING"
	CodeDSKeyNoSEP     = "DS_KEY_NO_SEP"
	CodeDSKeyRevoked   = "DS_KEY_REVOKED"
	CodeDNSKEYMissing  = "DNSKEY_MISSING"

	// Signatures.
	CodeSigValid       = "RRSIG_VALID"
	CodeSigMissing     = "RRSIG_MISSING"
	CodeSigInvalid     = "RRSIG_INVALID"
	CodeSigUnknownKey  = "RRSIG_UNKNOWN_KEY"
	CodeSigExpired     = "RRSIG_EXPIRED"
	CodeSigExpiring    = "RRSIG_EXPIRING"
	CodeSigNotYetValid = "RRSIG_NOT_YET_VALID"
	CodeSigTTLMargin   = "RRSIG_TTL_MARGIN"
	CodeRRsetBogus     = "RRSET_BOGUS"

	// Algorithm policy.
	CodeAlgorithm         = "ALGORITHM_POLICY"
	CodeDigest            = "DS_DIGEST_POLICY"
	CodeAlgorithmCoverage = "ALGORITHM_COVERAGE"

	// Authenticated denial of existence.
	CodeNSEC3Iterations = "NSEC3_ITERATIONS"
	CodeNSEC3Salt       = "NSEC3_SALT"
	CodeNSEC3OptOut     = "NSEC3_OPTOUT"
	CodeNSEC3Hash       = "NSEC3_HASH"
	CodeDenialOK        = "DENIAL_OK"
	CodeDenialMissing   = "DENIAL_MISSING"
	CodeDenialInvalid   = "DENIAL_INVALID"
	CodeWildcard        = "WILDCARD_ANSWER"

	// Consistency between nameservers.
	CodeInconsistentDNSKEY     = "INCONSISTENT_DNSKEY"
	CodeInconsistentSOA        = "INCONSISTENT_SOA_SERIAL"
	CodeInconsistentNS         = "INCONSISTENT_NS"
	CodeInconsistentNSEC3PARAM = "INCONSISTENT_NSEC3PARAM"
	CodeInconsistentCDS        = "INCONSISTENT_CDS"

	// Automated DS maintenance (RFC 7344, RFC 8078, RFC 9615).
	CodeCDS        = "CDS_PRESENT"
	CodeCDSDelete  = "CDS_DELETE"
	CodeCDSNoMatch = "CDS_NO_MATCHING_KEY"
)
