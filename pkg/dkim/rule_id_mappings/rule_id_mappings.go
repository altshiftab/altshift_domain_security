package rule_id_mappings

import (
	"github.com/altshiftab/altshift_domain_security/pkg/dkim/rule_id"
	problemTypes "github.com/altshiftab/altshift_domain_security/types/problem"
)

// RuleIdToTitle names each problem with the record it is about; see the SPF
// table for why.
var RuleIdToTitle = map[string]string{
	rule_id.SyntaxError:          "The DKIM record is not syntactically valid",
	rule_id.MultipleRecords:      "Multiple DKIM records",
	rule_id.TestingDkimFlag:      "The DKIM record has the testing flag set",
	rule_id.TooSmallRsaKeyLength: "The RSA public key of the DKIM record is too short",
	rule_id.ShortRsaKeyLength:    "The RSA public key of the DKIM record is shorter than recommended",
	rule_id.PrivateKeyPublished:  "The DKIM record publishes a private key",
	rule_id.CompromisedKey:       "The private key of the DKIM record is publicly known",
	rule_id.Sha256NotAccepted:    "The DKIM record does not allow signatures made with SHA-256",
}

var RuleIdToDescription = map[string]string{
	rule_id.SyntaxError:          "The presented DKIM record is not syntactically valid.",
	rule_id.MultipleRecords:      "Multiple DKIM records were encountered for the selector. There should be only one.",
	rule_id.TestingDkimFlag:      "The testing flag \"y\" was encountered in the record. When using DKIM in production, this flag should not be set.",
	rule_id.TooSmallRsaKeyLength: "The length of the RSA public key is too small; it must be at least 1024 bits long in order to be considered sufficiently strong against brute-forcing attacks.",
	rule_id.ShortRsaKeyLength:    "The RSA public key is shorter than 2048 bits, which RFC 8301 recommends as the least to sign with. Keys of 1024 bits are not known to have been broken in public, but are considered within reach of a well-resourced attacker.",
	rule_id.PrivateKeyPublished:  "The record holds a private key, where only the public one belongs, so anyone can read it from DNS and sign mail as the domain. The key has to be replaced, not only the record: it must be considered known from the moment it was published. The record is left out of this report, as it contains the key.",
	rule_id.CompromisedKey:       "The private key that belongs to the public key in the record is known to others, so anyone can sign mail as the domain and have it pass DKIM and DMARC. This holds even when the domain no longer signs with the key: it can be used for as long as the record is published. Remove the record, and replace the key if it is in use.",
	rule_id.Sha256NotAccepted:    "The h= tag of the record names the hash algorithms a signature may be made with, and SHA-256 is not among them. The only other one DKIM has ever had is SHA-1, which RFC 8301 forbids signing with and has verifiers reject, so no signature made with this key is valid. Remove the h= tag, or add sha256 to it.",
}

var RuleIdToSeverity = map[string]string{
	rule_id.SyntaxError:          problemTypes.SeverityHigh,
	rule_id.MultipleRecords:      problemTypes.SeverityHigh,
	rule_id.TestingDkimFlag:      problemTypes.SeverityInfo,
	rule_id.TooSmallRsaKeyLength: problemTypes.SeverityHigh,
	rule_id.ShortRsaKeyLength:    problemTypes.SeverityLow,
	rule_id.PrivateKeyPublished:  problemTypes.SeverityHigh,
	rule_id.CompromisedKey:       problemTypes.SeverityHigh,
	rule_id.Sha256NotAccepted:    problemTypes.SeverityMedium,
}
