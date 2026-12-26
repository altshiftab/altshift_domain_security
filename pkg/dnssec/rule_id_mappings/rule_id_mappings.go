package rule_id_mappings

import (
	"github.com/altshiftab/altshift_domain_security/pkg/dnssec/rule_id"
	problemTypes "github.com/altshiftab/altshift_domain_security/types/problem"
)

// RuleIdToTitle names each problem with what it is about; see the SPF table for
// why.
var RuleIdToTitle = map[string]string{
	rule_id.CompromisedKey: "The private key of one of the zone's DNSSEC keys is publicly known",
}

var RuleIdToDescription = map[string]string{
	rule_id.CompromisedKey: "The private key that belongs to one of the keys the zone is signed with is known to others, so anyone can sign false answers for the domain that a resolver takes for the domain's own. DNSSEC then protects nothing: not the domain's addresses, nor its mail records, nor anything that relies on them. This holds for every key in the zone, whether or not it currently signs anything. Generate a new key, and take this one out of the zone.",
}

var RuleIdToSeverity = map[string]string{
	rule_id.CompromisedKey: problemTypes.SeverityHigh,
}
