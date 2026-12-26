// Package dnssec judges the keys a zone is signed with.
package dnssec

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math/big"

	"github.com/altshiftab/altshift_domain_security/pkg/compromised_key"
	"github.com/altshiftab/altshift_domain_security/pkg/dnssec/rule_id"
	"github.com/altshiftab/altshift_domain_security/pkg/dnssec/rule_id_mappings"
	problemTypes "github.com/altshiftab/altshift_domain_security/types/problem"
	"github.com/miekg/dns"
)

// dnssecProtocol is what RFC 4034 section 2.1.2 has the protocol field of a DNSKEY be, for the key to
// count as one.
const dnssecProtocol = 3

func MakeRuleIdProblem(ruleId string) *problemTypes.Problem {
	return &problemTypes.Problem{
		Id:          ruleId,
		Title:       rule_id_mappings.RuleIdToTitle[ruleId],
		Description: rule_id_mappings.RuleIdToDescription[ruleId],
		Severity:    rule_id_mappings.RuleIdToSeverity[ruleId],
	}
}

// Analyze judges the keys in a zone's DNSKEY records. Each is looked up among Debian's weak OpenSSL
// keys, and then in whichever other blocklists are given.
//
// A key no resolver would validate the zone's records with is left out: one that is revoked, that is
// not a zone key, or that is not of the one protocol there is.
func Analyze(records []*dns.DNSKEY, blocklists ...compromised_key.Blocklist) []*problemTypes.Problem {
	var problems []*problemTypes.Problem

	blocklists = append([]compromised_key.Blocklist{compromised_key.DebianOpenssl}, blocklists...)

	for _, record := range records {
		if record == nil || record.Protocol != dnssecProtocol || record.Flags&dns.ZONE == 0 || record.Flags&dns.REVOKE != 0 {
			continue
		}

		source, found := compromised_key.Find(publicKey(record), blocklists...)
		if !found {
			continue
		}

		problem := MakeRuleIdProblem(rule_id.CompromisedKey)
		problem.Details = fmt.Sprintf("Key tag: %d. Known from: %s.", record.KeyTag(), source)
		problems = append(problems, problem)
	}

	return problems
}

// publicKey reads the key out of a DNSKEY record, or returns nil for one that is malformed or of an
// algorithm the blocklists hold no keys for.
//
// An RSA key is returned without its public exponent. It is not part of what identifies the key, and
// DNSSEC allows one that is longer than crypto/rsa can hold.
func publicKey(record *dns.DNSKEY) any {
	data, err := base64.StdEncoding.DecodeString(record.PublicKey)
	if err != nil {
		return nil
	}

	switch record.Algorithm {
	case dns.RSAMD5, dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512:
		modulus := rsaModulus(data)
		if len(modulus) == 0 {
			return nil
		}

		return &rsa.PublicKey{N: new(big.Int).SetBytes(modulus)}
	case dns.ECDSAP256SHA256:
		return ecdsaPublicKey(elliptic.P256(), data)
	case dns.ECDSAP384SHA384:
		return ecdsaPublicKey(elliptic.P384(), data)
	case dns.ED25519:
		return ed25519.PublicKey(data)
	default:
		return nil
	}
}

// rsaModulus reads the modulus of an RSA key as RFC 3110 has it: the length of the exponent, in one
// byte, or in the two that follow a zero, then the exponent, and the modulus in what remains. It returns
// nothing for a key without an exponent or whose modulus is zero.
func rsaModulus(data []byte) []byte {
	if len(data) == 0 {
		return nil
	}

	exponentLength := int(data[0])
	data = data[1:]

	if exponentLength == 0 {
		if len(data) < 2 {
			return nil
		}

		exponentLength = int(data[0])<<8 | int(data[1])
		data = data[2:]
	}

	if exponentLength == 0 || len(data) < exponentLength {
		return nil
	}

	return bytes.TrimLeft(data[exponentLength:], "\x00")
}

// ecdsaPublicKey reads the two coordinates of a point, one after the other, as RFC 6605 has them. It
// returns an untyped nil when they are not a point on the curve.
func ecdsaPublicKey(curve elliptic.Curve, data []byte) any {
	const uncompressed = 4

	key, err := ecdsa.ParseUncompressedPublicKey(curve, append([]byte{uncompressed}, data...))
	if err != nil {
		return nil
	}

	return key
}
