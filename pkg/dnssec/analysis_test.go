package dnssec

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/altshiftab/altshift_domain_security/pkg/compromised_key"
	"github.com/altshiftab/altshift_domain_security/pkg/dnssec/rule_id"
	"github.com/miekg/dns"
)

// debianPublicKey is the public half of rsa1024/ssl/le32/1-rnd.key in
// https://github.com/badkeys/debianopenssl.
const debianPublicKey = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCyxuehg/eg5At6HoGkD2S+GLQD6J0FahACHaT+9qJh2eHp3eVkwO0TK7dL9PIP+jBkG6us7w3CbYbnqtMskWO+9CYFhAC1kRa2KcbdhjfnfgxfhPFnwDUNl4R4V827/bTN3TW6DGbW68ws+LCK/WVqokg6UiGHo0lvXbUruFVyTQIDAQAB"

// The example keys of RFC 6605 and RFC 8080, both of which print the private keys too.
const (
	rfc6605P256 = "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA=="
	rfc6605P384 = "xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40"
	rfc8080     = "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4="
)

const zoneFlags = dns.ZONE | dns.SEP

func debianModulus(t *testing.T) []byte {
	t.Helper()

	data, err := base64.StdEncoding.DecodeString(debianPublicKey)
	if err != nil {
		t.Fatalf("base64 decode string: %v", err)
	}
	key, err := x509.ParsePKIXPublicKey(data)
	if err != nil {
		t.Fatalf("x509 parse pkix public key: %v", err)
	}
	rsaKey, ok := key.(*rsa.PublicKey)
	if !ok || rsaKey == nil {
		t.Fatalf("key type = %T, want *rsa.PublicKey", key)
	}

	return rsaKey.N.Bytes()
}

// rsaKeyData encodes an RSA key as RFC 3110 has it, given the length of the exponent as it goes there.
func rsaKeyData(exponentLength []byte, exponent []byte, modulus []byte) string {
	return base64.StdEncoding.EncodeToString(slices.Concat(exponentLength, exponent, modulus))
}

// everyKey is a blocklist of every key there is, so what it does not report was never looked up.
type everyKey struct{}

func (everyKey) Lookup([sha256.Size]byte) (string, bool) {
	return "a test list", true
}

// hashList is a blocklist of the hashes it holds.
type hashList [][sha256.Size]byte

func (l hashList) Lookup(keyHash [sha256.Size]byte) (string, bool) {
	return "a test list", slices.Contains(l, keyHash)
}

func TestAnalyze(t *testing.T) {
	t.Parallel()

	modulus := debianModulus(t)
	exponent := []byte{1, 0, 1}
	debian := rsaKeyData([]byte{3}, exponent, modulus)

	// The number each key is known by: x for ECDSA, and the whole key for Ed25519.
	identify := func(encoded string, size int) [sha256.Size]byte {
		data, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatalf("base64 decode string: %v", err)
		}

		return sha256.Sum256(new(big.Int).SetBytes(data[:size]).Bytes())
	}
	known := hashList{identify(rfc6605P256, 32), identify(rfc6605P384, 48), identify(rfc8080, 32)}

	key := func(flags uint16, algorithm uint8, publicKey string) *dns.DNSKEY {
		return &dns.DNSKEY{Flags: flags, Protocol: 3, Algorithm: algorithm, PublicKey: publicKey}
	}

	testCases := []struct {
		name       string
		records    []*dns.DNSKEY
		blocklists []compromised_key.Blocklist
		// expected is the source each problem names, in order.
		expected []string
	}{
		{name: "an unsigned zone"},
		{name: "a nil record", records: []*dns.DNSKEY{nil}},
		{
			name:     "a debian key",
			records:  []*dns.DNSKEY{key(zoneFlags, dns.RSASHA256, debian)},
			expected: []string{"CVE-2008-0166"},
		},
		{
			name:     "a debian key that signs the zone and not its keys",
			records:  []*dns.DNSKEY{key(dns.ZONE, dns.RSASHA1NSEC3SHA1, debian)},
			expected: []string{"CVE-2008-0166"},
		},
		{
			name:     "an exponent of more bytes than one can count",
			records:  []*dns.DNSKEY{key(zoneFlags, dns.RSASHA256, rsaKeyData([]byte{0, 1, 0}, slices.Repeat([]byte{1}, 256), modulus))},
			expected: []string{"CVE-2008-0166"},
		},
		{name: "a revoked key", records: []*dns.DNSKEY{key(zoneFlags|dns.REVOKE, dns.RSASHA256, debian)}},
		{name: "not a zone key", records: []*dns.DNSKEY{key(dns.SEP, dns.RSASHA256, debian)}},
		{
			name:    "a key of another protocol",
			records: []*dns.DNSKEY{{Flags: zoneFlags, Protocol: 0, Algorithm: dns.RSASHA256, PublicKey: debian}},
		},
		{name: "an algorithm that is not rsa", records: []*dns.DNSKEY{key(zoneFlags, dns.ED448, debian)}},
		{
			name: "every compromised key is reported",
			records: []*dns.DNSKEY{
				key(zoneFlags, dns.ECDSAP256SHA256, rfc6605P256),
				key(zoneFlags, dns.ECDSAP384SHA384, rfc6605P384),
				key(zoneFlags, dns.ED25519, rfc8080),
				key(zoneFlags, dns.RSASHA256, debian),
			},
			blocklists: []compromised_key.Blocklist{known},
			expected:   []string{"a test list", "a test list", "a test list", "CVE-2008-0166"},
		},
		{
			name: "keys that are on no list",
			records: []*dns.DNSKEY{
				key(zoneFlags, dns.ECDSAP256SHA256, rfc6605P256),
				key(zoneFlags, dns.ED25519, rfc8080),
				key(zoneFlags, dns.RSASHA256, rsaKeyData([]byte{3}, exponent, slices.Repeat([]byte{0xab}, 128))),
			},
		},
		{
			name: "malformed keys",
			records: []*dns.DNSKEY{
				key(zoneFlags, dns.RSASHA256, ""),
				key(zoneFlags, dns.RSASHA256, "not base64!"),
				key(zoneFlags, dns.RSASHA256, base64.StdEncoding.EncodeToString([]byte{0})),
				key(zoneFlags, dns.RSASHA256, base64.StdEncoding.EncodeToString([]byte{0, 1})),
				key(zoneFlags, dns.RSASHA256, base64.StdEncoding.EncodeToString([]byte{3, 1, 0})),
				key(zoneFlags, dns.RSASHA256, base64.StdEncoding.EncodeToString([]byte{3, 1, 0, 1})),
				key(zoneFlags, dns.RSASHA256, base64.StdEncoding.EncodeToString([]byte{0, 0, 0, 0xab, 0xcd})),
				key(zoneFlags, dns.RSASHA256, base64.StdEncoding.EncodeToString([]byte{1, 3, 0, 0, 0})),
				key(zoneFlags, dns.ECDSAP256SHA256, ""),
				key(zoneFlags, dns.ECDSAP256SHA256, rfc8080),
				key(zoneFlags, dns.ECDSAP256SHA256, base64.StdEncoding.EncodeToString(slices.Repeat([]byte{1}, 64))),
				key(zoneFlags, dns.ED25519, rfc6605P256),
			},
			blocklists: []compromised_key.Blocklist{everyKey{}},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			problems := Analyze(testCase.records, testCase.blocklists...)
			if len(problems) != len(testCase.expected) {
				t.Fatalf("Analyze() = %d problems, want %d", len(problems), len(testCase.expected))
			}

			for i, problem := range problems {
				if problem == nil {
					t.Fatalf("problem %d is nil", i)
				}
				if problem.Id != rule_id.CompromisedKey {
					t.Errorf("problem %d: id = %q, want %q", i, problem.Id, rule_id.CompromisedKey)
				}
				if !strings.HasPrefix(problem.Details, "Key tag: ") || !strings.Contains(problem.Details, testCase.expected[i]) {
					t.Errorf("problem %d: details = %q, want a key tag and %q", i, problem.Details, testCase.expected[i])
				}
			}
		})
	}
}
