package dkim

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/altshiftab/altshift_domain_security/pkg/compromised_key"
	"github.com/altshiftab/altshift_domain_security/pkg/dkim/rule_id"
)

// The public halves of rsa1024/ssl/le32/1-rnd.key and rsa2048/ssl/le64/31337-nornd-old.key in
// https://github.com/badkeys/debianopenssl.
const (
	debianKey1024 = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCyxuehg/eg5At6HoGkD2S+GLQD6J0FahACHaT+9qJh2eHp3eVkwO0TK7dL9PIP+jBkG6us7w3CbYbnqtMskWO+9CYFhAC1kRa2KcbdhjfnfgxfhPFnwDUNl4R4V827/bTN3TW6DGbW68ws+LCK/WVqokg6UiGHo0lvXbUruFVyTQIDAQAB"
	debianKey2048 = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA263P/LZQkgtO8qHR9v74+z6Hgyzt4Beax27XZRFbgrNkpnnETpAbL2uIf6fiLGtchhNo+EM6MItCN6U5JATNTNoO224AuZ8yaWZMBfCs7eSL8VDEhYyWvaSXXyI2SUIjW8PxddtXhagaog0zYQK6Rj58ENvi4SzDFe7F/2j443LJcbJeP6hmv35S6CH8pKdmNl3C9qHQtzvZ4soRGSIcclwG6IPby9t/vJc//G4/Hh23mH5y4JM6wyVEL7iNqiyxUqc+Ktc/InU/3YsKbQHj1dZEu3LKIQJk+8RnMK5LkAjNUQRiVOF6BpKIZhM1HWfi7frMrPo6FhBo0Tty7NyZIwIDAQAB"
)

// keys are encodings of one freshly generated key of each kind. No private key is kept in the
// source: a scanner that found one there would be right to complain.
type keys struct {
	publicRsa        string
	publicRsaBare    string
	publicEd25519    string
	privatePkcs1     string
	privatePkcs8     string
	privateEd25519   string
	privateEc        string
	privatePkcs1Pem  string
	privatePkcs1Weak string
	// privateEd25519Raw is the seed and the public key, with no structure around them.
	privateEd25519Raw string
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}

	return value
}

// twice encodes the text in base64.
func twice(text string) string {
	return base64.StdEncoding.EncodeToString([]byte(text))
}

// hexOf turns base64 into hexadecimal.
func hexOf(encoded string) string {
	return hex.EncodeToString(must(base64.StdEncoding.DecodeString(encoded)))
}

func newKeys(t *testing.T) *keys {
	t.Helper()

	encode := base64.StdEncoding.EncodeToString

	rsaKey := must(rsa.GenerateKey(rand.Reader, 2048))
	ecKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	ed25519Public, ed25519Private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 generate key: %v", err)
	}

	pkcs1 := x509.MarshalPKCS1PrivateKey(rsaKey)

	return &keys{
		publicRsa:         encode(must(x509.MarshalPKIXPublicKey(&rsaKey.PublicKey))),
		publicRsaBare:     encode(x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey)),
		publicEd25519:     encode(ed25519Public),
		privatePkcs1:      encode(pkcs1),
		privatePkcs8:      encode(must(x509.MarshalPKCS8PrivateKey(rsaKey))),
		privateEd25519:    encode(must(x509.MarshalPKCS8PrivateKey(ed25519Private))),
		privateEc:         encode(must(x509.MarshalECPrivateKey(ecKey))),
		privatePkcs1Pem:   strings.ReplaceAll(string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: pkcs1})), "\n", ""),
		privateEd25519Raw: encode(ed25519Private),
		// The header of a key of so few bits that its length fits in one byte.
		privatePkcs1Weak: encode([]byte{0x30, 0x40, 0x02, 0x01, 0x00, 0x02, 0x11, 0x00, 0xc5}),
	}
}

func ids(record []string) []string {
	slices.Sort(record)
	return record
}

type listed struct{}

func (listed) Lookup([sha256.Size]byte) (string, bool) { return "a list of everything", true }

func TestAnalyzeAnswers(t *testing.T) {
	t.Parallel()

	keys := newKeys(t)

	testCases := []struct {
		name       string
		answers    []string
		blocklists []compromised_key.Blocklist
		// expected holds the rule ids of each record that is to be returned.
		expected [][]string
	}{
		{name: "no answers"},
		{name: "a sound key", answers: []string{"v=DKIM1; k=rsa; p=" + keys.publicRsa}, expected: [][]string{{}}},
		{
			name:     "a sound key as RFC 6376 has it encoded",
			answers:  []string{"v=DKIM1; k=rsa; p=" + keys.publicRsaBare},
			expected: [][]string{{}},
		},
		{
			name:     "a sound ed25519 key",
			answers:  []string{"v=DKIM1; k=ed25519; p=" + keys.publicEd25519},
			expected: [][]string{{}},
		},
		{
			name:     "a note that mentions a private key",
			answers:  []string{"v=DKIM1; k=rsa; n=PRIVATE KEY kept offline; p=" + keys.publicRsa},
			expected: [][]string{{}},
		},
		{name: "a revoked key", answers: []string{"v=DKIM1; p="}, expected: [][]string{{}}},
		{
			name:     "a weak Debian key",
			answers:  []string{"v=DKIM1; k=rsa; p=" + debianKey2048},
			expected: [][]string{{rule_id.CompromisedKey}},
		},
		{
			name:     "a weak and short Debian key, with no version",
			answers:  []string{"k=rsa; t=y; p=" + debianKey1024},
			expected: [][]string{{rule_id.CompromisedKey, rule_id.ShortRsaKeyLength, rule_id.TestingDkimFlag}},
		},
		{
			name:       "a key on a blocklist that was given",
			answers:    []string{"v=DKIM1; k=ed25519; p=" + keys.publicEd25519},
			blocklists: []compromised_key.Blocklist{listed{}},
			expected:   [][]string{{rule_id.CompromisedKey}},
		},
		{
			name:     "a public key cut short",
			answers:  []string{"v=DKIM1; k=rsa; p=" + keys.publicRsa[:200]},
			expected: [][]string{{rule_id.SyntaxError}},
		},
		{
			name:     "escaped separators",
			answers:  []string{`v=DKIM1\; k=rsa\; p=` + keys.publicRsa},
			expected: [][]string{{rule_id.SyntaxError}},
		},
		{name: "no key", answers: []string{"v=DKIM1; k=rsa"}, expected: [][]string{{rule_id.SyntaxError}}},
		{
			name: "what a wildcard record answers with",
			answers: []string{
				"v=spf1 -all",
				"v=DMARC1; p=reject",
				"example-site-verification=abc",
				"unrelated",
			},
		},
		{
			name:     "a record beside unrelated ones",
			answers:  []string{"v=spf1 -all", "v=DKIM1; k=rsa; p=" + keys.publicRsa},
			expected: [][]string{{}},
		},
		{
			name:     "several records, each judged",
			answers:  []string{"v=DKIM1; k=rsa; p=" + keys.publicRsa, "v=DKIM1; k=rsa; p=" + debianKey2048},
			expected: [][]string{{rule_id.MultipleRecords}, {rule_id.CompromisedKey}},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			records, err := AnalyzeAnswers("example.com", "selector1", testCase.answers, testCase.blocklists...)
			if err != nil {
				t.Fatalf("AnalyzeAnswers() = %v, want nil", err)
			}
			if len(records) != len(testCase.expected) {
				t.Fatalf("len(records) = %d, want %d", len(records), len(testCase.expected))
			}

			for i, record := range records {
				var got []string
				for _, problem := range record.Problems {
					got = append(got, problem.Id)
				}
				if !slices.Equal(ids(got), ids(testCase.expected[i])) {
					t.Errorf("records[%d] problems = %v, want %v", i, got, testCase.expected[i])
				}

				if record.Record.Domain != "example.com" || record.Record.Selector != "selector1" {
					t.Errorf("records[%d] is of %q at %q", i, record.Record.Domain, record.Record.Selector)
				}
			}
		})
	}
}

// A private key has to be recognised, and must not be passed on by the report that says so.
func TestAnalyzeAnswers_PrivateKey(t *testing.T) {
	t.Parallel()

	keys := newKeys(t)

	testCases := []struct {
		name   string
		answer string
	}{
		{name: "PKCS #1", answer: "v=DKIM1; k=rsa; p=" + keys.privatePkcs1},
		{name: "PKCS #1, cut short", answer: "v=DKIM1; k=rsa; p=" + keys.privatePkcs1[:255]},
		{name: "PKCS #1, of a tiny key", answer: "v=DKIM1; k=rsa; p=" + keys.privatePkcs1Weak},
		{name: "PKCS #1, as PEM", answer: "v=DKIM1; k=rsa; p=" + keys.privatePkcs1Pem},
		{name: "PKCS #8", answer: "v=DKIM1; k=rsa; p=" + keys.privatePkcs8},
		{name: "PKCS #8, of an ed25519 key", answer: "v=DKIM1; k=ed25519; p=" + keys.privateEd25519},
		{name: "SEC 1", answer: "v=DKIM1; p=" + keys.privateEc},
		{name: "with whitespace in it", answer: "v=DKIM1; p=" + keys.privatePkcs1[:64] + " " + keys.privatePkcs1[64:]},
		{name: "with escaped separators", answer: `v=DKIM1\; k=rsa\; p=` + keys.privatePkcs1 + `\;`},
		{name: "without separators", answer: "v=DKIM1 k=rsa p=" + keys.privatePkcs8},
		{name: "with the wrong separators", answer: "v:DKIM1, k:rsa, p:" + keys.privatePkcs8},
		{name: "without any punctuation", answer: "v=DKIM1; p " + keys.privatePkcs8},
		{name: "in single quotes", answer: "v=DKIM1; k=rsa; p='" + keys.privatePkcs1 + "'"},
		{name: "in parentheses", answer: "v=DKIM1; k=rsa; p=(" + keys.privatePkcs8 + ")"},
		{name: "without a tag", answer: "v=DKIM1; k=rsa; " + keys.privatePkcs8},
		{name: "in a second p=", answer: "v=DKIM1; p=; p=" + keys.privatePkcs1},
		{name: "in a repeated p=", answer: "v=DKIM1; k=rsa; p=p=" + keys.privatePkcs8},
		{name: "after the public key", answer: "v=DKIM1; k=rsa; p=" + keys.publicRsa + "; " + keys.privatePkcs8},
		{name: "in the notes of a sound record", answer: "v=DKIM1; k=rsa; n=" + keys.privatePkcs1 + "; p=" + keys.publicRsa},
		{name: "as PEM and nothing else", answer: keys.privatePkcs1Pem},
		{name: "beside a quoted version", answer: `v="DKIM1"; k="rsa"; p=` + keys.privatePkcs1},
		{name: "OpenSSH", answer: "v=DKIM1; p=" + base64.StdEncoding.EncodeToString([]byte("openssh-key-v1\x00rest"))},
		{name: "encrypted, as PEM", answer: "v=DKIM1; p=-----BEGIN ENCRYPTED PRIVATE KEY-----Zm9v"},
		{name: "a PEM file encoded once more", answer: "v=DKIM1; k=rsa; p=" + twice(keys.privatePkcs1Pem)},
		{name: "a PEM file encoded once more, with no version", answer: "k=rsa; p=" + twice(keys.privatePkcs1Pem)},
		{name: "in hexadecimal", answer: "v=DKIM1; k=rsa; p=" + hexOf(keys.privatePkcs1)},
		{name: "in hexadecimal, of a tiny key", answer: "v=DKIM1; k=rsa; p=" + strings.ToUpper(hexOf(keys.privatePkcs1Weak))},
		{name: "ed25519 without a structure", answer: "v=DKIM1; k=ed25519; p=" + keys.privateEd25519Raw},
		{name: "armored by PGP", answer: "v=DKIM1; p=-----BEGIN PGP " + "PRIVATE KEY BLOCK-----lQOYBGVr"},
		{name: "armored with a dash too few", answer: "v=DKIM1; p=----BEGIN ENCRYPTED PRIVATE KEY----Zm9vYmFy"},
		{name: "with an unknown key type", answer: "v=DKIM1; k=exotic; p=" + keys.privatePkcs1},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			records, err := AnalyzeAnswers("example.com", "selector1", []string{testCase.answer, testCase.answer})
			if err != nil {
				t.Fatalf("AnalyzeAnswers() = %v, want nil", err)
			}
			if len(records) != 2 {
				t.Fatalf("len(records) = %d, want 2", len(records))
			}

			for i, record := range records {
				if len(record.Problems) == 0 || record.Problems[0].Id != rule_id.PrivateKeyPublished {
					t.Errorf("records[%d] was not reported as publishing a private key", i)
				}
			}

			data, err := json.Marshal(records)
			if err != nil {
				t.Fatalf("json marshal: %v", err)
			}
			for _, record := range records {
				if record.Record.Raw != "" || record.Record.PublicKeyData != "" || record.Record.Notes != "" {
					t.Errorf("the record was passed on: %s", data)
				}
			}
			if strings.Contains(string(data), testCase.answer[len(testCase.answer)-12:]) {
				t.Errorf("the report holds the key: %s", data)
			}
		})
	}
}

// Not every encoding of a private key is recognised, nor can be, so what cannot be read is not repeated.
func TestAnalyzeAnswers_UnreadableRecordIsNotQuoted(t *testing.T) {
	t.Parallel()

	keys := newKeys(t)
	reversed := []byte(keys.privatePkcs8)
	slices.Reverse(reversed)
	secret := strings.ReplaceAll(string(reversed), "=", "")

	testCases := []struct {
		name   string
		answer string
		// expected is what is still quoted, so that a reader can tell what is wrong.
		expected string
	}{
		{name: "in p=", answer: "v=DKIM1; k=exotic; h=?; p=" + secret, expected: "v=DKIM1; k=exotic; h=?; p=["},
		{name: "without a tag", answer: "v=DKIM1; " + secret + "; p=?", expected: "v=DKIM1;["},
		{name: "without separators", answer: "v=DKIM1 k=rsa p=" + secret, expected: "v=["},
		{name: "in a tag there is not", answer: "v=DKIM1; " + secret[:40] + "=" + secret + "; p=?", expected: "v=DKIM1;["},
		{name: "in the notes", answer: "v=DKIM1; p=?; n=" + secret, expected: "v=DKIM1; p=?; n=["},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			records, err := AnalyzeAnswers("example.com", "selector1", []string{testCase.answer})
			if err != nil {
				t.Fatalf("AnalyzeAnswers() = %v, want nil", err)
			}
			if len(records) != 1 || len(records[0].Problems) != 1 || records[0].Problems[0].Id != rule_id.SyntaxError {
				t.Fatalf("AnalyzeAnswers() = %+v, want one record with a syntax error", records)
			}

			if raw := records[0].Record.Raw; !strings.HasPrefix(raw, testCase.expected) {
				t.Errorf("raw = %q, want it to begin with %q", raw, testCase.expected)
			}

			data, err := json.Marshal(records)
			if err != nil {
				t.Fatalf("json marshal: %v", err)
			}
			for start := 0; start+16 <= len(secret); start += 16 {
				if strings.Contains(string(data), secret[start:start+16]) {
					t.Fatalf("the report repeats what it could not read: %s", data)
				}
			}
		})
	}
}

func TestIsDkimRecord(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		answer   string
		expected bool
	}{
		{name: "a version", answer: "v=DKIM1", expected: true},
		{name: "a version in the wrong case and place", answer: "k=rsa; V = dkim1; p=", expected: true},
		{name: "quoted", answer: `"v=DKIM1; p="`, expected: true},
		{name: "a quoted version", answer: `v="DKIM1"; k="rsa"; p=`, expected: true},
		{name: "a quoted version of another record", answer: `v="DMARC1"; p=none`},
		{name: "no version but a key", answer: "k=rsa; p=", expected: true},
		{name: "a DMARC policy", answer: "v=DMARC1; p=none"},
		{name: "SPF", answer: "v=spf1 ip4:192.0.2.0/24 -all"},
		{name: "text", answer: "hello"},
		{name: "empty"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := isDkimRecord(testCase.answer); got != testCase.expected {
				t.Errorf("isDkimRecord(%q) = %v, want %v", testCase.answer, got, testCase.expected)
			}
		})
	}
}

func TestBeginsPrivateKey(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		data     []byte
		expected bool
	}{
		{name: "empty"},
		{name: "a tag alone", data: []byte{0x30}},
		{name: "a length cut short", data: []byte{0x30, 0x82, 0x04}},
		{name: "a length that claims 127 bytes", data: []byte{0x30, 0xff, 0x02, 0x01, 0x00, 0x02}},
		{name: "a version alone", data: []byte{0x30, 0x03, 0x02, 0x01, 0x00}},
		{name: "a version no private key has", data: []byte{0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x03}},
		{name: "an RSAPublicKey", data: []byte{0x30, 0x07, 0x02, 0x02, 0x01, 0x01, 0x02, 0x01, 0x03}},
		{name: "a SubjectPublicKeyInfo", data: []byte{0x30, 0x0d, 0x30, 0x0b, 0x06, 0x09}},
		{name: "an RSAPrivateKey", data: []byte{0x30, 0x82, 0x04, 0xa4, 0x02, 0x01, 0x00, 0x02}, expected: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := beginsPrivateKey(testCase.data); got != testCase.expected {
				t.Errorf("beginsPrivateKey(%x) = %v, want %v", testCase.data, got, testCase.expected)
			}
		})
	}
}

// The whole record is searched for the start of a private key, public key included, so a sound key
// must not come to look like one by chance.
func TestPublishesPrivateKey_PublicKeys(t *testing.T) {
	t.Parallel()

	for _, bits := range []int{1024, 2048, 3072} {
		for range 10 {
			// The modulus is all that differs between public keys, and need not be a product of
			// primes to be encoded as one.
			modulus := make([]byte, bits/8)
			_, _ = rand.Read(modulus)
			modulus[0] |= 0x80

			key := &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: 65537}
			for _, der := range [][]byte{must(x509.MarshalPKIXPublicKey(key)), x509.MarshalPKCS1PublicKey(key)} {
				answer := "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
				if publishesPrivateKey(answer) {
					t.Errorf("publishesPrivateKey(%q) = true, want false", answer)
				}
			}
		}
	}
}
