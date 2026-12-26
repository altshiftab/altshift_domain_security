package dkim

import (
	"encoding/base64"
	"strings"
)

// rawTag finds a tag's value in a record without requiring that the record be valid, which the
// records asked about here often are not. It reports the first of the tag when there are several.
func rawTag(answer string, name string) (string, bool) {
	for _, tag := range strings.Split(answer, ";") {
		tagName, value, ok := strings.Cut(tag, "=")
		if ok && strings.EqualFold(strings.Trim(tagName, " \t\r\n\"\\"), name) {
			return strings.TrimSpace(value), true
		}
	}

	return "", false
}

// isDkimRecord reports whether a TXT record is meant to be a DKIM key record. The version is
// optional, so in its absence it is the key data that tells; where there is a version, it has to be
// DKIM's, since a DMARC policy is written p= too.
func isDkimRecord(answer string) bool {
	if version, ok := rawTag(answer, "v"); ok {
		return strings.HasPrefix(strings.ToUpper(version), "DKIM")
	}

	_, ok := rawTag(answer, "p")

	return ok
}

// publishesPrivateKey reports whether the record holds a private key, or the start of one, in place
// of its public key.
//
// Only how the data begins is looked at, rather than having it parsed as a key: one cut short, or
// too weak for crypto/x509 to accept, has been published all the same.
func publishesPrivateKey(answer string) bool {
	if strings.Contains(answer, "PRIVATE KEY") {
		return true
	}

	value, ok := rawTag(answer, "p")
	if !ok {
		return false
	}

	return beginsPrivateKey(decodeBase64Prefix(value))
}

// decodeBase64Prefix decodes as much of the value as is base64, ignoring whitespace and the quotes
// and backslashes that botched escaping leaves in records.
func decodeBase64Prefix(value string) []byte {
	value = strings.Map(
		func(r rune) rune {
			if strings.ContainsRune(" \t\r\n\"\\", r) {
				return -1
			}

			return r
		},
		value,
	)

	if end := strings.IndexFunc(value, func(r rune) bool { return !isBase64(r) }); end != -1 {
		value = value[:end]
	}

	// A lone character past a whole group encodes nothing, and would fail the rest.
	if len(value)%4 == 1 {
		value = value[:len(value)-1]
	}

	data, err := base64.RawStdEncoding.DecodeString(value)
	if err != nil {
		return nil
	}

	return data
}

func isBase64(r rune) bool {
	return r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '+' || r == '/'
}

// The DER tags a private key begins with.
const (
	derInteger     = 0x02
	derOctetString = 0x04
	derSequence    = 0x30
)

// beginsPrivateKey reports whether the data begins as a private key does: PKCS #1's RSAPrivateKey,
// PKCS #8's PrivateKeyInfo and SEC 1's ECPrivateKey are all a SEQUENCE that opens with a version
// of 0 or 1. No public key does. A SubjectPublicKeyInfo opens with a SEQUENCE, and an RSAPublicKey
// with its modulus, an INTEGER that is never one byte long.
func beginsPrivateKey(data []byte) bool {
	content, ok := derSequenceContent(data)
	if !ok || len(content) < 4 {
		return false
	}

	if content[0] != derInteger || content[1] != 1 || content[2] > 1 {
		return false
	}

	switch content[3] {
	case derInteger, derOctetString, derSequence:
		return true
	default:
		return false
	}
}

// derSequenceContent strips the header of a DER SEQUENCE. The length it declares is not held against
// the data, which may have been cut short.
func derSequenceContent(data []byte) ([]byte, bool) {
	if len(data) < 2 || data[0] != derSequence {
		return nil, false
	}

	// A length above 127 is given in the bytes that follow, and this byte says how many.
	headerLength := 2
	if data[1]&0x80 != 0 {
		headerLength += int(data[1] & 0x7f)
	}
	if len(data) < headerLength {
		return nil, false
	}

	return data[headerLength:], true
}
