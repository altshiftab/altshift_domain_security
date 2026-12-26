package dkim

import (
	"encoding/base64"
	"strings"
)

// tagPadding is what may surround a tag's name or value: whitespace, and the quotes and backslashes
// of botched escaping.
const tagPadding = " \t\r\n\"'\\"

// rawTag finds a tag's value in a record without requiring that the record be valid, which the
// records asked about here often are not. It reports the first of the tag when there are several.
func rawTag(answer string, name string) (string, bool) {
	for _, tag := range strings.Split(answer, ";") {
		tagName, value, ok := strings.Cut(tag, "=")
		if ok && strings.EqualFold(strings.Trim(tagName, tagPadding), name) {
			return strings.Trim(value, tagPadding), true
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

// ignoredCharacters are what may be found in the midst of a key in a record: folding whitespace,
// and the quotes and backslashes that botched escaping leaves.
var ignoredCharacters = strings.NewReplacer(
	" ", "", "\t", "", "\r", "", "\n", "", "\"", "", "'", "", "\\", "",
	// The URL-safe alphabet, read as the standard one.
	"-", "+", "_", "/",
)

const (
	// privateKeyArmor ends the opening and closing lines of a private key in PEM, whichever the
	// type of the key, as ignoredCharacters leaves it. A note that merely mentions a private key
	// lacks the dashes.
	privateKeyArmor = "PRIVATEKEY+++++"
	// opensshPrivateKey is how base64 has the magic an OpenSSH private key begins with,
	// "openssh-key-v1".
	opensshPrivateKey = "b3BlbnNzaC1rZXktdjE"
)

// privateKeyHeaderSize is how many base64 characters hold everything beginsPrivateKey looks at, for
// a key of any size that fits in a record.
const privateKeyHeaderSize = 12

// publishesPrivateKey reports whether the record holds a private key, or the start of one, anywhere
// in it.
//
// The record is not taken apart into tags to find out. One with a private key in it is seldom
// otherwise in order, and one that is passed over here is quoted in the report as malformed, key and
// all. Nor is the data parsed as a key: one cut short, or too weak for crypto/x509 to accept, has
// been published all the same.
func publishesPrivateKey(answer string) bool {
	text := ignoredCharacters.Replace(answer)

	if strings.Contains(text, privateKeyArmor) || strings.Contains(text, opensshPrivateKey) {
		return true
	}

	for i := range len(text) {
		// A SEQUENCE's tag makes the first character an M, whatever follows.
		if text[i] == 'M' && beginsPrivateKey(decodeBase64Prefix(text[i:min(i+privateKeyHeaderSize, len(text))])) {
			return true
		}
	}

	return false
}

// decodeBase64Prefix decodes as much of the value, from its start, as is base64.
func decodeBase64Prefix(value string) []byte {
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
