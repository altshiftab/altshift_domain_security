package dkim

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"regexp"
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

// privateKeyArmor is what the opening or closing line of an armored private key holds, whichever the
// type of the key, and PGP's included, as ignoredCharacters leaves it. A note that merely mentions a
// private key lacks the dashes.
var privateKeyArmor = regexp.MustCompile(`\+(BEGIN|END)[A-Z0-9]*PRIVATEKEY|PRIVATEKEY(BLOCK)?\+`)

// hexPrivateKey is how hexadecimal has the start of what beginsPrivateKey recognises.
var hexPrivateKey = regexp.MustCompile(`(?i)30(8[1-4]([0-9a-f]{2}){1,4}|[0-7][0-9a-f])02010[01](02|04|30)`)

const (
	// opensshPrivateKey is how base64 has the magic an OpenSSH private key begins with,
	// "openssh-key-v1".
	opensshPrivateKey = "b3BlbnNzaC1rZXktdjE"
	// encodedArmor is how base64 has "-----BEGIN ", with which a whole PEM file encoded once more
	// begins.
	encodedArmor = "LS0tLS1CRUdJTi"
)

// privateKeyHeaderSize is how many base64 characters hold everything beginsPrivateKey looks at, for
// a key of any size that fits in a record.
const privateKeyHeaderSize = 12

// publishesPrivateKey reports whether the record holds a private key, or the start of one, anywhere
// in it.
//
// The record is not taken apart into tags to find out, as one with a private key in it is seldom
// otherwise in order. Nor is the data parsed as a key: one cut short, or too weak for crypto/x509 to accept, has
// been published all the same.
func publishesPrivateKey(answer string) bool {
	text := ignoredCharacters.Replace(answer)

	if privateKeyArmor.MatchString(text) || strings.Contains(text, opensshPrivateKey) {
		return true
	}

	if hexPrivateKey.MatchString(strings.ReplaceAll(text, ":", "")) {
		return true
	}

	if i := strings.Index(text, encodedArmor); i != -1 {
		if armored := decodeBase64Prefix(text[i:]); privateKeyArmor.MatchString(ignoredCharacters.Replace(string(armored))) {
			return true
		}
	}

	if key, ok := rawTag(answer, "p"); ok && isEd25519PrivateKey(decodeBase64Prefix(ignoredCharacters.Replace(key))) {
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

// isEd25519PrivateKey reports whether the data is an Ed25519 private key as libraries hand it out: the
// seed, followed by the public key made from it. The seed alone cannot be told from a public key.
func isEd25519PrivateKey(data []byte) bool {
	return len(data) == ed25519.PrivateKeySize &&
		bytes.Equal(ed25519.NewKeyFromSeed(data[:ed25519.SeedSize]), data)
}

// longestQuotedValue is how much of a tag may be quoted from a record that could not be read. It is
// more than any tag but the key and the notes has a use for, and less than any key.
const longestQuotedValue = 32

// withholdLongValues returns the record with each tag that is long enough to hold a key cut down to
// its name and its length. No list of what a private key can look like is complete, so what cannot be
// read is not repeated, whatever it seems to be.
func withholdLongValues(answer string) string {
	tags := strings.Split(answer, ";")

	for i, tag := range tags {
		if len(tag) <= longestQuotedValue {
			continue
		}

		name, value, ok := strings.Cut(tag, "=")
		if !ok || len(name) > longestQuotedValue/2 {
			tags[i] = fmt.Sprintf("[%d characters withheld]", len(tag))

			continue
		}

		tags[i] = fmt.Sprintf("%s=[%d characters withheld]", name, len(value))
	}

	return strings.Join(tags, ";")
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
