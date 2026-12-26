package compromised_key

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
)

func parseRsa(t *testing.T, encoded string) *rsa.PublicKey {
	t.Helper()

	data, err := base64.StdEncoding.DecodeString(encoded)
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

	return rsaKey
}

// The public halves of keys in https://github.com/badkeys/debianopenssl, which reach the embedded
// list by way of badkeys' own hashes of them: that they are found shows that the two agree.
func TestDebianOpenssl(t *testing.T) {
	t.Parallel()

	generated, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa generate key: %v", err)
	}

	testCases := []struct {
		name     string
		key      *rsa.PublicKey
		expected bool
	}{
		{
			name:     "rsa1024/ssl/le32/1-rnd.key",
			key:      parseRsa(t, "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCyxuehg/eg5At6HoGkD2S+GLQD6J0FahACHaT+9qJh2eHp3eVkwO0TK7dL9PIP+jBkG6us7w3CbYbnqtMskWO+9CYFhAC1kRa2KcbdhjfnfgxfhPFnwDUNl4R4V827/bTN3TW6DGbW68ws+LCK/WVqokg6UiGHo0lvXbUruFVyTQIDAQAB"),
			expected: true,
		},
		{
			name:     "rsa1024/ssh/le64/4242.key",
			key:      parseRsa(t, "MIGdMA0GCSqGSIb3DQEBAQUAA4GLADCBhwKBgQDhBJgq2Ka/v5rbt+M65cSgoMvLm7AFyrCuYaeiknqsTQ5swNrYhZG7ubCoqR6vBxIGBJmRwzSgDraKaenx61+UF8uT0rLEThIcqWzjiMbQieZgMxjUB2ZIaolC0n4Xy/3HU0C9lzu2WZZSALhlEmOvaGkUINiOdWMuI3pD4Y1GvwIBIw=="),
			expected: true,
		},
		{
			name:     "rsa2048/ssl/le64/31337-nornd-old.key",
			key:      parseRsa(t, "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA263P/LZQkgtO8qHR9v74+z6Hgyzt4Beax27XZRFbgrNkpnnETpAbL2uIf6fiLGtchhNo+EM6MItCN6U5JATNTNoO224AuZ8yaWZMBfCs7eSL8VDEhYyWvaSXXyI2SUIjW8PxddtXhagaog0zYQK6Rj58ENvi4SzDFe7F/2j443LJcbJeP6hmv35S6CH8pKdmNl3C9qHQtzvZ4soRGSIcclwG6IPby9t/vJc//G4/Hh23mH5y4JM6wyVEL7iNqiyxUqc+Ktc/InU/3YsKbQHj1dZEu3LKIQJk+8RnMK5LkAjNUQRiVOF6BpKIZhM1HWfi7frMrPo6FhBo0Tty7NyZIwIDAQAB"),
			expected: true,
		},
		{
			name:     "rsa2048/ssh/be32/777.key",
			key:      parseRsa(t, "MIIBIDANBgkqhkiG9w0BAQEFAAOCAQ0AMIIBCAKCAQEAtFeYcMYVi/VuPFya5XLjciDUPrWnqeg2i4sMlW8wa8GxLMEKZQJ17MoBOw97DlWLc5aMdK7uIjy3kjBU/qyUC8qx3isqNfqTup5xuaO/zQxatJ/axHa87qyXHCjvnr1TGdd0VxejMmEzcPFKxaDt2KpuZk7JwViYwNPf/dJHyn2sbJIdmSbEPefySilKgjR7rdWbCGBzobqNd7PMkeJMgeKXlYwrAdHwb6fKQx6+GEu9D/nPzcl6W/UILRIffRnxiF0YSrHBCkpzMLs1t/s6526mwS0T6JbreKpT6ruDRkQ4/AQ0a/uWQkCxuTIygT5ppFu8BkX4p1hG7TZwSD49gwIBIw=="),
			expected: true,
		},
		{
			name: "rsa4096/ssl/le32/5-rnd.key, of a size the list leaves out",
			key:  parseRsa(t, "MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAyJE1VW01bQyz/AlnhZxP5bN44i+rnfXJLW0mWf8DOWErLqk+wmu5FsQj3dzLxO03x+MdvjW2ZMTjxIpVJkquLmD3KWvzwyqFPkA/LIq5xzXfAVTN9XHj6cT5FeIb9NE+rILkVZiEwjbDfrKY1QL2UzOAz4ItX3gWmoQa+WLPlKKSSwgWHM1WCv6ooai00NQM3ouyZl45cIA27wLKs2MnA5RE2Gp5Ufx0N9i4TPtfgn7fnI2f2DHxiqA+ilsfMG3cLARw0rUyIgRuFR+kXgQ8pSmLJ+rXntV1KWR6t+4AYJXMNQxxKLRhJ7Ose0aGlkkH8RWbOXyydPpUIkqBvMtTO7EbKaQc5leYLqa0vyf2do2un1te2WRXXQEk8AcwS9GUV2xLJtmzumzZA2n2/z88PahKFHkId9CFgYF/DMylKpSlhio0WPZ48F6elxwTAXqNJLZkDdxizpgvohVNrPCg9JLM8VSGfX3zOhv4OtZqhZEr85BJ0WNrE/onhLTLe7u0PNUNK2RNKZ9lnimslFrXLgsZ77nYWT7FEtwOiNppx7+XyxNx0z8SHqd2bWllbRqKYI16WcWS8jxA4DKEliIJulpLBUic8Ogfy69Y5vPybF90utcTiIc5sBRlGtQQ7He/iH4GeQHfzwzUNJZ81VqqeaVqJaH8/fM2rZCtOzThVecCAwEAAQ=="),
		},
		{name: "a sound key", key: &generated.PublicKey},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			source, found := Find(testCase.key, DebianOpenssl)
			if found != testCase.expected {
				t.Fatalf("Find() = %q, %v, want found %v", source, found, testCase.expected)
			}
			if found && !strings.Contains(source, "CVE-2008-0166") {
				t.Errorf("source = %q, want it to name the vulnerability", source)
			}

			// The public exponent is not part of what identifies a key.
			if _, found := Find(&rsa.PublicKey{N: testCase.key.N, E: 3}, DebianOpenssl); found != testCase.expected {
				t.Errorf("Find() with exponent 3 = %v, want %v", found, testCase.expected)
			}
		})
	}
}

func TestDebianOpensslHashes(t *testing.T) {
	t.Parallel()

	// Two sizes, three architectures, and 32768 process ids for each of the three ways openssl
	// and the one way ssh-keygen generated keys.
	const expected = 2 * 3 * 32768 * (3 + 1)
	if count := len(debianOpensslHashes) / debianOpensslHashSize; count != expected {
		t.Errorf("the list holds %d keys, want %d", count, expected)
	}

	hashes := slices.Collect(slices.Chunk(debianOpensslHashes, debianOpensslHashSize))
	if !slices.IsSortedFunc(hashes, bytes.Compare) {
		t.Error("the list is not sorted")
	}
}

func TestKeyHash(t *testing.T) {
	t.Parallel()

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa generate key: %v", err)
	}

	ecPoint, err := ecKey.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("ecdsa public key bytes: %v", err)
	}
	ecX := bytes.TrimLeft(ecPoint[1:33], "\x00")

	leadingZero := make(ed25519.PublicKey, ed25519.PublicKeySize)
	for i := 1; i < len(leadingZero); i++ {
		leadingZero[i] = byte(i)
	}

	testCases := []struct {
		name     string
		key      any
		hashed   []byte
		expected bool
	}{
		{name: "rsa", key: &rsa.PublicKey{N: big.NewInt(0x0102), E: 3}, hashed: []byte{1, 2}, expected: true},
		// badkeys reads the key as an integer, which drops the zero.
		{name: "ed25519 with a leading zero", key: leadingZero, hashed: leadingZero[1:], expected: true},
		{name: "a short ed25519 key", key: ed25519.PublicKey{1, 2}},
		// Of the point, badkeys takes x alone.
		{name: "ecdsa", key: &ecKey.PublicKey, hashed: ecX, expected: true},
		{name: "a nil ecdsa key", key: (*ecdsa.PublicKey)(nil)},
		{name: "an ecdsa key without a curve", key: &ecdsa.PublicKey{}},
		{name: "nil"},
		{name: "a nil rsa key", key: (*rsa.PublicKey)(nil)},
		{name: "an rsa key without a modulus", key: &rsa.PublicKey{}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			keyHash, ok := KeyHash(testCase.key)
			if ok != testCase.expected {
				t.Fatalf("KeyHash() ok = %v, want %v", ok, testCase.expected)
			}
			if ok && keyHash != sha256.Sum256(testCase.hashed) {
				t.Errorf("KeyHash() = %x, want the hash of %x", keyHash, testCase.hashed)
			}
		})
	}
}

func TestSearchEntries(t *testing.T) {
	t.Parallel()

	data := []byte("aa1cc2ee3")

	testCases := []struct {
		name     string
		data     []byte
		prefix   string
		expected string
	}{
		{name: "first", data: data, prefix: "aa", expected: "aa1"},
		{name: "middle", data: data, prefix: "cc", expected: "cc2"},
		{name: "last", data: data, prefix: "ee", expected: "ee3"},
		{name: "before the first", data: data, prefix: "AA"},
		{name: "between", data: data, prefix: "bb"},
		{name: "after the last", data: data, prefix: "ff"},
		{name: "no data", prefix: "aa"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := string(searchEntries(testCase.data, 3, []byte(testCase.prefix))); got != testCase.expected {
				t.Errorf("searchEntries() = %q, want %q", got, testCase.expected)
			}
		})
	}
}

// badkeysEntries builds a blocklist holding each key under the collection given for it.
func badkeysEntries(collections map[*rsa.PublicKey]byte) []byte {
	entries := make([][]byte, 0, len(collections))
	for key, collection := range collections {
		keyHash, _ := KeyHash(key)
		entries = append(entries, append(slices.Clone(keyHash[:badkeysHashSize]), collection))
	}
	slices.SortFunc(entries, bytes.Compare)

	return bytes.Join(entries, nil)
}

func TestBadkeys(t *testing.T) {
	t.Parallel()

	documented := &rsa.PublicKey{N: big.NewInt(1001), E: 3}
	uncharted := &rsa.PublicKey{N: big.NewInt(1003), E: 3}

	path := filepath.Join(t.TempDir(), "blocklist.dat")
	data := badkeysEntries(map[*rsa.PublicKey]byte{documented: 4, uncharted: 77})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("os write file: %v", err)
	}

	badkeys, err := LoadBadkeys(path)
	if err != nil {
		t.Fatalf("LoadBadkeys() = %v, want nil", err)
	}

	testCases := []struct {
		name     string
		key      *rsa.PublicKey
		expected string
	}{
		{name: "a known collection", key: documented, expected: "the badkeys blocklist (documentation)"},
		{name: "a collection added since", key: uncharted, expected: "the badkeys blocklist (collection 77)"},
		{name: "a key not listed", key: &rsa.PublicKey{N: big.NewInt(1005), E: 3}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			// A nil blocklist, or one that does not know the key, does not end the search.
			source, found := Find(testCase.key, nil, (*Badkeys)(nil), DebianOpenssl, badkeys)
			if source != testCase.expected || found != (testCase.expected != "") {
				t.Errorf("Find() = %q, %v, want %q", source, found, testCase.expected)
			}
		})
	}
}

// Anything that is not a blocklist has to be refused: a search of it would find every key sound.
func TestParseBadkeys_Refuses(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		data     []byte
		expected error
	}{
		{name: "compressed", data: append(slices.Clone(xzMagic), make([]byte, 10)...), expected: ErrCompressed},
		{name: "cut short", data: make([]byte, badkeysEntrySize+1), expected: ErrPartialEntry},
		{name: "unsorted", data: []byte(strings.Repeat("b", 16) + strings.Repeat("a", 16)), expected: ErrUnsorted},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if _, err := ParseBadkeys(testCase.data); !errors.Is(err, testCase.expected) {
				t.Errorf("ParseBadkeys() = %v, want %v", err, testCase.expected)
			}
		})
	}

	if _, err := ParseBadkeys(nil); err == nil {
		t.Error("ParseBadkeys(nil) = nil, want an error")
	} else if _, ok := errors.AsType[*empty_error.Error](err); !ok {
		t.Errorf("ParseBadkeys(nil) = %v, want an empty error", err)
	}
}

func TestLoadBadkeys_Refuses(t *testing.T) {
	t.Parallel()

	if _, err := LoadBadkeys(filepath.Join(t.TempDir(), "absent")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("LoadBadkeys() of an absent file = %v, want %v", err, os.ErrNotExist)
	}
	if _, err := LoadBadkeys(""); err == nil {
		t.Error("LoadBadkeys() of no path = nil, want an error")
	}
}
