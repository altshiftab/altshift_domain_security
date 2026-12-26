package compromised_key

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"

	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
)

// A badkeys blocklist is a sorted sequence of entries, each 15 bytes of a key's hash and a byte
// identifying the collection the key is from. See docs/BLOCKLISTFORMAT.md in badkeys.
const (
	badkeysHashSize  = 15
	badkeysEntrySize = badkeysHashSize + 1
)

var (
	ErrCompressed   = errors.New("the blocklist is xz-compressed; decompress it first")
	ErrPartialEntry = errors.New("the blocklist does not end on a whole entry")
	ErrUnsorted     = errors.New("the blocklist is not sorted")
)

var xzMagic = []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}

// badkeysCollections names the collections of blocklist format 0, as its badkeysdata.json does.
var badkeysCollections = map[byte]string{
	1:  "debianssl",
	2:  "keypair",
	3:  "ransomware",
	4:  "documentation",
	5:  "firmware",
	6:  "localhostcert",
	7:  "localroot",
	8:  "misc",
	9:  "softwaretests",
	10: "testvectors",
	11: "rfc",
	12: "web",
	13: "git",
	14: "forti",
	15: "pkg",
	16: "firmwares",
	17: "osimage",
	18: "trivialkeys",
	99: "new",
}

// Badkeys is the blocklist of the badkeys project: the Debian keys, and every other private key its
// author has found published - in firmware, documentation, test suites, repositories and leaks.
type Badkeys struct {
	data []byte
}

// ParseBadkeys reads the contents of a blocklist.dat. The data is kept, not copied.
func ParseBadkeys(data []byte) (*Badkeys, error) {
	if len(data) == 0 {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("blocklist"))
	}

	if bytes.HasPrefix(data, xzMagic) {
		return nil, altshiftErrors.NewWithTrace(ErrCompressed)
	}

	if len(data)%badkeysEntrySize != 0 {
		return nil, altshiftErrors.NewWithTrace(ErrPartialEntry, len(data))
	}

	// The lookup is a binary search, which on a file that is something else entirely would answer
	// that no key is compromised.
	for i := badkeysEntrySize; i < len(data); i += badkeysEntrySize {
		if bytes.Compare(data[i-badkeysEntrySize:i], data[i:i+badkeysEntrySize]) > 0 {
			return nil, altshiftErrors.NewWithTrace(ErrUnsorted, i/badkeysEntrySize)
		}
	}

	return &Badkeys{data: data}, nil
}

// LoadBadkeys reads a blocklist.dat, such as the one badkeys --update-bl leaves in
// ~/.cache/badkeys.
func LoadBadkeys(path string) (*Badkeys, error) {
	if path == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("path"))
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("os read file: %w", err), path)
	}

	badkeys, err := ParseBadkeys(data)
	if err != nil {
		return nil, altshiftErrors.New(fmt.Errorf("parse badkeys: %w", err), path)
	}

	return badkeys, nil
}

func (b *Badkeys) Lookup(keyHash [sha256.Size]byte) (string, bool) {
	if b == nil {
		return "", false
	}

	entry := searchEntries(b.data, badkeysEntrySize, keyHash[:badkeysHashSize])
	if entry == nil {
		return "", false
	}

	id := entry[badkeysHashSize]
	collection, ok := badkeysCollections[id]
	if !ok {
		collection = fmt.Sprintf("collection %d", id)
	}

	return fmt.Sprintf("the badkeys blocklist (%s)", collection), true
}
