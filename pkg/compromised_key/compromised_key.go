// Package compromised_key recognises public keys whose private half is known to others.
//
// The lists it reads hold hashes of public keys only, in the scheme badkeys (https://badkeys.info)
// uses: the SHA-256 of the one number that identifies a key - an RSA modulus, the x coordinate of an
// ECDSA key, an Ed25519 public key read as an integer - without leading zeros. Hashing the modulus rather than the encoded key finds
// a key however it was encoded, and whatever public exponent it was given.
package compromised_key

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"math/big"
	"sort"
)

// Blocklist knows a set of compromised keys.
type Blocklist interface {
	// Lookup reports whether the key whose hash this is, is compromised, and if so names where it
	// is known from, for a person to read.
	Lookup(keyHash [sha256.Size]byte) (string, bool)
}

// KeyHash hashes a public key for Lookup. It reports false for a key of a type the lists are not
// consulted for.
func KeyHash(publicKey any) ([sha256.Size]byte, bool) {
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		if key == nil || key.N == nil {
			return [sha256.Size]byte{}, false
		}

		return sha256.Sum256(key.N.Bytes()), true
	case *ecdsa.PublicKey:
		if key == nil || key.Curve == nil {
			return [sha256.Size]byte{}, false
		}

		// An uncompressed point: a byte saying so, then x and y at equal length.
		point, err := key.Bytes()
		if err != nil || len(point) < 3 {
			return [sha256.Size]byte{}, false
		}

		return sha256.Sum256(new(big.Int).SetBytes(point[1 : 1+len(point)/2]).Bytes()), true
	case ed25519.PublicKey:
		if len(key) != ed25519.PublicKeySize {
			return [sha256.Size]byte{}, false
		}

		return sha256.Sum256(new(big.Int).SetBytes(key).Bytes()), true
	default:
		return [sha256.Size]byte{}, false
	}
}

// Find looks the key up in each blocklist in turn, and names the first source that knows it.
func Find(publicKey any, blocklists ...Blocklist) (string, bool) {
	keyHash, ok := KeyHash(publicKey)
	if !ok {
		return "", false
	}

	for _, blocklist := range blocklists {
		if blocklist == nil {
			continue
		}

		if source, found := blocklist.Lookup(keyHash); found {
			return source, true
		}
	}

	return "", false
}

// searchEntries finds the entry that starts with prefix in data, which is a sorted sequence of
// entries of entrySize bytes, and returns it whole. It returns nil when there is none.
func searchEntries(data []byte, entrySize int, prefix []byte) []byte {
	entry := func(i int) []byte {
		return data[i*entrySize : (i+1)*entrySize]
	}

	count := len(data) / entrySize
	i := sort.Search(count, func(i int) bool {
		return bytes.Compare(entry(i)[:len(prefix)], prefix) >= 0
	})
	if i == count || !bytes.Equal(entry(i)[:len(prefix)], prefix) {
		return nil
	}

	return entry(i)
}
