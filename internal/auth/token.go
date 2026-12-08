package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

// APITokenPrefix marks personal API tokens so they are recognisable in secret scanners.
const APITokenPrefix = "wtp_"

// NewOpaqueToken returns a random URL-safe token with nBytes of entropy and its SHA-256 hash.
// Only the hash is ever stored.
func NewOpaqueToken(prefix string, nBytes int) (plain string, hash []byte, err error) {
	b := make([]byte, nBytes)
	if _, err = rand.Read(b); err != nil {
		return "", nil, err
	}
	plain = prefix + base64.RawURLEncoding.EncodeToString(b)
	return plain, HashToken(plain), nil
}

// HashToken hashes a high-entropy token for lookup. (Not for passwords.)
func HashToken(plain string) []byte {
	sum := sha256.Sum256([]byte(plain))
	return sum[:]
}

// RandomHex returns nBytes of randomness, hex encoded.
func RandomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

const (
	RoleViewer   = "viewer"
	RoleOperator = "operator"
	RoleAdmin    = "admin"
)

var roleRank = map[string]int{RoleViewer: 10, RoleOperator: 20, RoleAdmin: 30}

// ValidRole reports whether role is known.
func ValidRole(role string) bool { _, ok := roleRank[role]; return ok }

// RoleAllows reports whether a principal with role have may do something that needs role need.
// Unknown roles never allow anything.
func RoleAllows(have, need string) bool {
	h, ok1 := roleRank[have]
	n, ok2 := roleRank[need]
	return ok1 && ok2 && h >= n
}
