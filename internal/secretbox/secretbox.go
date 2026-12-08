// Package secretbox implements envelope encryption for secrets stored in the database.
//
// Each secret is encrypted with its own random data key (AES-256-GCM); the data key is wrapped by
// the master key. The associated data binds a ciphertext to the row it belongs to, so a blob copied
// into another row does not decrypt. Rotating the master key only requires re-wrapping data keys.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

const (
	version   = 1
	keyLen    = 32
	nonceLen  = 12
	wrapLen   = keyLen + 16
	headerLen = 1 + nonceLen + wrapLen + nonceLen
)

// ErrNoKey is returned when no master key is configured.
var ErrNoKey = errors.New("secretbox: no master key configured")

// Box encrypts and decrypts with one master key. A nil *Box reports ErrNoKey.
type Box struct{ aead cipher.AEAD }

// New creates a Box from a 32-byte key.
func New(key []byte) (*Box, error) {
	if len(key) != keyLen {
		return nil, fmt.Errorf("secretbox: master key must be %d bytes", keyLen)
	}
	a, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	return &Box{aead: a}, nil
}

// Load reads a hex-encoded 32-byte key from a file. An empty path yields (nil, nil).
func Load(path string) (*Box, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("secretbox: read master key: %w", err)
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, errors.New("secretbox: master key file must contain 64 hexadecimal characters")
	}
	return New(key)
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts plaintext. aad must identify the owning row (for example "credential:shodan").
func (b *Box) Seal(plaintext []byte, aad string) ([]byte, error) {
	if b == nil {
		return nil, ErrNoKey
	}
	buf := make([]byte, keyLen+2*nonceLen)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	dek, nonceK, nonceD := buf[:keyLen], buf[keyLen:keyLen+nonceLen], buf[keyLen+nonceLen:]
	data, err := newAEAD(dek)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, headerLen+len(plaintext)+16)
	out = append(out, version)
	out = append(out, nonceK...)
	out = b.aead.Seal(out, nonceK, dek, []byte("dek|"+aad))
	out = append(out, nonceD...)
	return data.Seal(out, nonceD, plaintext, []byte(aad)), nil
}

// Open decrypts a blob produced by Seal with the same aad.
func (b *Box) Open(blob []byte, aad string) ([]byte, error) {
	if b == nil {
		return nil, ErrNoKey
	}
	if len(blob) < headerLen+16 || blob[0] != version {
		return nil, errors.New("secretbox: malformed or unsupported ciphertext")
	}
	nonceK := blob[1 : 1+nonceLen]
	wrapped := blob[1+nonceLen : 1+nonceLen+wrapLen]
	nonceD := blob[1+nonceLen+wrapLen : headerLen]
	dek, err := b.aead.Open(nil, nonceK, wrapped, []byte("dek|"+aad))
	if err != nil {
		return nil, errors.New("secretbox: cannot decrypt (wrong master key or ciphertext moved between records)")
	}
	data, err := newAEAD(dek)
	if err != nil {
		return nil, err
	}
	pt, err := data.Open(nil, nonceD, blob[headerLen:], []byte(aad))
	if err != nil {
		return nil, errors.New("secretbox: ciphertext is corrupted")
	}
	return pt, nil
}

// Hint returns a non-reversible display hint for a secret: its last four characters.
func Hint(secret string) string {
	r := []rune(secret)
	if len(r) < 12 {
		return "••••"
	}
	return "••••" + string(r[len(r)-4:])
}
