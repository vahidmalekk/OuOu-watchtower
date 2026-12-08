// Package auth contains authentication primitives: password hashing and policy, opaque tokens,
// roles and rate limiting. It has no HTTP or database dependencies.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Params are the Argon2id cost parameters.
type Params struct {
	MemoryKiB   uint32
	Iterations  uint32
	Parallelism uint8
}

const (
	saltLen = 16
	keyLen  = 32
	// MaxPasswordBytes bounds hashing cost for attacker-supplied input.
	MaxPasswordBytes = 256
)

// ErrBusy means too many hashes are already in progress and the caller's context ended while waiting.
var ErrBusy = errors.New("auth: password hashing capacity exhausted")

// Hasher hashes and verifies passwords with Argon2id. It bounds concurrency because each hash
// allocates Params.MemoryKiB of memory.
type Hasher struct {
	p     Params
	sem   chan struct{}
	dummy string
}

func NewHasher(p Params, maxConcurrent int) (*Hasher, error) {
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	h := &Hasher{p: p, sem: make(chan struct{}, maxConcurrent)}
	d, err := h.Hash(context.Background(), "watchtower-dummy-password")
	if err != nil {
		return nil, err
	}
	h.dummy = d
	return h, nil
}

func (h *Hasher) acquire(ctx context.Context) error {
	select {
	case h.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ErrBusy
	}
}

// Hash returns a PHC-formatted Argon2id hash.
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	if len(password) > MaxPasswordBytes {
		return "", errors.New("auth: password too long")
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, h.p.Iterations, h.p.MemoryKiB, h.p.Parallelism, keyLen)
	<-h.sem
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, h.p.MemoryKiB, h.p.Iterations,
		h.p.Parallelism, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// Verify reports whether password matches encoded. Malformed hashes return an error.
func (h *Hasher) Verify(ctx context.Context, password, encoded string) (bool, error) {
	if len(password) > MaxPasswordBytes {
		return false, nil
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("auth: unsupported password hash format")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, errors.New("auth: unsupported argon2 version")
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false, errors.New("auth: malformed argon2 parameters")
	}
	if m < 8 || m > 1024*1024 || t < 1 || t > 16 || p < 1 {
		return false, errors.New("auth: argon2 parameters out of range")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, errors.New("auth: malformed salt")
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 || len(want) > 128 {
		return false, errors.New("auth: malformed hash")
	}
	if err := h.acquire(ctx); err != nil {
		return false, err
	}
	got := argon2.IDKey([]byte(password), salt, t, m, p, uint32(len(want)))
	<-h.sem
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// VerifyDummy spends the same effort as a real verification, so that a login attempt for an
// unknown account is not distinguishable by timing.
func (h *Hasher) VerifyDummy(ctx context.Context, password string) {
	_, _ = h.Verify(ctx, password, h.dummy)
}

var commonPasswords = map[string]struct{}{
	"password1234": {}, "passwordpassword": {}, "123456789012": {}, "1234567890123": {}, "qwertyuiopas": {},
	"qwertyuiop123": {}, "adminadminadmin": {}, "administrator": {}, "watchtower123": {}, "letmeinletmein": {},
	"changemechangeme": {}, "iloveyouiloveyou": {}, "welcomewelcome": {}, "password12345": {}, "abcdefghijkl": {},
}

// ValidatePassword enforces a length-based policy (no composition rules) and rejects a few
// trivially guessable choices. The returned error text is safe to show to the user.
func ValidatePassword(password string, minLen int, email, displayName string) error {
	if !utf8.ValidString(password) {
		return errors.New("password contains invalid characters")
	}
	if n := utf8.RuneCountInString(password); n < minLen {
		return fmt.Errorf("password must be at least %d characters long", minLen)
	}
	if len(password) > MaxPasswordBytes {
		return fmt.Errorf("password must be at most %d bytes long", MaxPasswordBytes)
	}
	for _, r := range password {
		if unicode.IsControl(r) {
			return errors.New("password must not contain control characters")
		}
	}
	lower := strings.ToLower(password)
	if _, ok := commonPasswords[lower]; ok {
		return errors.New("password is too common")
	}
	if strings.Count(lower, lower[:1]) == len(lower) {
		return errors.New("password must not be a single repeated character")
	}
	if email != "" && (lower == strings.ToLower(email) || lower == strings.ToLower(strings.SplitN(email, "@", 2)[0])) {
		return errors.New("password must not be your e-mail address")
	}
	if displayName != "" && lower == strings.ToLower(displayName) {
		return errors.New("password must not be your name")
	}
	return nil
}
