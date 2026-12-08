package secretbox

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSealOpen(t *testing.T) {
	b, err := New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("sk-live-0123456789abcdef")
	blob, err := b.Seal(secret, "credential:shodan")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, secret) || bytes.Contains(blob, []byte("0123456789")) {
		t.Fatal("ciphertext contains plaintext")
	}
	got, err := b.Open(blob, "credential:shodan")
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("round trip failed: %q %v", got, err)
	}
	blob2, _ := b.Seal(secret, "credential:shodan")
	if bytes.Equal(blob, blob2) {
		t.Fatal("encryption must be randomised")
	}
}

func TestOpenRejectsWrongContext(t *testing.T) {
	b, _ := New(bytes.Repeat([]byte{7}, 32))
	other, _ := New(bytes.Repeat([]byte{8}, 32))
	blob, _ := b.Seal([]byte("secret-value"), "credential:shodan")
	if _, err := b.Open(blob, "credential:censys"); err == nil {
		t.Error("ciphertext moved to another record must not decrypt")
	}
	if _, err := other.Open(blob, "credential:shodan"); err == nil {
		t.Error("wrong master key must not decrypt")
	}
	tampered := append([]byte{}, blob...)
	tampered[len(tampered)-1] ^= 1
	if _, err := b.Open(tampered, "credential:shodan"); err == nil {
		t.Error("tampered ciphertext must not decrypt")
	}
	for _, bad := range [][]byte{nil, {1}, bytes.Repeat([]byte{2}, 200), blob[:20]} {
		if _, err := b.Open(bad, "credential:shodan"); err == nil {
			t.Errorf("malformed blob of %d bytes accepted", len(bad))
		}
	}
}

func TestLoadAndNilBox(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "k")
	os.WriteFile(good, []byte(strings.Repeat("ab", 32)+"\n"), 0o400)
	if b, err := Load(good); err != nil || b == nil {
		t.Fatalf("Load: %v", err)
	}
	bad := filepath.Join(dir, "bad")
	os.WriteFile(bad, []byte("too-short"), 0o400)
	if _, err := Load(bad); err == nil {
		t.Error("short key accepted")
	}
	if b, err := Load(""); b != nil || err != nil {
		t.Error("empty path must yield nil box without error")
	}
	var none *Box
	if _, err := none.Seal([]byte("x"), "a"); err != ErrNoKey {
		t.Errorf("nil box Seal: %v", err)
	}
	if _, err := none.Open([]byte("x"), "a"); err != ErrNoKey {
		t.Errorf("nil box Open: %v", err)
	}
	if Hint("short") != "••••" || Hint("abcdefghijklmnop") != "••••mnop" {
		t.Errorf("Hint: %q %q", Hint("short"), Hint("abcdefghijklmnop"))
	}
}
