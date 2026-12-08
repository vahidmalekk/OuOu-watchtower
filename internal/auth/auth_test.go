package auth

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

var testParams = Params{MemoryKiB: 8 * 1024, Iterations: 1, Parallelism: 1}

func TestHashVerifyRoundTrip(t *testing.T) {
	h, err := NewHasher(testParams, 2)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	enc, err := h.Hash(ctx, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=8192,t=1,p=1$") {
		t.Fatalf("unexpected encoding %q", enc)
	}
	if ok, err := h.Verify(ctx, "correct horse battery staple", enc); err != nil || !ok {
		t.Fatalf("verify failed: %v %v", ok, err)
	}
	if ok, _ := h.Verify(ctx, "wrong", enc); ok {
		t.Fatal("wrong password accepted")
	}
	enc2, _ := h.Hash(ctx, "correct horse battery staple")
	if enc == enc2 {
		t.Fatal("salt must be random")
	}
}

func TestVerifyRejectsMalformedAndAbusiveHashes(t *testing.T) {
	h, _ := NewHasher(testParams, 1)
	for _, enc := range []string{"", "plain", "$bcrypt$x", "$argon2id$v=19$m=1,t=1,p=1$AAAA$AAAA",
		"$argon2id$v=19$m=4294967295,t=1,p=1$AAAA$AAAA", "$argon2id$v=19$m=8192,t=999,p=1$AAAA$AAAA",
		"$argon2id$v=18$m=8192,t=1,p=1$AAAA$AAAA", "$argon2id$v=19$m=8192,t=1,p=1$!!$AAAA"} {
		if ok, err := h.Verify(context.Background(), "x", enc); ok || err == nil {
			t.Errorf("%q: want error, got ok=%v err=%v", enc, ok, err)
		}
	}
}

func TestHasherBoundsConcurrency(t *testing.T) {
	h, _ := NewHasher(testParams, 1)
	h.sem <- struct{}{} // occupy the only slot
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := h.Hash(ctx, "some long password"); err != ErrBusy {
		t.Fatalf("want ErrBusy, got %v", err)
	}
	<-h.sem
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); h.VerifyDummy(context.Background(), "x") }()
	}
	wg.Wait()
}

func TestPasswordPolicy(t *testing.T) {
	bad := []string{"short", "aaaaaaaaaaaaaa", "password1234", "Admin@Example.com", "admin-user-name", strings.Repeat("x", 300), "has\x00control-char"}
	for _, p := range bad {
		if err := ValidatePassword(p, 12, "admin@example.com", "admin-user-name"); err == nil {
			t.Errorf("%q should be rejected", p)
		}
	}
	for _, p := range []string{"correct horse battery", "Tr0ub4dor&3-xyz", "пароль-длинный-очень"} {
		if err := ValidatePassword(p, 12, "admin@example.com", "Admin"); err != nil {
			t.Errorf("%q should be accepted: %v", p, err)
		}
	}
}

func TestOpaqueToken(t *testing.T) {
	a, ha, _ := NewOpaqueToken(APITokenPrefix, 32)
	b, hb, _ := NewOpaqueToken(APITokenPrefix, 32)
	if a == b || string(ha) == string(hb) || !strings.HasPrefix(a, "wtp_") || len(a) < 40 {
		t.Fatalf("bad tokens %q %q", a, b)
	}
	if string(HashToken(a)) != string(ha) {
		t.Fatal("hash mismatch")
	}
}

func TestRoles(t *testing.T) {
	cases := []struct {
		have, need string
		want       bool
	}{{"admin", "viewer", true}, {"admin", "admin", true}, {"operator", "admin", false}, {"viewer", "operator", false},
		{"viewer", "viewer", true}, {"", "viewer", false}, {"root", "viewer", false}, {"admin", "root", false}}
	for _, c := range cases {
		if got := RoleAllows(c.have, c.need); got != c.want {
			t.Errorf("RoleAllows(%q,%q)=%v", c.have, c.need, got)
		}
	}
}

func TestKeyedLimiter(t *testing.T) {
	l := NewKeyedLimiter(1, 3)
	now := time.Unix(1000, 0)
	l.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if !l.Allow("a") {
			t.Fatalf("burst request %d rejected", i)
		}
	}
	if l.Allow("a") {
		t.Fatal("over-burst request allowed")
	}
	if !l.Allow("b") {
		t.Fatal("keys must be independent")
	}
	now = now.Add(2 * time.Second)
	if !l.Allow("a") {
		t.Fatal("tokens must refill")
	}
	now = now.Add(time.Hour)
	l.Sweep()
	if l.Len() != 0 {
		t.Fatalf("idle entries not evicted: %d", l.Len())
	}
	l.maxKeys = 100
	for i := 0; i < 1000; i++ {
		l.Allow(fmt.Sprint("k", i))
	}
	if l.Len() > 100 {
		t.Fatalf("limiter memory not bounded: %d", l.Len())
	}
}
