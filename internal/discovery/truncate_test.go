package discovery

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// A text is never cut inside a character: the database refuses text that is not valid UTF-8, and a
// refused write once lost a step's whole result.
func TestTruncateCutsAtACharacterBoundary(t *testing.T) {
	for _, s := range []string{strings.Repeat("a — b ", 200), strings.Repeat("سرور ", 300), strings.Repeat("🕵️", 400), "short"} {
		for n := 1; n < 40; n++ {
			got := truncate(s, n)
			if !utf8.ValidString(got) || len(got) > n {
				t.Fatalf("truncate(%q…, %d) = %q: valid=%v len=%d", s[:6], n, got, utf8.ValidString(got), len(got))
			}
		}
	}
	if truncate("short", 100) != "short" {
		t.Error("a short text is kept as it is")
	}
}
