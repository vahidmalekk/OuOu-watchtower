package tools

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCleanTextIsAlwaysStorable(t *testing.T) {
	persian := strings.Repeat("سلام دنیا ", 40) // two-byte characters, well over 200 bytes
	for _, c := range []struct {
		in   string
		max  int
		want string
	}{
		{"plain", 10, "plain"},
		{"  spaced  ", 10, "spaced"},
		{"nul\x00inside", 20, "nulinside"},
		{"bell\x07 and escape\x1b[31m", 40, "bell and escape[31m"},
		{"line\nbreak\tand tab", 40, "line\nbreak\tand tab"},
		{"bad\xff\xfebytes", 20, "bad?bytes"},
		{"abcdef", 3, "abc"},
		{"aé", 2, "a"}, // é is two bytes: a cut after the first of them must not leave half a character
	} {
		if got := CleanText(c.in, c.max); got != c.want {
			t.Errorf("CleanText(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
	for max := 1; max < 60; max++ {
		got := CleanText(persian, max)
		if !utf8.ValidString(got) || len(got) > max || strings.ContainsRune(got, 0) {
			t.Fatalf("cut at %d bytes: %q is not storable", max, got)
		}
	}
	// The lists of a Nuclei finding go through it.
	out := capList([]string{persian, "ok\x00", "", "   "}, 10, 200)
	if len(out) != 2 || !utf8.ValidString(out[0]) || len(out[0]) > 200 || out[1] != "ok" {
		t.Errorf("capList: %q", out)
	}
	// And so do the name and description in the template catalogue.
	tpl := "id: long-text\ninfo:\n  name: " + strings.Repeat("é", 400) + "\n  severity: high\n  description: " + strings.Repeat("د", 3000) + "\n"
	info, ok := ParseTemplate("http/long-text.yaml", []byte(tpl))
	if !ok || !utf8.ValidString(info.Name) || len(info.Name) > 300 || !utf8.ValidString(info.Description) || len(info.Description) > 2000 {
		t.Errorf("template: ok=%v name %d bytes valid=%v, description %d bytes valid=%v", ok, len(info.Name), utf8.ValidString(info.Name), len(info.Description), utf8.ValidString(info.Description))
	}
}
