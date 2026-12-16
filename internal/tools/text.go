package tools

import (
	"strings"
	"unicode"
)

// CleanText makes a string that came from a tool, a template or a scanned host safe to store: no
// NUL and no other control characters (line breaks and tabs stay), valid UTF-8, and at most max
// bytes, cut between characters. PostgreSQL refuses a text value with a NUL or with half a
// character, and a refused value takes its whole row with it: a finding that cannot be stored is
// later counted as "no longer reported".
func CleanText(s string, max int) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || !unicode.IsControl(r) {
			return r
		}
		return -1
	}, s)
	s = strings.TrimSpace(s)
	if max > 0 && len(s) > max {
		// A cut in the middle of a character leaves an invalid tail: drop it.
		s = strings.TrimSpace(strings.ToValidUTF8(s[:max], ""))
	}
	return s
}
