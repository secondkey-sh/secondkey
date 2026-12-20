package wire

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// What an agent writes is read by a person who decides on it: a command, a reason, a program's
// name. A character that is not seen, or that changes the order the others are shown in, makes
// a text read as something it is not. The signer refuses them in a command, and the local agent
// and the signer both take them out of a reason with the one function here: the hash an
// approval signs covers the reason, so the two must come to the same text.

// Hidden says whether r is a character a person cannot see where a text is shown: a control
// character (but a newline or a tab), one that sets the direction of writing or joins others, a
// line or paragraph separator, or one that is drawn as nothing.
func Hidden(r rune) bool {
	return r != '\n' && r != '\t' &&
		unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Other_Default_Ignorable_Code_Point)
}

// FindHidden returns the first hidden character of s, if there is one.
func FindHidden(s string) (rune, bool) {
	i := strings.IndexFunc(s, Hidden)
	if i < 0 {
		return 0, false
	}
	r, _ := utf8.DecodeRuneInString(s[i:])
	return r, true
}

// PlainText is s with nothing hidden in it. Where a character is taken out the reader sees a
// replacement mark, but for the ones ordinary text carries and loses nothing without: the
// joiners inside emoji and some scripts, the tags of a few flags, and a carriage return.
// Cleaning a clean text changes nothing.
func PlainText(s string) string {
	if _, hidden := FindHidden(s); !hidden && utf8.ValidString(s) {
		return s
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\r', r == '\u200c', r == '\u200d', r >= 0xe0020 && r <= 0xe007f:
			return -1
		case Hidden(r):
			return utf8.RuneError
		}
		return r
	}, s)
}
