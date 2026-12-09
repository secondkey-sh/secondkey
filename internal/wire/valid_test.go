package wire

import (
	"strings"
	"testing"
)

func TestAMacsNameIsOneShortLineWithNoSpaceAtEitherEnd(t *testing.T) {
	for _, ok := range []string{"Office Mac", "Ivan’s MacBook Pro", "Mac-mini 2", strings.Repeat("é", MaxDisplayName)} {
		if !ValidDisplayName(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", " Office", "Office ", "two\nlines", "tab\there", strings.Repeat("x", MaxDisplayName+1), "\xff"} {
		if ValidDisplayName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}
