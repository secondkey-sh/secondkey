package wire

import "testing"

func TestPlainTextLeavesOrdinaryTextAloneAndShowsWhereSomethingWasHidden(t *testing.T) {
	for in, want := range map[string]string{
		"restart nginx on web1":        "restart nginx on web1",
		"two\nlines\tand a tab":        "two\nlines\tand a tab",
		"Ångström, Привет, שלום, 日本語":  "Ångström, Привет, שלום, 日本語",
		"a red heart \u2764\ufe0f":     "a red heart \u2764\ufe0f", // drawn in colour by a selector
		"\U0001f469\u200d\U0001f4bb":   "\U0001f469\U0001f4bb",     // a joined emoji falls into its parts
		"windows\r\nline":              "windows\nline",
		"up \u202e\u2066rm\u2069":      "up \ufffd\ufffdrm\ufffd",
		"zero\u200bwidth\ufeff":        "zero\ufffdwidth\ufffd",
		"next\u2028line\u2029or\u0085": "next\ufffdline\ufffdor\ufffd",
		"esc\x1b[2K bell\x07 nul\x00":  "esc\ufffd[2K bell\ufffd nul\ufffd",
		"hangul \u3164 filler":         "hangul \ufffd filler",
		"not \xff text":                "not \ufffd text",
	} {
		got := PlainText(in)
		if got != want {
			t.Errorf("PlainText(%q) = %q, want %q", in, got, want)
		}
		if again := PlainText(got); again != got {
			t.Errorf("cleaning %q again changed it to %q", got, again)
		}
		if r, hidden := FindHidden(got); hidden {
			t.Errorf("%q still hides %U", got, r)
		}
	}
}

func TestAProgramsNameWithAHiddenCharacterIsNoScope(t *testing.T) {
	for _, name := range []string{"claude \u202e(process 1)", "claude\u200d", "a\u0085b"} {
		if err := ValidScope("session", name); err == nil {
			t.Errorf("%q passed as a program's name", name)
		}
	}
	if err := ValidScope("session", "Café (process 12) in T3 Code"); err != nil {
		t.Error(err)
	}
}
