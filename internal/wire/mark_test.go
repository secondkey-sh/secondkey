package wire

import (
	"strings"
	"testing"
)

func TestAKeysMarkNamesTheKeyAndTheMacAndDiffersBetweenMacs(t *testing.T) {
	a := KeyMark("web", "mac", []byte("agent key one"))
	b := KeyMark("web", "mac", []byte("agent key two"))
	if !strings.HasPrefix(a, "secondkey-key-web@mac.") || len(a) != len("secondkey-key-web@mac.")+6 {
		t.Errorf("unexpected mark %q", a)
	}
	if a == b {
		t.Errorf("two Macs with the same name and key name share the mark %q", a)
	}
	if a != KeyMark("web", "mac", []byte("agent key one")) {
		t.Error("the mark changes from one call to the next; a rotation would not find its line")
	}
	if strings.HasPrefix(a, LegacyKeyMark("web")+" ") || !strings.HasPrefix(a, LegacyKeyMark("web")+"@") {
		t.Errorf("the mark %q does not start with the old one and an @", a)
	}
}
