package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestChainDetectsEditsAndDeletions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"aaa", "bbb", "ccc"} {
		if err := l.Append("approved", map[string]any{"request": id}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	if n, _, err := Verify(path); err != nil || n != 3 {
		t.Fatalf("intact log: n=%d err=%v", n, err)
	}
	orig, _ := os.ReadFile(path)

	// Editing a past entry.
	os.WriteFile(path, []byte(strings.Replace(string(orig), "bbb", "zzz", 1)), 0o600)
	if _, _, err := Verify(path); err == nil {
		t.Error("an edited entry passed verification")
	}
	// Removing a past entry.
	lines := strings.SplitAfter(string(orig), "\n")
	os.WriteFile(path, []byte(lines[0]+lines[2]), 0o600)
	if _, _, err := Verify(path); err == nil {
		t.Error("a deleted entry passed verification")
	}
	// A tampered log is not appended to.
	if _, err := Open(path); err == nil {
		t.Error("a broken log was opened for writing")
	}
	// Reopening an intact log continues the chain.
	os.WriteFile(path, orig, 0o600)
	l, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Append("released", nil)
	l.Close()
	if n, _, err := Verify(path); err != nil || n != 4 {
		t.Errorf("after reopen: n=%d err=%v", n, err)
	}
}
