package audit

import (
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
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

// full stands in for a full disk: the file may grow by extra bytes and no more.
func full(t *testing.T, path string, extra int64) (undo func()) {
	t.Helper()
	signal.Ignore(syscall.SIGXFSZ)
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: uint64(st.Size() + extra), Max: old.Max}); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAnEntryThatCouldNotBeWrittenWholeLeavesNothingOfItselfInTheLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Append("approved", map[string]any{"request": "aaa"})
	before, _ := os.ReadFile(path)
	undo := full(t, path, 100)
	err = l.Append("approved", map[string]any{"request": "bbb"})
	undo()
	if err == nil {
		t.Fatal("a write cut short was reported as done")
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Errorf("a piece of the entry stayed in the log: %q", after[len(before):])
	}
	if err := l.Append("denied", nil); err != nil {
		t.Fatal(err)
	}
	l.Close()
	if n, _, err := Verify(path); err != nil || n != 2 {
		t.Errorf("after the disk had room again: %d entries, %v", n, err)
	}
}

func TestAnUnfinishedLastLineIsSetAsideAtTheNextStartAndTheLogSaysSo(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	l, _ := Open(path)
	for _, id := range []string{"aaa", "bbb", "ccc"} {
		l.Append("approved", map[string]any{"request": id})
	}
	l.Close()
	whole, _ := os.ReadFile(path)
	lines := strings.SplitAfter(string(whole), "\n")
	piece := lines[2][:40]
	os.WriteFile(path, []byte(lines[0]+lines[1]+piece), 0o600)

	if _, _, err := Verify(path); err == nil || !strings.Contains(err.Error(), "never finished") {
		t.Errorf("a check of the log says %v", err)
	}
	l, err := Open(path)
	if err != nil {
		t.Fatalf("the signer would not start: %v", err)
	}
	if kept, err := os.ReadFile(l.SetAside()); err != nil || string(kept) != piece {
		t.Errorf("the piece was kept as %q (%v), want %q", kept, err, piece)
	}
	l.Append("released", nil)
	l.Close()
	if n, _, err := Verify(path); err != nil || n != 4 {
		t.Fatalf("afterwards: %d entries, %v", n, err)
	}
	recs, _ := Read(path)
	if r := recs[2]; r.Event != "unfinished_line_set_aside" || r.Data["file"] != filepath.Base(l.SetAside()) || r.Data["bytes"] != 40.0 || r.Data["sha256"] == "" {
		t.Errorf("the log does not say what was moved out of it: %+v", r)
	}

	// Whole but for its line end: the entry counts, and the next one starts on its own line.
	os.WriteFile(path, []byte(strings.TrimSuffix(string(whole), "\n")), 0o600)
	if l, err = Open(path); err != nil || l.SetAside() != "" {
		t.Fatalf("a log without its last line end: %v", err)
	}
	l.Append("released", nil)
	l.Close()
	if n, _, err := Verify(path); err != nil || n != 4 {
		t.Errorf("afterwards: %d entries, %v", n, err)
	}
}

func TestOnlyAnUnfinishedLastLineIsSetAsideAndNoAlteredOne(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	l, _ := Open(path)
	for _, id := range []string{"aaa", "bbb", "ccc"} {
		l.Append("approved", map[string]any{"request": id})
	}
	l.Close()
	whole, _ := os.ReadFile(path)
	lines := strings.SplitAfter(string(whole), "\n")
	for what, text := range map[string]string{
		"a piece with a line end":                    lines[0] + lines[1] + lines[2][:40] + "\n",
		"a piece in the middle":                      lines[0] + lines[1][:40] + "\n" + lines[2],
		"two entries joined":                         lines[0] + lines[1][:40] + lines[2],
		"an altered last entry without its line end": lines[0] + lines[1] + strings.TrimSpace(strings.Replace(lines[2], "ccc", "zzz", 1)),
		"a last entry that does not follow":          lines[0] + strings.TrimSpace(lines[2]),
		"an altered entry before the piece":          lines[0] + strings.Replace(lines[1], "bbb", "zzz", 1) + lines[2][:40],
		"a last line that is something else":         lines[0] + "{}",
	} {
		os.WriteFile(path, []byte(text), 0o600)
		if _, err := Open(path); err == nil {
			t.Errorf("%s: the log was opened", what)
		}
		if now, _ := os.ReadFile(path); string(now) != text {
			t.Errorf("%s: the log was changed", what)
		}
	}
	if files, _ := os.ReadDir(dir); len(files) != 1 {
		t.Errorf("something was set aside: %v", files)
	}
}
