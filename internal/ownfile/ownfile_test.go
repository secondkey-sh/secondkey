package ownfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// secret is a file outside the folder, as root's own would be, and the folder.
func secret(t *testing.T) (file, dir string) {
	t.Helper()
	file, dir = filepath.Join(t.TempDir(), "secret"), t.TempDir()
	if err := os.WriteFile(file, []byte("root's"), 0o600); err != nil {
		t.Fatal(err)
	}
	return file, dir
}

func TestALinkPlantedBesideTheFileIsNeverWrittenThrough(t *testing.T) {
	file, dir := secret(t)
	path := filepath.Join(dir, "policy.toml")
	if err := os.WriteFile(path, []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}
	for _, end := range []string{".new", ".tmp"} {
		if err := os.Symlink(file, path+end); err != nil {
			t.Fatal(err)
		}
	}
	_, st, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := Replace(path, []byte("new"), st.Mode(), st, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(file); string(b) != "root's" {
		t.Errorf("the file the link leads to was changed: %q", b)
	}
	b, st, err := Read(path)
	if err != nil || string(b) != "new" || st.Mode().Perm() != 0o640 {
		t.Errorf("the file itself: %q, mode %v, %v", b, st.Mode(), err)
	}
}

func TestAFileThatIsALinkIsNotReadAndAReplacementTakesItsPlaceOnly(t *testing.T) {
	file, dir := secret(t)
	soft, hard := filepath.Join(dir, "soft"), filepath.Join(dir, "hard")
	if err := os.Symlink(file, soft); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(file, hard); err != nil {
		t.Skip("the test folders are on different disks")
	}
	for _, path := range []string{soft, hard, dir} {
		if b, _, err := Read(path); err == nil || !strings.Contains(err.Error(), "link") {
			t.Errorf("%s was read: %q %v", path, b, err)
		}
	}
	for _, path := range []string{soft, hard} {
		if err := Replace(path, []byte("new"), 0o600, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if b, _ := os.ReadFile(file); string(b) != "root's" {
		t.Errorf("the file the links lead to was changed: %q", b)
	}
}

func TestARefusedChangeLeavesTheFileAndNothingBesideIt(t *testing.T) {
	_, dir := secret(t)
	path := filepath.Join(dir, "policy.toml")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	no := errors.New("not a policy")
	if err := Replace(path, []byte("new"), 0o600, nil, func(tmp string) error {
		if b, _ := os.ReadFile(tmp); string(b) != "new" {
			t.Errorf("the check was shown %q", b)
		}
		return no
	}); !errors.Is(err, no) {
		t.Errorf("the refusal was lost: %v", err)
	}
	left, _ := os.ReadDir(dir)
	if b, _ := os.ReadFile(path); string(b) != "old" || len(left) != 1 {
		t.Errorf("after a refusal the file is %q, with %d files in the folder", b, len(left))
	}
}

func TestAFileThatIsNotThereIsSaidToBeMissing(t *testing.T) {
	if _, _, err := Read(filepath.Join(t.TempDir(), "none")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("got %v", err)
	}
}
