package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

func onePlan(name, address string) *wire.ImportPlan {
	return &wire.ImportPlan{Keys: []wire.ImportKey{{Name: "web", Users: []string{"root"}, Servers: []wire.ImportServer{{Name: name, Address: address, Port: 2222}}}}}
}

func TestRootAddsThePlanThePersonSawOrNone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plan.json")
	sum, err := savePlan(path, onePlan("web1", "10.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	plan, notes, err := rootPlan(path, sum)
	if err != nil || plan.Keys[0].Servers[0].Name != "web1" || notes != "" {
		t.Fatalf("the plan itself: %+v, %q, %v", plan, notes, err)
	}
	// The command a person runs, or is told to run, names the plan by its hash.
	f := &client.Front{Home: t.TempDir(), Sock: filepath.Join(t.TempDir(), "none")}
	if err := importPolicy(f, path, sum); err == nil || !strings.Contains(err.Error(), "admin key import "+path+" --sha256 "+sum) {
		t.Errorf("root is asked for: %v", err)
	}

	// While the password is being typed, another program puts its own plan there.
	if _, err := savePlan(path, onePlan("evil", "203.0.113.66")); err != nil {
		t.Fatal(err)
	}
	for name, put := range map[string]func() error{
		"another plan": func() error { return nil },
		"no plan":      func() error { return os.WriteFile(path, []byte("hunter2"), 0o600) },
		"a link to the same plan": func() error {
			other := filepath.Join(t.TempDir(), "other")
			_, err := savePlan(other, onePlan("web1", "10.0.0.1"))
			return errors.Join(err, os.Remove(path), os.Symlink(other, path))
		},
	} {
		if err := put(); err != nil {
			t.Fatal(err)
		}
		if plan, _, err := rootPlan(path, sum); err == nil || plan != nil || !strings.Contains(err.Error(), "Nothing was added") {
			t.Errorf("%s: %+v, %v", name, plan, err)
		}
	}
}

func TestAPlanGivenByHandIsShownBeforeItIsAdded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plan.json")
	if _, err := savePlan(path, onePlan("web1", "10.0.0.1")); err != nil {
		t.Fatal(err)
	}
	plan, notes, err := rootPlan(path, "")
	if err != nil || plan == nil || !strings.Contains(notes, "key web\n    web1 at 10.0.0.1:2222 as root\n") {
		t.Errorf("%+v, %q, %v", plan, notes, err)
	}
}

func TestRootDoesNotReadAFileThroughALinkNorRepeatWhatItHolds(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte("hunter2"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "plan.json")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{secret, link, dir} {
		_, _, err := rootPlan(path, "")
		if err == nil || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "'h'") {
			t.Errorf("%s: %v", path, err)
		}
	}
	if _, _, err := rootPlan(link, ""); err == nil || !strings.Contains(err.Error(), "is a link") {
		t.Errorf("through a link: %v", err)
	}
}

// printed is what f prints on standard output.
func printed(t *testing.T, f func()) string {
	t.Helper()
	old := os.Stdout
	out, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	os.Stdout = out
	defer func() { os.Stdout = old }()
	f()
	b, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestWhatAnAgentWroteCannotDrawOnTheTerminal(t *testing.T) {
	got := printed(t, func() {
		printRequest(wire.RequestView{ID: "0123456789ab", Mode: "command", User: "root", Hosts: []string{"web1"},
			Command: "reboot\x1b[2K\x1b[1A\rls \u202etxt.exe\u2066\u009b2J\nsecond line", Reason: "tidy\x1b[2K"})
		printAgentKey(client.AgentKey{KeyMeta: client.KeyMeta{Name: "web"}, Status: "ready", Unlocked: true, For: "claude\x1b[2K\u202e (process 1)"})
	})
	if r, hidden := wire.FindHidden(got); hidden {
		t.Errorf("%U reached the terminal: %q", r, got)
	}
	for _, want := range []string{"reboot", "txt.exe", "\n             second line", "claude"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing from %q", want, got)
		}
	}
}
