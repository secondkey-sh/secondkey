package hostsetup

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

const testPub = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTY"

// keyLine is a key's line as this Mac's install writes it. The key part differs by name; a name
// is not base64, so its dots are spelled out.
func keyLine(name string) string { return macLine(name, "mac.0a1b2c") }

func macLine(name, mac string) string {
	return `from="10.0.0.1",no-agent-forwarding ` + testPub + blobPart(name+mac) + " secondkey-key-" + name + "@" + mac
}

func blobPart(s string) string {
	return strings.NewReplacer(".", "D", "-", "M", "@", "A").Replace(s)
}

// install runs the script for one key as the person running the tests, who needs no root to
// write their own files. The only change to the script is where the home directory is: the
// real one is not the test's to touch.
func install(t *testing.T, shell, home, name, line string) {
	t.Helper()
	me, err := user.Current()
	if err != nil || !plainName(me.Username) {
		t.Skipf("no plain user name to run the script as: %v", err)
	}
	f := strings.Fields(line)
	script, err := UsersKeyScript([]string{me.Username}, name, line, f[len(f)-1], "box")
	if err != nil {
		t.Fatal(err)
	}
	const lookup = `home=$(eval echo "~$u")`
	if strings.Count(script, lookup) != 1 {
		t.Fatalf("the script no longer finds the home directory the way this test replaces:\n%s", script)
	}
	script = strings.Replace(script, lookup, "home='"+home+"'", 1)
	cmd := exec.Command(shell)
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s\n%s", shell, err, out, script)
	}
}

func authorized(t *testing.T, home string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(home, ".ssh", "authorized_keys"))
	if err != nil {
		t.Fatal(err)
	}
	if len(b) == 0 {
		return nil
	}
	if b[len(b)-1] != '\n' {
		t.Fatalf("the file does not end with a new line: %q", b)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

// shells are the ones to run the script with: sh, and dash where there is one, since sh on a
// Mac is bash and forgives more.
func shells(t *testing.T) []string {
	list := []string{"sh"}
	if _, err := exec.LookPath("dash"); err == nil {
		list = append(list, "dash")
	}
	if _, err := exec.LookPath("awk"); err != nil {
		t.Skip("no awk here")
	}
	return list
}

func TestInstallingAKeyKeepsTheLineOfAKeyWithASimilarName(t *testing.T) {
	for _, shell := range shells(t) {
		home := t.TempDir()
		install(t, shell, home, "aXb", keyLine("aXb"))
		// A dot in a pattern would match the X.
		install(t, shell, home, "a.b", keyLine("a.b"))
		got := authorized(t, home)
		if len(got) != 2 || got[0] != keyLine("aXb") || got[1] != keyLine("a.b") {
			t.Errorf("%s: want the lines of aXb and a.b, got %q", shell, got)
		}
	}
}

func TestRunningTheScriptAgainLeavesOneLine(t *testing.T) {
	for _, shell := range shells(t) {
		home := t.TempDir()
		install(t, shell, home, "a.b", keyLine("a.b"))
		install(t, shell, home, "a.b", keyLine("a.b"))
		if got := authorized(t, home); len(got) != 1 || got[0] != keyLine("a.b") {
			t.Errorf("%s: want one line, got %q", shell, got)
		}
		// After a rotation the line is new and the mark is the same.
		rotated := strings.Replace(keyLine("a.b"), testPub, testPub+"NEW", 1)
		install(t, shell, home, "a.b", rotated)
		if got := authorized(t, home); len(got) != 1 || got[0] != rotated {
			t.Errorf("%s: want only the new line after a rotation, got %q", shell, got)
		}
	}
}

func TestAnotherMacsKeyOfTheSameNameKeepsItsLine(t *testing.T) {
	for _, shell := range shells(t) {
		home := t.TempDir()
		mine, theirs := macLine("web", "mac.0a1b2c"), macLine("web", "mac.ffee00")
		install(t, shell, home, "web", theirs)
		install(t, shell, home, "web", mine)
		install(t, shell, home, "web", mine)
		if got := authorized(t, home); len(got) != 2 || got[0] != theirs || got[1] != mine {
			t.Errorf("%s: want both Macs' lines, got %q", shell, got)
		}
	}
}

func TestALineFromBeforeTheMacWasNamedGoesOnlyIfItHoldsThisKey(t *testing.T) {
	mine := keyLine("web")
	f := strings.Fields(mine)
	oldMine := strings.Join(append(f[:len(f)-1:len(f)-1], "secondkey-key-web"), " ")
	oldTheirs := "restrict " + testPub + "OTHER secondkey-key-web"
	for _, shell := range shells(t) {
		home := t.TempDir()
		if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), []byte(oldTheirs+"\n"+oldMine+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		install(t, shell, home, "web", mine)
		if got := authorized(t, home); len(got) != 2 || got[0] != oldTheirs || got[1] != mine {
			t.Errorf("%s: want the other person's old line and this Mac's new one, got %q", shell, got)
		}
	}
}

func TestOtherLinesInTheFileAreLeftAsTheyWere(t *testing.T) {
	// Lines a pattern, a number comparison or a backslash escape could confuse with the mark.
	others := []string{
		"ssh-ed25519 AAAAC3 someone@laptop",
		"",
		"# a comment",
		"ssh-ed25519 AAAAC3 secondkey-key-1e2x",
		"ssh-ed25519 AAAAC3 xsecondkey-key-1e2",
		"ssh-ed25519 AAAAC3 secondkey-key-100",
		`ssh-ed25519 AAAAC3 back\slash`,
		"ssh-ed25519 AAAAC3 no-comment-and-no-new-line-at-the-end",
	}
	for _, shell := range shells(t) {
		home := t.TempDir()
		if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), []byte(strings.Join(others, "\n")), 0o600); err != nil {
			t.Fatal(err)
		}
		// 1e2 and 100 are the same number and different names.
		install(t, shell, home, "1e2", keyLine("1e2"))
		install(t, shell, home, "1e2", keyLine("1e2"))
		got := authorized(t, home)
		want := append(append([]string{}, others...), keyLine("1e2"))
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("%s: got\n%s\nwant\n%s", shell, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

func TestAnEmptyFileAndNoFileBothWork(t *testing.T) {
	for _, shell := range shells(t) {
		home := t.TempDir()
		install(t, shell, home, "fleet", keyLine("fleet"))
		if got := authorized(t, home); len(got) != 1 {
			t.Errorf("%s: no file: got %q", shell, got)
		}
		if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		install(t, shell, home, "fleet", keyLine("fleet"))
		if got := authorized(t, home); len(got) != 1 {
			t.Errorf("%s: empty file: got %q", shell, got)
		}
		info, err := os.Stat(filepath.Join(home, ".ssh", "authorized_keys"))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: the file should be the user's alone: %v %v", shell, info.Mode(), err)
		}
	}
}

func TestHostileNamesUsersAndLinesAreRefused(t *testing.T) {
	good := keyLine("fleet")
	mark := strings.Fields(good)[len(strings.Fields(good))-1]
	cases := []struct {
		what                     string
		users                    []string
		key, line, comment, host string
	}{
		{"a key name with a new line", []string{"root"}, "fleet\nrm -rf /", good, mark, "box"},
		{"a key name with a quote", []string{"root"}, "fleet'", good, mark, "box"},
		{"a key name with a space", []string{"root"}, "fleet x", good, mark, "box"},
		{"an empty key name", []string{"root"}, "", good, mark, "box"},
		{"a host name with a new line", []string{"root"}, "fleet", good, mark, "box\nrm -rf /"},
		{"a host name with a command", []string{"root"}, "fleet", good, mark, "$(reboot)"},
		{"a user with a command", []string{"root", "$(reboot)"}, "fleet", good, mark, "box"},
		{"a user with a semicolon", []string{"root;reboot"}, "fleet", good, mark, "box"},
		{"a user with a space", []string{"root reboot"}, "fleet", good, mark, "box"},
		{"a user that is an option", []string{"-R"}, "fleet", good, mark, "box"},
		{"a user that is the last directory", []string{"-"}, "fleet", good, mark, "box"},
		{"a user that is a path", []string{"../etc"}, "fleet", good, mark, "box"},
		{"an empty user", []string{""}, "fleet", good, mark, "box"},
		{"a comment with a quote", []string{"root"}, "fleet", testPub + " x'", "x'", "box"},
		{"a comment with a space", []string{"root"}, "fleet", testPub + " x y", "x y", "box"},
		{"a comment with a tab", []string{"root"}, "fleet", testPub + " x\ty", "x\ty", "box"},
		{"a comment with a new line", []string{"root"}, "fleet", testPub + " x\ny", "x\ny", "box"},
		{"an empty comment", []string{"root"}, "fleet", testPub, "", "box"},
		{"a line with a quote", []string{"root"}, "fleet", "command='reboot' " + good, mark, "box"},
		{"a line with a new line", []string{"root"}, "fleet", "ssh-ed25519 AAAA evil\n" + good, mark, "box"},
		{"a line with a carriage return", []string{"root"}, "fleet", "ssh-ed25519 AAAA evil\r" + good, mark, "box"},
		{"a line that does not end with the comment", []string{"root"}, "fleet", testPub + " other", "secondkey-key-fleet", "box"},
		{"a line that is only the comment", []string{"root"}, "fleet", "secondkey-key-fleet", "secondkey-key-fleet", "box"},
	}
	for _, c := range cases {
		if script, err := UsersKeyScript(c.users, c.key, c.line, c.comment, c.host); err == nil {
			t.Errorf("%s was let into the script:\n%s", c.what, script)
		}
	}
	// A backslash in the mark is odd and harmless: it is compared as it is written.
	if _, err := UsersKeyScript([]string{"root", "_svc", "a.b-c"}, "a.b", testPub+` a\b`, `a\b`, "box-1.example"); err != nil {
		t.Errorf("plain names were refused: %v", err)
	}
}

// remove runs the script that takes this Mac's line for a key off, as install does.
func remove(t *testing.T, shell, home, line string) string {
	t.Helper()
	me, err := user.Current()
	if err != nil || !plainName(me.Username) {
		t.Skipf("no plain user name to run the script as: %v", err)
	}
	f := strings.Fields(line)
	key := strings.TrimPrefix(strings.SplitN(f[len(f)-1], "@", 2)[0], "secondkey-key-")
	script, err := UsersKeyRemoveScript([]string{me.Username}, key, f[len(f)-1], f[len(f)-2], "box")
	if err != nil {
		t.Fatal(err)
	}
	script = strings.Replace(script, `home=$(eval echo "~$u")`, "home='"+home+"'", 1)
	cmd := exec.Command(shell)
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s\n%s", shell, err, out, script)
	}
	return string(out)
}

func TestRemovingAKeyTakesOnlyThisMacsLineForIt(t *testing.T) {
	mine := macLine("web", "mac.0a1b2c")
	f := strings.Fields(mine)
	oldMine := strings.Join(append(f[:len(f)-1:len(f)-1], "secondkey-key-web"), " ")
	keep := []string{
		"ssh-ed25519 AAAAC3 someone@laptop",
		macLine("web", "mac.ffee00"),
		macLine("web2", "mac.0a1b2c"),
		"restrict " + testPub + "OTHER secondkey-key-web",
	}
	for _, shell := range shells(t) {
		home := t.TempDir()
		if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
			t.Fatal(err)
		}
		all := append(append([]string{}, keep...), mine, oldMine)
		if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), []byte(strings.Join(all, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if out := remove(t, shell, home, mine); !strings.Contains(out, "line removed") {
			t.Errorf("%s: says %q", shell, out)
		}
		if got := authorized(t, home); strings.Join(got, "\n") != strings.Join(keep, "\n") {
			t.Errorf("%s: got\n%s\nwant\n%s", shell, strings.Join(got, "\n"), strings.Join(keep, "\n"))
		}
		if out := remove(t, shell, home, mine); !strings.Contains(out, "no line of this key") {
			t.Errorf("%s: a second run says %q", shell, out)
		}
	}
}

func TestTheRemovalScriptRefusesWhatIsNotAMarkOrAKey(t *testing.T) {
	for _, c := range []struct{ what, key, mark, blob string }{
		{"a mark of another key", "web", "secondkey-key-db@mac.0a1b2c", "AAAA"},
		{"a mark with no Mac", "web", "secondkey-key-web", "AAAA"},
		{"a mark with a quote", "web", "secondkey-key-web@mac'x", "AAAA"},
		{"a key with a quote", "web", "secondkey-key-web@mac.0a1b2c", "AA'AA"},
		{"a key with a space", "web", "secondkey-key-web@mac.0a1b2c", "AA AA"},
		{"no key", "web", "secondkey-key-web@mac.0a1b2c", ""},
	} {
		if script, err := UsersKeyRemoveScript([]string{"root"}, c.key, c.mark, c.blob, "box"); err == nil {
			t.Errorf("%s was let into the script:\n%s", c.what, script)
		}
	}
}
