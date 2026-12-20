package hostsetup

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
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
	script = strings.ReplaceAll(script, "/bin/sh ", path(t, shell)+" ")
	cmd := exec.Command(shell)
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s\n%s", shell, err, out, script)
	}
}

func path(t *testing.T, program string) string {
	t.Helper()
	p, err := exec.LookPath(program)
	if err != nil {
		t.Skipf("no %s here", program)
	}
	return p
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
	script = strings.ReplaceAll(script, "/bin/sh ", path(t, shell)+" ")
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

// server plays a server where the script runs as root, with no root: `id` says who is asking by
// FAKE_UID, the tools that become another user change it, and every program that touches a file
// writes down who ran it.
type server struct {
	t     *testing.T
	shell string
	dir   string // the programs the script finds, and nothing else
	homes string
	uid   string
	os    string
}

// The accounts here have nologin, so a tool that is not told a shell has none to run. Those that
// work write their name in the log first.
const become = `[ "$FAKE_UID" = 0 ] || { echo "only root may" >&2; exit 1; }
FAKE_UID=$(id -u "$user") || exit 1; export FAKE_UID; `

const linuxSu = ` >> "$FAKE_LOG"
[ "$1 $2 $3" = "-s $FAKE_SHELL -c" ] && [ $# = 5 ] || { echo "This account is currently not available." >&2; exit 1; }
user=$5; ` + become + `exec "$2" -c "$4"`

var fakes = map[string]string{
	"id": `case "$*" in
-u) echo "$FAKE_UID" ;;
"-u root") echo 0 ;;
"-u deploy") echo 1001 ;;
"-u app") echo 1002 ;;
*) echo "id: no such user" >&2; exit 1 ;;
esac`,
	"uname":   `echo "$FAKE_OS"`,
	"runuser": "echo runuser" + linuxSu,
	"su":      "echo su" + linuxSu,
	"bsd-su": `echo su >> "$FAKE_LOG"
[ "$1 $3" = "-m -c" ] && [ $# = 4 ] || { echo "usage: su [-] [-flm] [login [args]]" >&2; exit 1; }
user=$2; ` + become + `exec "$SHELL" -c "$4"`,
	"sudo": `echo sudo >> "$FAKE_LOG"
[ "$1 $2 $4" = "-n -u --" ] || exit 1
user=$3; ` + become + `shift 4; exec "$@"`,
	"broken-runuser": `exec "$2" -c "$4"`, // stays root
}

var fileTools = []string{"mkdir", "chmod", "touch", "awk", "rm", "mv", "cmp"}

// fakeDir is where the programs are written, once: a Mac looks at every new program before it
// runs it the first time, which takes a while.
var fakeDir string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "hostsetup")
	if err != nil {
		panic(err)
	}
	fakeDir = dir
	for _, name := range fileTools {
		fakes[name] = `echo "$FAKE_UID ` + name + `" >> "$FAKE_LOG"; PATH=$FAKE_PATH; export PATH; exec ` + name + ` "$@"`
	}
	for name, body := range fakes {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			panic(err)
		}
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func newServer(t *testing.T, shell, system string, tools ...string) *server {
	t.Helper()
	s := &server{t: t, shell: path(t, shell), dir: t.TempDir(), homes: t.TempDir(), uid: "0", os: system}
	for _, name := range slices.Concat([]string{"id", "uname"}, fileTools, tools) {
		as := strings.TrimPrefix(strings.TrimPrefix(name, "bsd-"), "broken-")
		if err := os.Symlink(filepath.Join(fakeDir, name), filepath.Join(s.dir, as)); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func (s *server) home(user string) string {
	s.t.Helper()
	h := filepath.Join(s.homes, user)
	if err := os.MkdirAll(h, 0o755); err != nil {
		s.t.Fatal(err)
	}
	return h
}

// run runs a script as the server's root would get it, and returns what it printed, what was
// run as whom, and how it ended.
func (s *server) run(script string) (out string, log []string, err error) {
	s.t.Helper()
	script = strings.Replace(script, `home=$(eval echo "~$u")`, `home="`+s.homes+`/$u"`, 1)
	script = strings.Replace(script, "PATH=$PATH:/usr/sbin:/sbin\n", "", 1)
	script = strings.ReplaceAll(script, "/bin/sh ", s.shell+" ")
	logFile := filepath.Join(s.t.TempDir(), "log")
	cmd := exec.Command(s.shell)
	cmd.Env = []string{"PATH=" + s.dir, "FAKE_PATH=" + os.Getenv("PATH"), "FAKE_SHELL=" + s.shell, "FAKE_UID=" + s.uid, "FAKE_OS=" + s.os, "FAKE_LOG=" + logFile}
	cmd.Stdin = strings.NewReader(script)
	b, err := cmd.CombinedOutput()
	l, _ := os.ReadFile(logFile)
	return string(b), strings.Split(strings.TrimSpace(string(l)), "\n"), err
}

func scripts(t *testing.T, users ...string) (install, remove string) {
	t.Helper()
	line := macLine("web", "mac.0a1b2c")
	f := strings.Fields(line)
	install, err := UsersKeyScript(users, "web", line, f[len(f)-1], "box")
	if err != nil {
		t.Fatal(err)
	}
	remove, err = UsersKeyRemoveScript(users, "web", f[len(f)-1], f[len(f)-2], "box")
	if err != nil {
		t.Fatal(err)
	}
	return install, remove
}

func TestRootTouchesNothingInAnotherUsersHomeItself(t *testing.T) {
	t.Parallel()
	install, remove := scripts(t, "root", "deploy", "app")
	for _, shell := range shells(t) {
		for _, c := range []struct {
			system string
			tools  []string
			uses   string
		}{
			{"Linux", []string{"runuser", "su", "sudo"}, "runuser"}, // Debian, Ubuntu, RHEL
			{"Linux", []string{"su"}, "su"},                         // Alpine
			{"Linux", []string{"sudo"}, "sudo"},
			{"Darwin", []string{"bsd-su", "sudo"}, "sudo"},
			{"FreeBSD", []string{"bsd-su"}, "su"},
		} {
			name := shell + " on " + c.system + " with " + strings.Join(c.tools, ", ")
			s := newServer(t, shell, c.system, c.tools...)
			for _, u := range []string{"root", "deploy", "app"} {
				s.home(u)
			}
			out, log, err := s.run(install)
			if err != nil || out != "" {
				t.Fatalf("%s: %v\n%s\n%s", name, err, out, install)
			}
			checkWho(t, name, log, c.uses)
			for _, u := range []string{"root", "deploy", "app"} {
				if got := authorized(t, s.home(u)); len(got) != 1 || got[0] != macLine("web", "mac.0a1b2c") {
					t.Errorf("%s: %s has %q", name, u, got)
				}
				for file, mode := range map[string]os.FileMode{".ssh": 0o700, ".ssh/authorized_keys": 0o600} {
					if st, err := os.Stat(filepath.Join(s.home(u), file)); err != nil || st.Mode().Perm() != mode {
						t.Errorf("%s: %s of %s is %v, %v", name, file, u, st, err)
					}
				}
			}
			out, log, err = s.run(remove)
			if want := "root: line removed\ndeploy: line removed\napp: line removed\n"; err != nil || out != want {
				t.Fatalf("%s: the removal said %q, %v", name, out, err)
			}
			checkWho(t, name, log, c.uses)
			if out, _, err := s.run(remove); err != nil || strings.Count(out, "no line of this key") != 3 {
				t.Errorf("%s: a second removal said %q, %v", name, out, err)
			}
		}
	}
}

// checkWho reads a run's log: the work in root's home comes first and is root's, and after the
// tool became a user, nothing more is done as root.
func checkWho(t *testing.T, name string, log []string, tool string) {
	t.Helper()
	became := 0
	for _, l := range log {
		switch {
		case l == tool:
			became++
		case !strings.Contains(l, " "):
			t.Errorf("%s: it used %s, not %s", name, l, tool)
		case became > 0 && strings.HasPrefix(l, "0 "):
			t.Errorf("%s: root ran %q for another user", name, l)
		}
	}
	if became != 2 {
		t.Errorf("%s: it became a user %d times, want 2: %q", name, became, log)
	}
}

func TestWithNoWayToBecomeTheUserNothingIsDoneForThem(t *testing.T) {
	for _, shell := range shells(t) {
		for _, c := range []struct {
			what  string
			tools []string
			want  string
		}{
			{"there is no tool", nil, "no runuser, su or sudo here to become deploy"},
			{"the tool leaves it root", []string{"broken-runuser"}, "could not become deploy"},
		} {
			s := newServer(t, shell, "Linux", c.tools...)
			s.home("root")
			link := filepath.Join(s.home("deploy"), ".ssh")
			if err := os.Symlink(t.TempDir(), link); err != nil {
				t.Fatal(err)
			}
			install, remove := scripts(t, "deploy", "root")
			out, log, err := s.run(install)
			if err == nil || !strings.Contains(out, c.want) || !strings.Contains(out, "not done for deploy\n") {
				t.Errorf("%s: %s: %v, %q", shell, c.what, err, out)
			}
			// The other user is still served.
			if got := authorized(t, s.home("root")); len(got) != 1 {
				t.Errorf("%s: %s: root has %q; log %q", shell, c.what, got, log)
			}
			if files, _ := os.ReadDir(link + "/"); len(files) != 0 {
				t.Errorf("%s: %s: root wrote %v through deploy's link", shell, c.what, files)
			}
			if out, _, err := s.run(remove); err == nil || !strings.Contains(out, c.want) {
				t.Errorf("%s: %s: the removal: %v, %q", shell, c.what, err, out)
			}
		}
	}
}

func TestAnAccountWithNoHomeOrThatIsNotThereIsNamed(t *testing.T) {
	for _, shell := range shells(t) {
		s := newServer(t, shell, "Linux", "runuser")
		s.home("app")
		install, _ := scripts(t, "ghost", "deploy", "app")
		out, _, err := s.run(install)
		if err == nil || !strings.Contains(out, "no such user") || !strings.Contains(out, "deploy: there is no home folder") ||
			!strings.Contains(out, "not done for ghost deploy\n") {
			t.Errorf("%s: %v, %q", shell, err, out)
		}
		if got := authorized(t, s.home("app")); len(got) != 1 {
			t.Errorf("%s: app has %q", shell, got)
		}
	}
}

func TestAnotherUserThanTheOneNamedIsToldToBeRoot(t *testing.T) {
	s := newServer(t, "sh", "Linux", "runuser")
	s.uid = "1002"
	s.home("deploy")
	install, _ := scripts(t, "deploy")
	if out, _, err := s.run(install); err == nil || !strings.Contains(out, "run this as root, or as deploy") {
		t.Errorf("%v, %q", err, out)
	}
}

func TestALinkInTheWayOfTheNewFileIsTakenAwayNotFollowed(t *testing.T) {
	for _, shell := range shells(t) {
		home := t.TempDir()
		other := filepath.Join(t.TempDir(), "other")
		if err := os.WriteFile(other, []byte("as it was\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
			t.Fatal(err)
		}
		plant := func() {
			if err := os.Symlink(other, filepath.Join(home, ".ssh", "authorized_keys.new")); err != nil {
				t.Fatal(err)
			}
		}
		plant()
		install(t, shell, home, "web", keyLine("web"))
		plant()
		remove(t, shell, home, keyLine("web"))
		if b, _ := os.ReadFile(other); string(b) != "as it was\n" {
			t.Errorf("%s: the file the link led to is now %q", shell, b)
		}
		if st, _ := os.Stat(other); st.Mode().Perm() != 0o644 {
			t.Errorf("%s: its mode is now %v", shell, st.Mode())
		}
	}
}
