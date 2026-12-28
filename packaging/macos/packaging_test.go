// Package macos holds tests of the scripts that install SecondKey and build its releases. They
// run the scripts themselves, with a release key made for the test, a release in a temporary
// folder, and stand-ins for sudo, the installer and root's home: nothing here is root, and
// nothing is installed.
package macos

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func write(t *testing.T, path, text string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
}

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
}

// site is a docs site's install.sh and a place with releases, both made here.
type site struct {
	t    *testing.T
	dir  string
	key  string
	path string // the install.sh
}

func newSite(t *testing.T, least string) *site {
	t.Helper()
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		t.Skip("install.sh is for Macs with Apple silicon")
	}
	s := &site{t: t, dir: t.TempDir()}
	s.key = filepath.Join(s.dir, "key")
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", s.key)
	text := read(t, "install.sh")
	for _, part := range []string{"'@SIGNERS@'", "'@LEAST@'", "/var/root/", "installer -pkg", "/Library/SecondKey/VERSION"} {
		if !strings.Contains(text, part) {
			t.Fatalf("install.sh has no %s", part)
		}
	}
	text = strings.NewReplacer(
		"'@SIGNERS@'", "'secondkey-release "+strings.TrimSpace(read(t, s.key+".pub"))+"'",
		"'@LEAST@'", "'"+least+"'",
		// Root's own folder and the installer, as you.
		"/var/root/", s.dir+"/root/",
		"installer -pkg", s.dir+"/installer -pkg",
		"/Library/SecondKey/VERSION", s.dir+"/installed-version",
	).Replace(text)
	s.path = filepath.Join(s.dir, "install.sh")
	write(t, s.path, text, 0o755)
	write(t, filepath.Join(s.dir, "root", "keep"), "", 0o600)
	write(t, filepath.Join(s.dir, "installer"), "#!/bin/sh\ncp \"$2\" "+s.dir+"/installed\n", 0o755)
	s.sudo("")
	return s
}

// sudo makes the stand-in for sudo. before runs while a person would type the password, with the
// downloaded package and its folder in $pkg and $tmp.
func (s *site) sudo(before string) {
	write(s.t, filepath.Join(s.dir, "bin", "sudo"), "#!/bin/bash\npkg=${!#}; tmp=$(dirname \"$pkg\")\n"+before+"\nexec \"$@\"\n", 0o755)
}

func (s *site) sign(path string) {
	_ = os.Remove(path + ".sig")
	run(s.t, "ssh-keygen", "-q", "-Y", "sign", "-f", s.key, "-n", "secondkey-release", path)
}

// release puts a signed release in place, as the newest one.
func (s *site) release(version, pkg string) {
	d := filepath.Join(s.dir, "releases", "download", "v"+version)
	write(s.t, filepath.Join(d, "SecondKey-"+version+".pkg"), pkg, 0o644)
	manifest := fmt.Sprintf("{\"version\": \"%s\", \"pkg\": \"SecondKey-%s.pkg\", \"sha256\": \"%x\"}\n", version, version, sha256.Sum256([]byte(pkg)))
	for _, p := range []string{filepath.Join(d, "SecondKey-"+version+".json"), filepath.Join(s.dir, "releases", "latest", "download", "latest.json")} {
		write(s.t, p, manifest, 0o644)
		s.sign(p)
	}
}

// install runs the script as `curl | sh` does, from standard input, and returns what it said and
// what was installed.
func (s *site) install(args ...string) (said, installed string) {
	s.t.Helper()
	cmd := exec.Command("sh", append([]string{"-s", "--"}, args...)...)
	script, err := os.Open(s.path)
	if err != nil {
		s.t.Fatal(err)
	}
	defer script.Close()
	cmd.Stdin = script
	cmd.Env = append(os.Environ(), "SECONDKEY_RELEASES=file://"+s.dir+"/releases", "PATH="+s.dir+"/bin:"+os.Getenv("PATH"))
	out, _ := cmd.CombinedOutput()
	b, _ := os.ReadFile(filepath.Join(s.dir, "installed"))
	if left, _ := os.ReadDir(filepath.Join(s.dir, "root")); len(left) != 1 {
		s.t.Errorf("root's folder for the package was left behind: %v", left)
	}
	return string(out), string(b)
}

func has(t *testing.T, text, part string) {
	t.Helper()
	if !strings.Contains(text, part) {
		t.Errorf("no %q in:\n%s", part, text)
	}
}

func TestInstallInstallsTheNewestSignedRelease(t *testing.T) {
	s := newSite(t, "1.2.0")
	s.release("1.2.0", "the package")
	said, got := s.install()
	if got != "the package" {
		t.Errorf("installed %q", got)
	}
	// The last lines: the script is read from standard input, and root must not eat the rest.
	has(t, said, "SecondKey 1.2.0 is installed")
}

func TestInstallRefusesAPackageChangedWhileThePasswordIsTyped(t *testing.T) {
	s := newSite(t, "")
	s.release("1.2.0", "the package")
	s.sudo(`echo evil > "$pkg"`)
	said, got := s.install()
	if got != "" {
		t.Errorf("installed %q", got)
	}
	has(t, said, "the package was changed after it was downloaded: nothing installed")
}

func TestInstallRefusesAPackageChangedTogetherWithTheManifestAndTheKey(t *testing.T) {
	s := newSite(t, "")
	s.release("1.2.0", "the package")
	// A program of yours may change every file the check left, and make a key of its own.
	s.sudo(`echo evil > "$pkg"
ssh-keygen -q -t ed25519 -N "" -f "$tmp/k"
echo "secondkey-release $(cat "$tmp/k.pub")" > "$tmp/signers"
printf '{"version": "1.2.0", "pkg": "SecondKey-1.2.0.pkg", "sha256": "%s"}\n' "$(shasum -a 256 "$pkg" | cut -d" " -f1)" > "$tmp/manifest"
rm -f "$tmp/manifest.sig"; ssh-keygen -q -Y sign -f "$tmp/k" -n secondkey-release "$tmp/manifest"`)
	if _, got := s.install(); got != "" {
		t.Errorf("installed %q", got)
	}
}

func TestInstallRefusesAnOldReleaseOfferedAsTheNewest(t *testing.T) {
	s := newSite(t, "1.10.0")
	s.release("1.9.0", "the old package")
	said, got := s.install()
	if got != "" {
		t.Errorf("installed %q", got)
	}
	has(t, said, "the newest release offered is 1.9.0, but 1.10.0 is out already: nothing installed")
	// Asked for by name it is installed, and the step back is said.
	said, got = s.install("--version", "1.9.0")
	if got != "the old package" {
		t.Errorf("installed %q with --version", got)
	}
	has(t, said, "You asked for SecondKey 1.9.0. Version 1.10.0 is out")
}

func TestInstallDoesNotStepBackFromWhatIsInstalledUnlessAsked(t *testing.T) {
	s := newSite(t, "")
	s.release("1.2.0", "the package")
	write(t, filepath.Join(s.dir, "installed-version"), "1.3.0\n", 0o644)
	said, got := s.install()
	if got != "" {
		t.Errorf("installed %q", got)
	}
	has(t, said, "nothing to do")
	said, got = s.install("--version", "1.2.0")
	if got != "the package" {
		t.Errorf("installed %q with --version", got)
	}
	has(t, said, "steps back from SecondKey 1.3.0")
}

func TestTheAppAndInstallShHaveRootDoTheSame(t *testing.T) {
	in := regexp.MustCompile(`(?s)\nAS_ROOT='(.*?)'\n`).FindStringSubmatch(read(t, "install.sh"))
	app := regexp.MustCompile(`(?s)static let asRoot = #"""\n(.*?)\n"""#`).FindStringSubmatch(read(t, "../../app/macos/Update.swift"))
	if in == nil || app == nil || in[1] != app[1] {
		t.Error("AS_ROOT in install.sh and Update.asRoot in app/macos/Update.swift must be the same text")
	}
}

// pagesStep is the script of the Pages workflow that puts the site together.
func pagesStep(t *testing.T) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)- name: Put the site together\n        run: \|\n(.*?)\n      - uses:`).FindStringSubmatch(read(t, "../../.github/workflows/pages.yml"))
	if m == nil {
		t.Fatal("pages.yml has no step that puts the site together")
	}
	return regexp.MustCompile(`(?m)^          `).ReplaceAllString(m[1], "")
}

func TestThePagesWorkflowWritesTheNewestReleaseIntoInstallSh(t *testing.T) {
	step := pagesStep(t)
	for _, c := range []struct{ name, pages, tags, want string }{
		{"the pages name the newest release", "1.10.0", "v1.9.0 v1.10.0 v1.2.0", "1.10.0"},
		{"pages pushed before their release", "1.11.0", "v1.9.0 v1.10.0", "1.10.0"},
		{"a tag whose pages are not out yet", "1.9.0", "v1.9.0 v1.10.0", "1.9.0"},
		{"no release yet", "1.0.0", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir+"/site/quickstart.html", "download/v"+c.pages+"/SecondKey-"+c.pages+".pkg", 0o644)
			write(t, dir+"/packaging/macos/install.sh", read(t, "install.sh"), 0o644)
			write(t, dir+"/packaging/macos/release-signers", read(t, "release-signers"), 0o644)
			lines := ""
			for _, tag := range strings.Fields(c.tags) {
				lines += "0000 refs/tags/" + tag + "\n"
			}
			write(t, dir+"/bin/git", "#!/bin/sh\ncat <<'E'\n"+lines+"E\n", 0o755)
			cmd := exec.Command("bash", "-e", "-c", step)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "PATH="+dir+"/bin:"+os.Getenv("PATH"))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			got := read(t, dir+"/_site/install.sh")
			has(t, got, "\nLEAST='"+c.want+"'\n")
			has(t, got, "\nSIGNERS='secondkey-release ")
		})
	}
}

func TestAReleaseIsBuiltFromTheCommitAndNothingElse(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		run(t, "git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
	}
	write(t, dir+"/packaging/macos/build-commit.sh", read(t, "build-commit.sh"), 0o755)
	// In the place of the real build, which takes a minute: what it would have compiled.
	write(t, dir+"/packaging/macos/build-pkg.sh", "#!/bin/bash\nset -e\ncd \"$(dirname \"$0\")/../..\"\nmkdir -p dist\ncat cmd/*.go > \"dist/SecondKey-$1.pkg\"\n", 0o755)
	write(t, dir+"/go.mod", "module x\n\ngo 1.27\n\ntoolchain "+goVersion(t)+"\n", 0o644)
	write(t, dir+"/cmd/main.go", "committed\n", 0o644)
	git("init", "-q")
	git("add", "-A")
	git("commit", "-q", "-m", "x")
	write(t, dir+"/cmd/extra.go", "nobody committed this\n", 0o644)
	write(t, dir+"/cmd/main.go", "changed since\n", 0o644)

	out, err := exec.Command(dir+"/packaging/macos/build-commit.sh", "HEAD", "1.2.3").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := read(t, dir+"/dist/SecondKey-1.2.3.pkg"); got != "committed\n" {
		t.Errorf("the package holds %q", got)
	}
	has(t, string(out), "cmd/extra.go")

	write(t, dir+"/go.mod", "module x\n\ngo 1.27\n\ntoolchain go1.99.0\n", 0o644)
	git("add", "go.mod")
	git("commit", "-q", "-m", "y")
	cmd := exec.Command(dir+"/packaging/macos/build-commit.sh", "HEAD", "1.2.4")
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local")
	out, err = cmd.CombinedOutput()
	if err == nil {
		t.Error("a release was built with a Go older than go.mod asks for")
	}
	has(t, string(out), "a release needs Go 1.99.0 or later")
	has(t, read(t, "release.sh"), "\n  packaging/macos/build-commit.sh \"$SHA\" \"$VERSION\"\n")
}

func goVersion(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "env", "GOVERSION").Output()
	if err != nil {
		t.Skip("no go command: ", err)
	}
	return strings.Fields(string(out))[0]
}

func TestTheScriptsForRootUseNoProgramFromYourPath(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("the scripts are for a Mac")
	}
	for _, script := range []string{"setup.sh", "service.sh"} {
		dir := t.TempDir()
		for _, p := range []string{"uname", "id", "dirname", "awk", "sed", "dscl"} {
			write(t, dir+"/bin/"+p, "#!/bin/sh\necho "+p+" >> "+dir+"/ran\nexec /usr/bin/"+p+" \"$@\"\n", 0o755)
		}
		// Not root, so it stops early; the first checks have run programs by then.
		cmd := exec.Command("/bin/bash", script, "nothing")
		cmd.Env = append(os.Environ(), "PATH="+dir+"/bin:"+os.Getenv("PATH"))
		out, _ := cmd.CombinedOutput()
		has(t, string(out), "sudo")
		if b, err := os.ReadFile(dir + "/ran"); err == nil {
			t.Errorf("%s ran programs from your PATH: %s", script, b)
		}
	}
}

func TestTheScriptsForRootReadNoStartUpFileOfYours(t *testing.T) {
	for _, script := range []string{"setup.sh", "service.sh"} {
		for i, line := range strings.Split(read(t, script), "\n") {
			if code, _, _ := strings.Cut(line, "# "); regexp.MustCompile(`\bpython3\b`).MatchString(code) && !strings.Contains(code, "/usr/bin/python3 -I ") {
				t.Errorf("%s:%d runs python without -I, so with your start-up files", script, i+1)
			} else if regexp.MustCompile(`\bcurl `).MatchString(code) && !strings.Contains(code, "curl -q ") {
				t.Errorf("%s:%d runs curl without -q first, so with your .curlrc", script, i+1)
			}
		}
	}
}

func TestWhatRunsAsYouKeepsYourPath(t *testing.T) {
	var lines []string
	for _, l := range strings.Split(read(t, "setup.sh"), "\n") {
		if regexp.MustCompile(`^(USER_PATH=|PATH=|export PATH|as_user\(\)|tailscale_bin\(\))`).MatchString(l) {
			lines = append(lines, l)
		}
	}
	dir := t.TempDir()
	write(t, dir+"/tailscale", "#!/bin/sh\n", 0o755)
	// sudo -H -u WHO COMMAND...
	script := strings.Join(lines, "\n") + `
sudo() { shift 3; "$@"; }
WHO=you
as_user /bin/sh -c 'echo "you: $PATH"'
echo "root: $PATH"
tailscale_bin`
	cmd := exec.Command("/bin/bash", "-c", script)
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	has(t, string(out), "you: "+dir+":/usr/bin:/bin\n")
	has(t, string(out), "root: /usr/bin:/bin:/usr/sbin:/sbin\n")
	has(t, string(out), dir+"/tailscale\n")
}

// function is the text of one of setup.sh's functions, to run it here with stand-ins around it.
func function(t *testing.T, name string) string {
	t.Helper()
	text := read(t, "setup.sh")
	start := strings.Index(text, "\n"+name+"() {")
	if start < 0 {
		t.Fatalf("setup.sh has no function %s", name)
	}
	body := text[start+1:]
	if first, _, _ := strings.Cut(body, "\n"); strings.HasSuffix(first, "}") {
		return first + "\n"
	}
	end := strings.Index(body, "\n}\n")
	if end < 0 {
		t.Fatalf("setup.sh's %s has no end", name)
	}
	return body[:end+3]
}

func bash(t *testing.T, script string) string {
	t.Helper()
	out, err := exec.Command("/bin/bash", "-c", "set -u\n"+script).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return string(out)
}

func TestLocalOnlyPicksThisMacAlsoWhenTailscaleIsReady(t *testing.T) {
	// Nothing may be asked with the flag, whatever Tailscale's state.
	script := func(state, flag string) string {
		return function(t, "want_tailnet") + `
ts_state() { ` + state + `; }
ask() { echo "asked: $2"; exit 3; }
warn() { echo "warned: $1"; }
say() { :; }
LOCAL_ONLY=` + flag + `
if want_tailnet; then echo "site: tailnet"; else echo "site: this Mac only"; fi`
	}
	ready := "TS=/bin/true NAME=mac.example.ts.net TS_WHY="
	has(t, bash(t, script(ready, "y")), "site: this Mac only")
	has(t, bash(t, script(ready, "")), "site: tailnet")

	out := bash(t, script("TS= NAME= TS_WHY=missing", "y"))
	has(t, out, "site: this Mac only")
	if strings.Contains(out, "warned") {
		t.Errorf("--local-only still warns that Tailscale is missing:\n%s", out)
	}
}

func TestASetUpOnThisMacOnlyProposesNoNotification(t *testing.T) {
	// A notification's link leads to the approval site. On localhost no phone opens it, so the
	// answer on Enter is none there, and ntfy where the site is on the tailnet.
	script := func(site, flag string) string {
		return function(t, "site_local") + function(t, "notify_usual") + function(t, "notify_prompt") + `
say() { echo "$1"; }
ask() { echo "asked: $2 [$3]"; eval "$1=\$3"; }
phone() { :; }
pause() { :; }
ntfy_topic() { :; }
ok() { :; }
die() { echo "died: $1"; exit 1; }
C_B= C_0=
PUBLIC=` + site + `
notify_prompt "` + flag + `"
echo "line: $NOTIFY_LINE"`
	}
	here := bash(t, script("http://localhost:8443", ""))
	has(t, here, "asked: Notifications: ntfy, telegram, or none [none]")
	has(t, here, "the menu bar shows a waiting request")
	has(t, here, "line: \n")

	phone := bash(t, script("https://mac.example.ts.net:8443", ""))
	has(t, phone, "asked: Notifications: ntfy, telegram, or none [ntfy]")
	has(t, phone, `line: notify      = ["ntfy"]`)
	if strings.Contains(phone, "menu bar") {
		t.Errorf("a set-up for the phone is told of this Mac only:\n%s", phone)
	}

	// An answer given as a flag stands on this Mac only too.
	has(t, bash(t, script("http://localhost:8443", "ntfy")), `line: notify      = ["ntfy"]`)
}

func TestASetUpOnThisMacOnlyAsksNothingOfAPhone(t *testing.T) {
	// The passkey step on localhost: Safari on this Mac, never the iPhone. The command that
	// enrols reads the terminal; here it is /usr/bin/true with none.
	script := func(site string) string {
		return function(t, "site_local") + function(t, "here") + function(t, "phone") +
			strings.ReplaceAll(function(t, "add_phone"), "</dev/tty", "") + `
say() { echo "$1"; }
bold() { echo "$1"; }
warn() { :; }
die() { echo "died: $1"; exit 1; }
C_B= C_Y= C_0=
CMD=add-passkey SELF=setup.sh AGENT_HOME=/nowhere SK=/usr/bin/true
PUBLIC=` + site + `
add_phone you`
	}
	here := bash(t, script("http://localhost:8443"))
	has(t, here, "On this Mac")
	has(t, here, "Safari on this Mac")
	if strings.Contains(here, "iPhone") || strings.Contains(here, "Face ID") {
		t.Errorf("a set-up with no phone speaks of one:\n%s", here)
	}
	has(t, bash(t, script("https://mac.example.ts.net:8443")), "On your iPhone")
}
