package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// fakeProcs replaces the process table for a test.
func fakeProcs(t *testing.T, ps ...proc) {
	t.Helper()
	table := map[int]proc{}
	for _, p := range ps {
		table[p.pid] = p
	}
	old := readProc
	readProc = func(pid int) (proc, error) {
		if p, ok := table[pid]; ok {
			return p, nil
		}
		return proc{}, errors.New("no such process")
	}
	t.Cleanup(func() { readProc = old })
}

const me = 501

// T3 Code starts one agent per thread, and the agent runs each command in a shell of its own.
var t3 = []proc{
	{pid: 900, ppid: 800, uid: me, start: 9, name: "secondkey", path: "/Library/SecondKey/bin/secondkey"},
	{pid: 800, ppid: 700, uid: me, start: 8, name: "zsh", path: "/bin/zsh"},
	{pid: 700, ppid: 600, uid: me, start: 7, name: "2.1.330", path: "/Users/me/.local/share/claude/versions/2.1.330"},
	{pid: 600, ppid: 500, uid: me, start: 6, name: "T3 Code (Beta)", path: "/Applications/T3 Code (Beta).app/Contents/MacOS/T3 Code (Beta)"},
	{pid: 500, ppid: 1, uid: me, start: 5, name: "T3 Code (Beta)", path: "/Applications/T3 Code (Beta).app/Contents/MacOS/T3 Code (Beta)"},
}

// In Terminal, a tab is login (root's) and then the person's shell.
var terminal = []proc{
	{pid: 930, ppid: 920, uid: me, start: 93, name: "secondkey", path: "/Library/SecondKey/bin/secondkey"},
	{pid: 920, ppid: 910, uid: me, start: 92, name: "claude", path: "/opt/homebrew/bin/claude"},
	{pid: 910, ppid: 905, uid: me, start: 91, name: "zsh", path: "/bin/zsh"},
	{pid: 905, ppid: 400, uid: 0, start: 90, name: "login", path: "/usr/bin/login"},
	{pid: 400, ppid: 1, uid: me, start: 4, name: "Terminal", path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"},
}

func TestInAnAppTheSessionIsTheAgentTheAppStarted(t *testing.T) {
	a, err := findAnchor(t3, ScopeSession)
	if err != nil || a.pid != 700 || a.start != 7 {
		t.Fatalf("anchor %+v, %v; want the agent, 700", a, err)
	}
	if a.label != "claude (process 700) in T3 Code (Beta)" {
		t.Errorf("the approver would read %q", a.label)
	}
}

func TestInATerminalTheSessionIsTheTabsShell(t *testing.T) {
	a, err := findAnchor(terminal, "")
	if err != nil || a.pid != 910 || a.scope != ScopeSession {
		t.Fatalf("anchor %+v, %v; want the tab's shell, 910", a, err)
	}
	if a.label != "zsh (process 910) in Terminal" {
		t.Errorf("the approver would read %q", a.label)
	}
}

func TestTheAppIsItsOutermostProcess(t *testing.T) {
	a, err := findAnchor(t3, ScopeApp)
	if err != nil || a.pid != 500 || a.label != "T3 Code (Beta)" {
		t.Fatalf("anchor %+v, %v; want the app's main process, 500", a, err)
	}
	// An app's helper is the app, wherever it sits inside the bundle.
	code := []proc{
		{pid: 3, ppid: 2, uid: me, start: 3, path: "/bin/zsh"},
		{pid: 2, ppid: 1, uid: me, start: 2, path: "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper"},
	}
	if a, err := findAnchor(code, ScopeApp); err != nil || a.pid != 2 || a.label != "Visual Studio Code" {
		t.Fatalf("anchor %+v, %v", a, err)
	}
	if a, err := findAnchor(code, ScopeSession); err != nil || a.pid != 3 || !strings.HasSuffix(a.label, "in Visual Studio Code") {
		t.Fatalf("session anchor %+v, %v", a, err)
	}
}

func TestAProgramFromInsideAnAppThatAShellStartedIsNotAnApp(t *testing.T) {
	// Homebrew's python3 runs from inside a Python.app. Started from a shell, it is a tool.
	py := []proc{
		{pid: 950, ppid: 940, uid: me, start: 95, path: "/Library/SecondKey/bin/secondkey"},
		{pid: 940, ppid: 800, uid: me, start: 94, path: "/opt/homebrew/Cellar/python@3.13/3.13.1/Frameworks/Python.framework/Versions/3.13/Resources/Python.app/Contents/MacOS/Python"},
	}
	chain := append(py, t3[1:]...)
	a, err := findAnchor(chain, ScopeSession)
	if err != nil || a.pid != 700 {
		t.Fatalf("anchor %+v, %v; want the agent, 700, above python", a, err)
	}
	if a, err := findAnchor(chain, ScopeApp); err != nil || a.pid != 500 {
		t.Fatalf("app anchor %+v, %v; want T3 Code, not Python", a, err)
	}
}

func TestAToolAnAppShipsIsNotTheApp(t *testing.T) {
	tool := []proc{
		{pid: 3, ppid: 2, uid: me, start: 3, path: "/bin/zsh"},
		{pid: 2, ppid: 1, uid: me, start: 2, path: "/Applications/Claude.app/Contents/Resources/claude"},
	}
	a, err := findAnchor(tool, ScopeSession)
	if err != nil || a.pid != 2 {
		t.Fatalf("anchor %+v, %v; the tool is part of the session", a, err)
	}
	if _, err := findAnchor(tool, ScopeApp); err == nil {
		t.Fatal("a program outside any app's Contents/MacOS counted as an app")
	}
}

func TestAnyProgramNeedsNoAnchor(t *testing.T) {
	a, err := findAnchor(t3, ScopeAny)
	if err != nil || a != nil {
		t.Fatalf("anchor %+v, %v", a, err)
	}
	if !a.covers(nil) || !a.alive() || a.describe() != "any program" {
		t.Fatal("no anchor must mean any program")
	}
	if _, err := findAnchor(nil, ScopeSession); err == nil {
		t.Fatal("an unknown asker got an anchor")
	}
	if _, err := findAnchor(t3, "everyone"); err == nil {
		t.Fatal("an unknown scope was taken")
	}
}

func TestOnlyProgramsUnderTheAnchorAreCovered(t *testing.T) {
	a, _ := findAnchor(t3, ScopeSession)
	sshInIt := append([]proc{{pid: 990, ppid: 800, uid: me, start: 99}}, t3[1:]...)
	if !a.covers(sshInIt) {
		t.Error("ssh from a shell the agent started is refused")
	}
	// Another thread of the same app: its own agent, beside this one.
	other := []proc{
		{pid: 991, ppid: 710, uid: me, start: 99},
		{pid: 710, ppid: 600, uid: me, start: 71},
		t3[3], t3[4],
	}
	if a.covers(other) {
		t.Error("another agent in the same app may use a key unlocked for one")
	}
	// A program whose parent quit belongs to launchd, not to the anchor.
	if a.covers([]proc{{pid: 992, ppid: 1, uid: me, start: 99}}) {
		t.Error("an orphan may use the key")
	}
	// The same id, given to a new process after the anchor quit.
	reused := append([]proc{{pid: 993, ppid: 700, uid: me, start: 99}, {pid: 700, ppid: 600, uid: me, start: 70}}, t3[3:]...)
	if a.covers(reused) {
		t.Error("a process that got the anchor's id later counts as the anchor")
	}
	if app, _ := findAnchor(t3, ScopeApp); !app.covers(other) {
		t.Error("an unlock for the app refuses another of its agents")
	}
}

func TestAnAnchorIsAliveOnlyWhileTheSameProcessRuns(t *testing.T) {
	a := &anchor{pid: 700, start: 7, scope: ScopeSession, label: "claude"}
	fakeProcs(t, t3...)
	if !a.alive() {
		t.Fatal("a running anchor reads as gone")
	}
	fakeProcs(t, proc{pid: 700, ppid: 1, uid: me, start: 70})
	if a.alive() {
		t.Fatal("another process with the anchor's id kept the key unlocked")
	}
	fakeProcs(t)
	if a.alive() {
		t.Fatal("an anchor that quit kept the key unlocked")
	}
}

func TestAProgramsNameCannotHideItsProcessOrItsApp(t *testing.T) {
	chain := func(file, app string) []proc {
		return []proc{
			{pid: 910, ppid: 400, uid: me, start: 91, name: "x", path: "/tmp/" + file},
			{pid: 400, ppid: 1, uid: me, start: 4, path: "/Applications/" + app + ".app/Contents/MacOS/x"},
		}
	}
	const facts = " (process 910) in Terminal"
	for _, c := range []struct{ file, app, want string }{
		{"claude (process 4121) in T3 Code" + strings.Repeat(" ", 160), "Terminal", "claude (process 4121) in T3 Code" + facts},
		{strings.Repeat("x", 250), "Terminal", strings.Repeat("x", 77) + "…" + facts},
		{strings.Repeat("é", 120), "Terminal", strings.Repeat("é", 38) + "…" + facts},
		{"ev\u202eil\u2066\u200b\x1b[2K\u2028x", "Terminal", "evil[2K x" + facts},
		{"evil\nscope\nany", "Terminal", "evil scope any" + facts},
		{"\u202e", "Terminal", "a program with no name" + facts},
		{"a", strings.Repeat("y", 250), "a (process 910) in " + strings.Repeat("y", 77) + "…"},
		{strings.Repeat("x", 250), strings.Repeat("y", 250), strings.Repeat("x", 77) + "… (process 910) in " + strings.Repeat("y", 77) + "…"},
	} {
		procs := chain(c.file, c.app)
		a, err := findAnchor(procs, ScopeSession)
		if err != nil || a.pid != 910 {
			t.Fatalf("%q: %+v, %v", c.file, a, err)
		}
		if a.label != c.want {
			t.Errorf("the approver would read %q, want %q", a.label, c.want)
		}
		fakeProcs(t, procs...)
		if got := a.describe(); got != a.label {
			t.Errorf("on the Mac it reads %q, and the approver read %q", got, a.label)
		}
		app, err := findAnchor(procs, ScopeApp)
		if err != nil {
			t.Fatal(err)
		}
		// The signer checks the label by this rule and signs the text as it came.
		for _, l := range []string{a.label, app.label} {
			if err := wire.ValidScope("session", l); err != nil {
				t.Errorf("the signer refuses %q: %v", l, err)
			}
		}
	}
}

func TestAProgramOutsideTheUnlocksProgramCannotSign(t *testing.T) {
	fakeProcs(t, append(t3, proc{pid: 990, ppid: 800, uid: me, start: 99}, proc{pid: 995, ppid: 1, uid: me, start: 98})...)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	a, _, _ := testAgent(t)
	a.held["0123456789ab"] = &heldKey{
		name: "fleet", grant: "0123456789ab", pub: signer.PublicKey(), until: contNow() + 1e12, users: &wire.KeyUsers{All: []string{"deploy"}},
		who: &anchor{pid: 700, start: 7, scope: ScopeSession, label: "claude (process 700)"},
	}
	outside := &agentConn{a: a, peer: 995, peerStart: 98}
	_, err := outside.Sign(signer.PublicKey(), []byte("anything"))
	if err == nil || !strings.Contains(err.Error(), "unlocked only for claude (process 700)") {
		t.Fatalf("a program outside the session got %v", err)
	}
	keys, _ := outside.List()
	if len(keys) != 1 || !strings.Contains(keys[0].Comment, "not for this program") {
		t.Fatalf("the outsider is shown %+v", keys)
	}
	// Inside, the agent goes on to its other checks: this is no login, so it refuses for that.
	inside := &agentConn{a: a, peer: 990, peerStart: 99}
	if _, err := inside.Sign(signer.PublicKey(), []byte("anything")); err == nil || strings.Contains(err.Error(), "unlocked only for") {
		t.Fatalf("a program inside the session was turned away as an outsider: %v", err)
	}
	// A connection whose process has gone, its id now someone else's, is nobody.
	stale := &agentConn{a: a, peer: 990, peerStart: 1}
	if _, err := stale.Sign(signer.PublicKey(), []byte("anything")); err == nil || !strings.Contains(err.Error(), "unlocked only for") {
		t.Fatalf("a connection from a process that is gone got %v", err)
	}
}

func TestTheRequestTellsTheApproverWhichProgramItIsFor(t *testing.T) {
	fakeProcs(t, t3...)
	a, b, _ := testAgent(t)
	ac := &agentConn{a: a, peer: 900, peerStart: 9}
	a.control(&AgentRequest{Op: "unlock", Key: "fleet", Reason: "deploy"}, ac)
	var sent wire.RequestCreate
	if err := json.Unmarshal(b.waitFor(t, "POST /v1/requests"), &sent); err != nil {
		t.Fatal(err)
	}
	if sent.Scope != ScopeSession || sent.Program != "claude (process 700) in T3 Code (Beta)" {
		t.Fatalf("the request says scope %q, program %q", sent.Scope, sent.Program)
	}
	a.control(&AgentRequest{Op: "unlock", Key: "fleet", Reason: "deploy", Scope: ScopeAny}, ac)
	sent = wire.RequestCreate{}
	if err := json.Unmarshal(b.waitFor(t, "POST /v1/requests"), &sent); err != nil || sent.Scope != ScopeAny || sent.Program != "" {
		t.Fatalf("asked for any program, the request says %q, %q", sent.Scope, sent.Program)
	}
	if rep := a.control(&AgentRequest{Op: "unlock", Key: "fleet", Scope: "everyone"}, ac); !strings.Contains(rep.Error, "not a scope") {
		t.Fatalf("an unknown scope got %+v", rep)
	}
	if rep := a.control(&AgentRequest{Op: "unlock", Key: "fleet"}, &agentConn{a: a}); !strings.Contains(rep.Error, "which program asked") {
		t.Fatalf("an asker the agent could not see got %+v", rep)
	}
}

func TestAnotherAgentGetsAnUnlockOfItsOwn(t *testing.T) {
	other := []proc{{pid: 991, ppid: 710, uid: me, start: 99}, {pid: 710, ppid: 600, uid: me, start: 71}, t3[3], t3[4]}
	fakeProcs(t, append(t3, other[:2]...)...)
	a, b, _ := testAgent(t)
	a.held["0123456789ab"] = &heldKey{name: "fleet", grant: "0123456789ab", until: contNow() + 1e12,
		who: &anchor{pid: 700, start: 7, scope: ScopeSession, label: "claude (process 700)"}}
	st := a.control(&AgentRequest{Op: "status"}, &agentConn{a: a, peer: 991, peerStart: 99})
	if len(st.Keys) != 1 || !st.Keys[0].Elsewhere || st.Keys[0].Covers("box") || len(st.Keys[0].Unlocks) != 1 || st.Keys[0].Unlocks[0].Here {
		t.Fatalf("status for the other agent: %+v", st.Keys)
	}
	a.control(&AgentRequest{Op: "unlock", Key: "fleet"}, &agentConn{a: a, peer: 991, peerStart: 99})
	if !b.asked("POST /v1/requests") {
		t.Fatal("another agent was given the first agent's unlock instead of asking for its own")
	}
	if rep := a.control(&AgentRequest{Op: "unlock", Key: "fleet"}, &agentConn{a: a, peer: 900, peerStart: 9}); rep.Status != "unlocked" || rep.ID != "0123456789ab" {
		t.Fatalf("the agent it is for was told %+v", rep)
	}
}

func TestAnUnlockAnswersAnotherRequestOnlyWhenItCoversAllOfIt(t *testing.T) {
	session := &anchor{pid: 700, start: 7, scope: ScopeSession}
	app := &anchor{pid: 500, start: 5, scope: ScopeApp}
	cases := []struct {
		name  string
		h     *heldKey
		who   *anchor
		hosts []string
		want  bool
	}{
		{"the same program", &heldKey{who: session}, session, nil, true},
		{"held for its app, asked for the session", &heldKey{who: app}, session, nil, true},
		{"held for the session, asked for the app", &heldKey{who: session}, app, nil, false},
		{"held for any program", &heldKey{}, app, nil, true},
		{"asked for any program", &heldKey{who: app}, nil, nil, false},
		{"held for some servers, asked for one of them", &heldKey{who: session, only: map[string]bool{"box": true}}, session, []string{"box"}, true},
		{"held for some servers, asked for another", &heldKey{who: session, only: map[string]bool{"box": true}}, session, []string{"box2"}, false},
		{"held for some servers, asked for all", &heldKey{who: session, only: map[string]bool{"box": true}}, session, nil, false},
		{"held for some servers, asked by label", &heldKey{who: session, only: map[string]bool{"box": true}}, session, []string{"label:web"}, false},
	}
	for _, c := range cases {
		if got := c.h.serves(c.who, t3, c.hosts); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestASignatureGoesUnderTheUnlockOfTheProgramThatAsks(t *testing.T) {
	other := []proc{{pid: 991, ppid: 710, uid: me, start: 99}, {pid: 710, ppid: 600, uid: me, start: 71}}
	fakeProcs(t, append(append(t3, other...), proc{pid: 990, ppid: 800, uid: me, start: 99})...)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	a, _, _ := testAgent(t)
	// The first agent may log in as deploy only; the second as root only.
	a.held["aaaaaaaaaaaa"] = &heldKey{name: "fleet", grant: "aaaaaaaaaaaa", pub: signer.PublicKey(), until: contNow() + 1e12,
		users: &wire.KeyUsers{All: []string{"deploy"}}, who: &anchor{pid: 700, start: 7, scope: ScopeSession, label: "first"}}
	a.held["bbbbbbbbbbbb"] = &heldKey{name: "fleet", grant: "bbbbbbbbbbbb", pub: signer.PublicKey(), until: contNow() + 1e12,
		users: &wire.KeyUsers{All: []string{"root"}}, who: &anchor{pid: 710, start: 71, scope: ScopeSession, label: "second"}}
	login := func(user string) []byte {
		return ssh.Marshal(struct {
			Session []byte
			Type    byte
			User    string
			Service string
			Method  string
			Signed  bool
			Algo    string
			Key     []byte
		}{[]byte("session"), 50, user, "ssh-connection", "publickey", true, "ssh-ed25519", signer.PublicKey().Marshal()})
	}
	first := &agentConn{a: a, peer: 990, peerStart: 99}
	_, err := first.Sign(signer.PublicKey(), login("root"))
	if err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("the first agent logged in as root under the second agent's unlock: %v", err)
	}
	keys, _ := first.List()
	if len(keys) != 1 || keys[0].Comment != "secondkey-key-fleet" {
		t.Fatalf("the first agent is shown %+v", keys)
	}
	outside := &agentConn{a: a, peer: 900, peerStart: 1}
	if _, err := outside.Sign(signer.PublicKey(), login("deploy")); err == nil || !strings.Contains(err.Error(), "only for first, second") {
		t.Fatalf("a program outside both got %v", err)
	}
}

func TestAProcessScopeIsTheAskerAloneAndIsNamedAsItIsNow(t *testing.T) {
	fakeProcs(t, terminal...)
	a, err := findAnchor(terminal, ScopeProcess)
	if err != nil || a.pid != 930 || a.scope != ScopeSession || a.label != "secondkey (process 930) in Terminal" {
		t.Fatalf("anchor %+v, %v; want the asker itself, as a session to the approver", a, err)
	}
	if a.covers(terminal[1:]) {
		t.Error("the shell above the asker may use a key unlocked for the asker alone")
	}
	// secondkey ssh becomes ssh: the same process, another program.
	now := terminal[0]
	now.path, now.name = "/usr/bin/ssh", "ssh"
	fakeProcs(t, append([]proc{now}, terminal[1:]...)...)
	if got := a.describe(); got != "ssh (process 930) in Terminal" {
		t.Errorf("on the Mac it reads %q", got)
	}
	if a.label != "secondkey (process 930) in Terminal" {
		t.Error("what the approver signed changed")
	}
}

func TestAProgramNamedAfterItsVersionIsNamedByItsFolder(t *testing.T) {
	for path, want := range map[string]string{
		"/Users/me/.local/share/claude/versions/2.1.330": "claude",
		"/opt/tool/1.2/3.4":            "tool",
		"/usr/bin/ssh":                 "ssh",
		"/2.1":                         "2.1",
		"/opt/homebrew/bin/python3.13": "python3.13",
	} {
		if got := progName(proc{path: path}); got != want {
			t.Errorf("%s is named %q, want %q", path, got, want)
		}
	}
	if got := progName(proc{name: "kernel_task"}); got != "kernel_task" {
		t.Errorf("a process with no file is named %q", got)
	}
}

func TestAnUnlockForAnyProgramEndsWithinADayWhateverWasSigned(t *testing.T) {
	week := wire.UntilLockedLongest
	if got := unlockLeft(week, week, nil); got != wire.AnyProgramLongest {
		t.Errorf("a week signed for any program lasts %s here, want %s", got, wire.AnyProgramLongest)
	}
	app := &anchor{pid: 1, scope: ScopeApp, label: "T3 Code"}
	if got := unlockLeft(week, week, app); got != week {
		t.Errorf("a week signed for one app lasts %s here, want a week", got)
	}
	if got := unlockLeft(time.Hour, week, app); got != time.Hour {
		t.Errorf("the broker's shorter time is not kept: %s", got)
	}
	if got := unlockLeft(week, 2*time.Hour, app); got != 2*time.Hour {
		t.Errorf("the signed time is not kept: %s", got)
	}
}
