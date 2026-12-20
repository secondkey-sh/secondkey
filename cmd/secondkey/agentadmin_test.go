package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// servedAgent answers on a socket as a local agent that runs as a service would: it holds one
// key, and destroys it only when root is set.
type servedAgent struct {
	agent.Agent
	mu   sync.Mutex
	ops  []string
	root bool
	key  client.AgentKey
	info string
}

func (s *servedAgent) SignWithFlags(ssh.PublicKey, []byte, agent.SignatureFlags) (*ssh.Signature, error) {
	return nil, errors.New("no")
}

func (s *servedAgent) Extension(_ string, b []byte) ([]byte, error) {
	var in client.AgentRequest
	_ = json.Unmarshal(b, &in)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ops = append(s.ops, in.Op)
	rep := client.AgentReply{Error: "unknown operation"}
	switch in.Op {
	case "status":
		rep = client.AgentReply{Keys: []client.AgentKey{s.key}}
	case "info":
		rep = client.AgentReply{Agent: "mac", Pubkey: s.info}
	case "key.delete", "key.rotate", "cloud.remove":
		rep = client.AgentReply{Status: "done", Fingerprint: s.key.Fingerprint}
		if !s.root {
			rep = client.AgentReply{NeedsAdmin: true, Error: "key has no backup. A person runs this in Terminal"}
		}
	}
	return json.Marshal(&rep)
}

func (s *servedAgent) sent(op string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, o := range s.ops {
		if o == op {
			n++
		}
	}
	return n
}

const testPub = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg="

// person is the person's side: a confirmed key on one server, and programs called ssh and sudo
// that write down how they were run. sudoExit is what sudo answers for each of its runs.
func person(t *testing.T) (f *client.Front, s *servedAgent, log func() []string, answer func(name, script string)) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "sk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	s = &servedAgent{info: testPub, key: client.AgentKey{NeedsAdmin: true, Status: "ready", KeyMeta: client.KeyMeta{
		Name: "fleet", PublicKey: testPub, Fingerprint: "SHA256:oldoldold", Users: []string{"root"}, Hosts: []wire.HostAddr{{Name: "web1", Address: "203.0.113.10", Port: 22}},
	}}}
	sock := filepath.Join(dir, "a.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _ = agent.ServeAgent(s, c) }()
		}
	}()
	answer = func(name, script string) {
		body := "#!/bin/sh\nprintf '%s\\n' \"" + name + " $*\" >>'" + dir + "/log'\n" + script + "\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	answer("ssh", `case "$1" in -G) ;; *) cat >/dev/null ;; esac`)
	answer("sudo", "exit 0")
	answer("secondkey", "exit 0")
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	t.Setenv("HOME", dir)
	t.Setenv("SECONDKEY_AGENT_SOCK", sock)
	oldProgram, oldTerminal := installedProgram, atTerminal
	t.Cleanup(func() { installedProgram, atTerminal = oldProgram, oldTerminal })
	installedProgram = filepath.Join(dir, "secondkey")
	atTerminal = func() bool { return true }
	log = func() []string {
		b, _ := os.ReadFile(filepath.Join(dir, "log"))
		var out []string
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if line != "" && !strings.HasPrefix(line, "ssh -G") {
				out = append(out, strings.ReplaceAll(line, dir+"/", ""))
			}
		}
		return out
	}
	return &client.Front{Home: filepath.Join(dir, "home"), Sock: sock}, s, log, answer
}

func TestDeletingAKeyTakesItOffItsServersAsThePersonAndOnlyTheLastStepAsRoot(t *testing.T) {
	f, _, log, _ := person(t)
	if err := keyDelete(f, "fleet", false, false); err != nil {
		t.Fatal(err)
	}
	got := log()
	if len(got) != 3 || got[0] != "sudo -v" || !strings.HasPrefix(got[1], "ssh ") || got[2] != "sudo secondkey agent-admin delete fleet" {
		t.Errorf("the steps were %q", got)
	}
}

func TestWithNoAdministratorsPasswordTheKeyStaysOnItsServers(t *testing.T) {
	f, s, log, answer := person(t)
	answer("sudo", "exit 1")
	err := keyDelete(f, "fleet", false, false)
	if err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("%v", err)
	}
	if got := log(); !slices.Equal(got, []string{"sudo -v"}) || s.sent("key.delete") != 0 {
		t.Errorf("after the refusal: %q", got)
	}
}

func TestAnAIAgentWithNoTerminalIsToldThatAPersonMustRunItBeforeAnythingIsDone(t *testing.T) {
	f, s, log, _ := person(t)
	atTerminal = func() bool { return false }
	for what, err := range map[string]error{
		"secondkey key delete fleet": keyDelete(f, "fleet", true, false),
		"secondkey key rotate fleet": rotateGuard(f, "fleet", true, false),
	} {
		if err == nil || !strings.Contains(err.Error(), "A person runs it in Terminal") || !strings.Contains(err.Error(), what) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if err := cmdAWS([]string{"remove", "fleet"}); err == nil || !strings.Contains(err.Error(), "A person runs this in Terminal") {
		t.Errorf("aws remove: %v", err)
	}
	if got := log(); len(got) != 0 || s.sent("key.delete") != 0 || s.sent("lock") != 0 {
		t.Errorf("something was done: %q", got)
	}
}

func TestALastStepThatFailsSaysTheLineIsOffAndHowToGoOnOrBack(t *testing.T) {
	f, _, _, answer := person(t)
	answer("sudo", `[ "$1" = -v ]`)
	err := keyDelete(f, "fleet", false, false)
	if err == nil || !strings.Contains(err.Error(), "already off its servers") || !strings.Contains(err.Error(), "secondkey key delete fleet") ||
		!strings.Contains(err.Error(), "secondkey key install fleet") {
		t.Errorf("%v", err)
	}
}

func TestAServerOwnSSHCannotReachStopsTheDeletionBeforeTheLastStep(t *testing.T) {
	f, s, log, answer := person(t)
	answer("ssh", `[ "$1" = -G ]`)
	err := keyDelete(f, "fleet", false, false)
	if err == nil || !strings.Contains(err.Error(), "was not deleted") || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("%v", err)
	}
	if got := log(); slices.Contains(got, "sudo secondkey agent-admin delete fleet") || s.sent("key.delete") != 0 {
		t.Errorf("it was deleted all the same: %q", got)
	}
}

func TestPreparingForTheAppDoesAllButTheLastStepAndAsksNobody(t *testing.T) {
	f, s, log, _ := person(t)
	atTerminal = func() bool { return false }
	if err := keyDelete(f, "fleet", false, true); err != nil {
		t.Fatal(err)
	}
	if err := cmdKey([]string{"rotate", "fleet", "--prepare"}); err != nil {
		t.Fatal(err)
	}
	got := log()
	if len(got) != 2 || slices.ContainsFunc(got, func(l string) bool { return strings.HasPrefix(l, "sudo") }) || s.sent("key.delete") != 0 || s.sent("key.rotate") != 0 {
		t.Errorf("the steps were %q, and the agent was asked %q", got, s.ops)
	}
	if err := cmdKey([]string{"create", "fleet", "--prepare"}); err == nil || s.sent("key.create") != 0 {
		t.Errorf("--prepare was taken for another command: %v", err)
	}
}

func TestReplacingAKeyAsksForAnAdministratorOnlyAtTheEnd(t *testing.T) {
	f, _, log, answer := person(t)
	if err := rotateGuard(f, "fleet", false, false); err != nil {
		t.Fatal(err)
	}
	rep, err := makeKey(f, "rotate", "fleet")
	if err != nil || rep.Pubkey == "" || rep.Fingerprint != "SHA256:oldoldold" {
		t.Fatalf("%+v %v", rep, err)
	}
	if got := log(); len(got) != 2 || !strings.HasSuffix(got[0], " true") || got[1] != "sudo secondkey agent-admin rotate fleet" {
		t.Errorf("the steps were %q", got)
	}
	answer("sudo", "exit 1")
	if _, err := makeKey(f, "rotate", "fleet"); err == nil || !strings.Contains(err.Error(), "is as it was") {
		t.Errorf("a refused password: %v", err)
	}
}

func TestTheAdministratorsStepTakesOnlyThreeStepsACheckedNameAndRoot(t *testing.T) {
	f, s, _, _ := person(t)
	s.root = true
	var out bytes.Buffer
	for _, bad := range [][]string{nil, {"delete"}, {"unlock", "fleet"}, {"key.delete", "fleet"}, {"delete", "../fleet"}, {"delete", "--x"}, {"delete", "fleet", "web1"}} {
		if agentAdmin(bad, 0, f.Sock, &out) == nil {
			t.Errorf("taken: %q", bad)
		}
	}
	if err := agentAdmin([]string{"delete", "fleet"}, 501, f.Sock, &out); err == nil || !strings.Contains(err.Error(), "secondkey key delete fleet") {
		t.Errorf("without root: %v", err)
	}
	if len(s.ops) != 0 {
		t.Fatalf("the agent was asked %q", s.ops)
	}
	for _, step := range []string{"delete", "rotate", "forget-access-key"} {
		if err := agentAdmin([]string{step, "fleet"}, 0, f.Sock, &out); err != nil {
			t.Errorf("%s: %v", step, err)
		}
	}
	if !slices.Equal(s.ops, []string{"key.delete", "key.rotate", "cloud.remove"}) {
		t.Errorf("the agent was asked %q", s.ops)
	}
}
