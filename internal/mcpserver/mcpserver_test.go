package mcpserver

import (
	"slices"
	"strings"
	"testing"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

func fleet() *client.AgentKey {
	return &client.AgentKey{
		KeyMeta: client.KeyMeta{
			Name:  "fleet",
			Hosts: []wire.HostAddr{{Name: "box", Address: "10.0.0.5", Port: 22}},
			Users: []string{"deploy", "ops"},
		},
		Unlocked: true,
		Grant:    "g1",
	}
}

func TestAUserTheKeyIsNotForIsRefusedBeforeSSHRuns(t *testing.T) {
	for _, user := range []string{"root", "Deploy", "deploy,ops", "deploy ", "-oProxyCommand=reboot"} {
		args, l, refusal := keyRun(fleet(), runIn{Host: "box", Command: "id", User: user}, "/home/ssh_config")
		if refusal == "" || args != nil || l != nil {
			t.Errorf("user %q: want a refusal and nothing for ssh, got %q, %v, %+v", user, refusal, args, l)
		}
		// The answer says which users would do.
		if !strings.Contains(refusal, "deploy, ops") || !strings.Contains(refusal, `"fleet"`) {
			t.Errorf("user %q: the refusal should name the key and its users: %s", user, refusal)
		}
	}
	// A key with no users listed is for no user that can be named.
	k := fleet()
	k.Users = nil
	if _, _, refusal := keyRun(k, runIn{Host: "box", Command: "id", User: "root"}, "/home/ssh_config"); refusal == "" {
		t.Error("a user was let through for a key with no users")
	}
}

func TestAUserOfTheKeyIsLetThrough(t *testing.T) {
	args, l, refusal := keyRun(fleet(), runIn{Host: "box", Command: "id", User: "ops"}, "/home/ssh_config")
	if refusal != "" {
		t.Fatalf("refused: %s", refusal)
	}
	if want := []string{"-F", "/home/ssh_config", "-l", "ops", "box"}; !slices.Equal(args, want) {
		t.Errorf("ssh is given %v, want %v", args, want)
	}
	if l.User != "ops" || l.ID != "g1" || l.Mode != "key" {
		t.Errorf("recorded as %+v", l)
	}
}

func TestNoUserIsLetThroughAndLeftToTheSSHConfig(t *testing.T) {
	args, l, refusal := keyRun(fleet(), runIn{Host: "box", Command: "id"}, "/home/ssh_config")
	if refusal != "" {
		t.Fatalf("refused: %s", refusal)
	}
	if want := []string{"-F", "/home/ssh_config", "box"}; !slices.Equal(args, want) {
		t.Errorf("ssh is given %v, want %v", args, want)
	}
	if l.User != "deploy,ops" {
		t.Errorf("recorded as %+v", l)
	}
}

func TestALockedKeyAndAMissingCommandAreStillRefused(t *testing.T) {
	k := fleet()
	k.Unlocked = false
	if _, _, refusal := keyRun(k, runIn{Host: "box", Command: "id"}, "/home/ssh_config"); !strings.Contains(refusal, "is locked") {
		t.Errorf("a locked key: %q", refusal)
	}
	if _, _, refusal := keyRun(fleet(), runIn{Host: "box"}, "/home/ssh_config"); !strings.Contains(refusal, "Give the command") {
		t.Errorf("no command: %q", refusal)
	}
}

func TestAnAgentIsToldToLeaveAKeyThePersonLocksAndNotTheOthers(t *testing.T) {
	week, hour := int64(wire.UntilLockedLongest.Seconds()), int64(3600)
	stay := client.AgentKey{KeyMeta: client.KeyMeta{Name: "github"}, UntilLocked: true}
	plain := client.AgentKey{KeyMeta: client.KeyMeta{Name: "fleet"}}
	if !strings.Contains(giveBack(stay, "g1", week), "do not call give_back_access") {
		t.Errorf("a week of a key that stays: %s", giveBack(stay, "g1", week))
	}
	// One for any program lasts a day at most, as any other: the agent gives it back.
	if !strings.Contains(giveBack(stay, "g1", hour*24), "Call give_back_access") {
		t.Errorf("a day of a key that stays: %s", giveBack(stay, "g1", hour*24))
	}
	if !strings.Contains(giveBack(plain, "g2", hour), "Call give_back_access") {
		t.Errorf("an hour of another key: %s", giveBack(plain, "g2", hour))
	}
	stay.Unlocked, stay.Left, stay.Grant = true, week, "g1"
	if !strings.Contains(keyState(stay), "until the person locks it") {
		t.Errorf("status of a key that stays: %s", keyState(stay))
	}
}
