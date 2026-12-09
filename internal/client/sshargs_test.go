package client

import (
	"strings"
	"testing"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

func TestTheServerIsFoundAmongSSHsArguments(t *testing.T) {
	for _, c := range []struct {
		args   string
		at     int
		server string
	}{
		{"web1", 0, "web1"},
		{"web1 uptime", 0, "web1"},
		{"root@web1 uptime -a", 0, "web1"},
		{"-t web1", 1, "web1"},
		{"-tv web1", 1, "web1"},
		{"-p 2222 web1", 2, "web1"},
		{"-p2222 web1", 1, "web1"},
		{"-o StrictHostKeyChecking=no -l root web1 id", 4, "web1"},
		{"-L 8080:localhost:80 -N web1", 3, "web1"},
		{"-tl root web1", 2, "web1"},
		{"-- web1", 1, "web1"},
		{"ssh://deploy@web1:2222", 0, "web1"},
		{"ssh://web1", 0, "web1"},
		{"-p", -1, ""},
		{"", -1, ""},
		{"-t", -1, ""},
	} {
		at, server := SSHDestination(strings.Fields(c.args))
		if at != c.at || server != c.server {
			t.Errorf("ssh %s: found %q at %d, want %q at %d", c.args, server, at, c.server, c.at)
		}
	}
}

func TestAnUnlockForSomeServersCoversOnlyThose(t *testing.T) {
	k := AgentKey{KeyMeta: KeyMeta{Name: "fleet", Hosts: []wire.HostAddr{{Name: "web1"}, {Name: "Web2"}}}}
	if k.Covers("web1") {
		t.Error("a locked key covers a server")
	}
	k.Unlocked = true
	if !k.Covers("web1") || !k.Covers("Web2") {
		t.Error("an unlock for all servers does not cover one of them")
	}
	k.Only = []string{"Web2"}
	if k.Covers("web1") || !k.Covers("Web2") {
		t.Error("an unlock for Web2 only is not kept to Web2")
	}
	if name, ok := k.ServerName("web2"); !ok || name != "Web2" {
		t.Errorf("web2 is named %q (%v), want the key's own spelling Web2", name, ok)
	}
	if _, ok := k.ServerName("db1"); ok {
		t.Error("a server the key does not reach was found")
	}
}
