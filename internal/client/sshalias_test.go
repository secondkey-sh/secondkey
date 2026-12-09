package client

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTheServersNameInTheOwnSSHConfigIsFoundByItsAddress(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := `Include ~/.secondkey/ssh_config

Host *
	ServerAliveInterval 30

Host runner1
	HostName 10.0.0.5

Host other-port
	HostName 10.0.0.6
	Port 2222

Host web web-alias
	HostName=10.0.0.7

Match host 10.0.0.8
	User nobody
`
	if err := os.WriteFile(filepath.Join(home, ".ssh", "config"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		addr string
		port int
		skip string
		want string
	}{
		{"10.0.0.5", 22, "x", "runner1"},
		{"10.0.0.5", 2222, "x", ""},
		{"10.0.0.6", 2222, "x", "other-port"},
		{"10.0.0.7", 22, "web", "web-alias"},
		{"10.0.0.8", 22, "x", ""},
		{"10.0.0.9", 22, "x", ""},
	} {
		if got := SSHAlias(c.addr, c.port, c.skip); got != c.want {
			t.Errorf("%s:%d: got %q, want %q", c.addr, c.port, got, c.want)
		}
	}
}
