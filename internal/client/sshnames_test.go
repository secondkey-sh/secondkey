package client

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// nameHomes makes a person's ~/.ssh with this config and known_hosts, and a SecondKey home with
// one key for these servers, as the broker lists them.
func nameHomes(t *testing.T, config, known string, servers ...wire.HostAddr) (home string) {
	t.Helper()
	person := t.TempDir()
	home = filepath.Join(person, ".secondkey")
	t.Setenv("HOME", person)
	t.Setenv("SECONDKEY_AGENT_SOCK", filepath.Join(home, "agent.sock"))
	for _, d := range []string{filepath.Join(person, ".ssh"), filepath.Join(home, "keys")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, text := range map[string]string{"config": "Include ~/.secondkey/ssh_config\n\n" + config, "known_hosts": known} {
		if err := os.WriteFile(filepath.Join(person, ".ssh", name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	giveServers(t, home, servers...)
	return home
}

func giveServers(t *testing.T, home string, servers ...wire.HostAddr) {
	t.Helper()
	_, line := newPublicKey(t)
	b, _ := json.Marshal(KeyMeta{Name: "fleet", Users: []string{"root"}, Hosts: servers})
	for ext, text := range map[string][]byte{"pub": []byte(line + "\n"), "json": b} {
		if err := os.WriteFile(filepath.Join(home, "keys", "fleet."+ext), text, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// names is the servers ssh goes to through SecondKey, after it writes ssh's configuration.
func namesIn(t *testing.T, home string) string {
	t.Helper()
	if err := writeSSHConfig(home); err != nil {
		t.Fatal(err)
	}
	return strings.Join(hostNames(filepath.Join(home, "ssh_config")), " ")
}

func at(name, address string, port int) wire.HostAddr {
	return wire.HostAddr{Name: name, Address: address, Port: port}
}

func TestABrokerCannotTakeANameThisMacUsesForAnotherPlace(t *testing.T) {
	_, key := newPublicKey(t)
	salt := []byte("twenty bytes of salt")
	m := hmac.New(sha1.New, salt)
	m.Write([]byte("hidden.example.com"))
	hashed := "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(m.Sum(nil))
	home := nameHomes(t,
		"Host nas\n  HostName 192.168.1.20\n\nHost work\n  HostName %h.example.com\n",
		"git.example.com "+key+"\n[odd.example.com]:2222 "+key+"\n@cert-authority *.corp.example.com "+key+"\n"+hashed+" "+key+"\n",
		at("github.com", "203.0.113.9", 22), at("GitLab.com", "203.0.113.9", 22), at("nas", "203.0.113.9", 22), at("work", "203.0.113.9", 22),
		at("git.example.com", "203.0.113.9", 22), at("odd.example.com", "203.0.113.9", 22), at("db.corp.example.com", "203.0.113.9", 22),
		at("hidden.example.com", "203.0.113.9", 22), at("web1", "203.0.113.10", 22))
	if got := namesIn(t, home); got != "web1" {
		t.Errorf("ssh goes through SecondKey for %q; only web1 means nothing else on this Mac", got)
	}
	held := HeldNames(home)
	if len(held) != 8 {
		t.Errorf("%d names are held: %+v", len(held), held)
	}
	for _, h := range held {
		if h.Why == "" || !strings.Contains(h.Text(), "203.0.113.9:22") || !strings.Contains(h.Text(), "secondkey servers use "+h.Name) {
			t.Errorf("%s: the words do not say where it would go and what to do: %q", h.Name, h.Text())
		}
	}
}

func TestANameForTheSamePlaceIsNotHeld(t *testing.T) {
	_, key := newPublicKey(t)
	home := nameHomes(t,
		"Host nas\n  HostName 192.168.1.20\n\nHost github.com\n  User git\n\nHost work\n  HostName %h.example.com\n  Port 2222\n",
		"web.example.com "+key+"\n192.168.1.30 "+key+"\npi.local "+key+"\n",
		at("nas", "192.168.1.20", 22), at("github.com", "github.com", 22), at("gitlab.com", "altssh.gitlab.com", 443),
		at("work", "work.example.com", 2222), at("web.example.com", "web.example.com", 22), at("pi.local", "192.168.1.30", 22))
	if held := HeldNames(home); len(held) != 0 {
		t.Errorf("held although they are the same places: %+v", held)
	}
	if got := namesIn(t, home); got != "github.com gitlab.com nas pi.local web.example.com work" {
		t.Errorf("ssh goes through SecondKey for %q", got)
	}
}

func TestAHeldNameIsUsedAfterAYesAndOnlyAtTheAddressShown(t *testing.T) {
	home := nameHomes(t, "Host nas\n  HostName 192.168.1.20\n", "", at("nas", "10.0.0.7", 22))
	if got := namesIn(t, home); got != "" {
		t.Fatalf("written before anybody said yes: %q", got)
	}
	shown := *Held(home, "nas")
	// The broker changes the address between the question and the answer.
	giveServers(t, home, at("nas", "203.0.113.9", 22))
	if err := UseName(home, shown); err == nil || namesIn(t, home) != "" {
		t.Errorf("a yes to one address let another in: %v", err)
	}
	giveServers(t, home, at("nas", "10.0.0.7", 22))
	if err := UseName(home, shown); err != nil {
		t.Fatal(err)
	}
	if got := namesIn(t, home); got != "nas" {
		t.Errorf("after the yes: %q", got)
	}
	// The yes was for that address.
	giveServers(t, home, at("nas", "203.0.113.9", 22))
	if got := namesIn(t, home); got != "" || Held(home, "nas") == nil {
		t.Errorf("the name followed the broker to another address: %q", got)
	}
}

func TestANameSecondKeyHadBeforeStaysAtItsAddress(t *testing.T) {
	// Set up before names were held: SecondKey's entry is there, and so is the person's own.
	home := nameHomes(t, "Host nas\n  HostName 192.168.1.20\n", "", at("nas", "10.0.0.7", 22))
	old := generatedMark + "\n\nHost nas\n  HostName 10.0.0.7\n  Port 22\n"
	if err := os.WriteFile(filepath.Join(home, "ssh_config"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := namesIn(t, home); got != "nas" {
		t.Fatalf("an upgrade took the name away: %q", got)
	}
	// It goes and comes back, as a server of a certificate does.
	giveServers(t, home)
	namesIn(t, home)
	giveServers(t, home, at("nas", "10.0.0.7", 22))
	if got := namesIn(t, home); got != "nas" {
		t.Errorf("the name did not come back: %q", got)
	}
	giveServers(t, home, at("nas", "203.0.113.9", 22))
	if got := namesIn(t, home); got != "" {
		t.Errorf("the name followed the broker to another address: %q", got)
	}
}
