package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

const good = `
[broker]
cert_ttl   = "5m"
read_users = ["claude-ro"]

[audit]
local_only = true

[[agent]]
name             = "ops-agent"
pubkey           = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHUOZjmRLaqyBTZbs4n8+ERDW4CSllCQiT7dnS0vxYBk test"
source_addresses = ["10.0.5.6/32"]

[[host]]
name    = "vm113"
address = "10.100.100.14"
labels  = ["guest"]

[[host]]
name    = "pve1"
address = "10.100.100.92"
labels  = ["crown"]

[[rule]]
agent   = "ops-agent"
hosts   = "label:guest"
user    = "claude-ro"
modes   = ["auto"]
max_ttl = "1h"

[[rule]]
agent   = "ops-agent"
hosts   = "label:guest"
user    = "root"
modes   = ["session", "command"]
max_ttl = "2h"

[[rule]]
agent   = "ops-agent"
hosts   = "label:crown"
user    = "root"
modes   = ["command"]
max_ttl = "5m"
`

func load(t *testing.T, text string) (*Policy, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.toml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	p, _, err := Load(path)
	return p, err
}

func TestGoodPolicy(t *testing.T) {
	p, err := load(t, good)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := p.Cover("ops-agent", "root", ModeSession, []string{"vm113"}); err != nil || d != 2*time.Hour {
		t.Errorf("session on vm113: %v %v", d, err)
	}
	if _, err := p.Cover("ops-agent", "root", ModeSession, []string{"pve1"}); err == nil {
		t.Error("session on a command-only host was allowed")
	}
	if d, _ := p.Cover("ops-agent", "root", ModeCommand, []string{"vm113", "pve1"}); d != 5*time.Minute {
		t.Errorf("command across both tiers: got %v, want the shorter limit", d)
	}
	if _, err := p.Cover("someone-else", "root", ModeSession, []string{"vm113"}); err == nil {
		t.Error("a rule for one agent covered another")
	}
	if p.Host("vm113").Port != 22 {
		t.Error("port did not default to 22")
	}
}

func TestValidatorRefuses(t *testing.T) {
	cases := []struct{ name, old, new, want string }{
		{"auto on root", `user    = "claude-ro"`, `user    = "root"`, "auto is not allowed for root"},
		{"auto for a user outside read_users", `read_users = ["claude-ro"]`, `read_users = ["someone"]`, "read_users"},
		{"root in read_users", `read_users = ["claude-ro"]`, `read_users = ["root"]`, "must not contain root"},
		{"no audit destination", "local_only = true", "", "[audit]"},
		{"cert_ttl over the shortest max_ttl", `cert_ttl   = "5m"`, `cert_ttl   = "10m"`, "cert_ttl"},
		{"misspelled setting", `cert_ttl   = "5m"`, `cert_tll   = "5m"`, "unknown setting"},
		{"unknown label", `hosts   = "label:crown"`, `hosts   = "label:crwon"`, "no host has label"},
		{"unknown mode", `modes   = ["command"]`, `modes   = ["shell"]`, "unknown mode"},
		{"agent without source addresses", `source_addresses = ["10.0.5.6/32"]`, ``, "source_addresses"},
		{"rule for an unknown agent", `agent   = "ops-agent"`, `agent   = "ghost"`, "unknown agent"},
	}
	for _, tc := range cases {
		if !strings.Contains(good, tc.old) {
			t.Fatalf("%s: fixture text not found", tc.name)
		}
		_, err := load(t, strings.Replace(good, tc.old, tc.new, 1))
		if err == nil {
			t.Errorf("%s: accepted", tc.name)
		} else if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not mention %q", tc.name, err, tc.want)
		}
	}
}

func TestNotifySettings(t *testing.T) {
	base := strings.Replace(good, `read_users = ["claude-ro"]`, "read_users = [\"claude-ro\"]\npublic_url = \"https://approve.example.com\"\nNOTIFY", 1)
	ok := []string{
		"notify = [\"ntfy\"]\n[notify.ntfy]\nurl = \"https://ntfy.sh/secondkey-abc\"\n",
		"notify = [\"ntfy\"]\n[notify.ntfy]\nurl = \"https://ntfy.example.com/ops\"\ntoken = \"tk_x\"\n",
		"",
	}
	for _, n := range ok {
		// [notify.ntfy] is a table, so it must follow the [broker] keys; move it to the end.
		text := strings.Replace(base, "NOTIFY", strings.SplitN(n, "\n[", 2)[0], 1)
		if i := strings.Index(n, "\n["); i >= 0 {
			text += n[i+1:]
		}
		if _, err := load(t, text); err != nil {
			t.Errorf("%q: %v", n, err)
		}
	}
	bad := map[string]string{
		"notify = [\"ntfy\"]":  "url is not set",
		"notify = [\"slack\"]": "not built yet",
		"notify = [\"pager\"]": "unknown channel",
		"notify = [\"ntfy\"]\n[notify.ntfy]\nurl = \"https://ntfy.sh\"": "topic URL",
	}
	for n, want := range bad {
		text := strings.Replace(base, "NOTIFY", strings.SplitN(n, "\n[", 2)[0], 1)
		if i := strings.Index(n, "\n["); i >= 0 {
			text += n[i+1:]
		}
		if _, err := load(t, text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want an error mentioning %q", n, err, want)
		}
	}
}

func TestTheRelayIsTheUsualOneUnlessThePolicyNamesAnotherOrTurnsItOff(t *testing.T) {
	with := func(line string) string { return strings.Replace(good, "[broker]\n", "[broker]\n"+line+"\n", 1) }
	p, err := load(t, good)
	if err != nil || p.Broker.Relay != wire.DefaultRelay {
		t.Fatalf("relay %q, %v", p.Broker.Relay, err)
	}
	if p, err = load(t, with(`relay = "off"`)); err != nil || p.Broker.Relay != "" {
		t.Fatalf(`relay = "off" gives %q, %v`, p.Broker.Relay, err)
	}
	if p, err = load(t, with(`relay = "https://relay.example.com/"`)); err != nil || p.Broker.Relay != "https://relay.example.com" {
		t.Fatalf("relay %q, %v", p.Broker.Relay, err)
	}
	if p, err = load(t, with(`relay = "http://127.0.0.1:8787"`)); err != nil || p.Broker.Relay != "http://127.0.0.1:8787" {
		t.Fatalf("relay %q, %v", p.Broker.Relay, err)
	}
	for _, bad := range []string{"http://relay.example.com", "relay.example.com", "https://relay.example.com/v1/wake", "https://user@relay.example.com", "https://relay.example.com?x=1", "none"} {
		if _, err := load(t, with(`relay = "`+bad+`"`)); err == nil {
			t.Errorf("relay = %q was taken", bad)
		}
	}
}

func TestTheMailboxIsOnUnlessThePolicyOrTheRelayIsTurnedOff(t *testing.T) {
	with := func(lines string) string { return strings.Replace(good, "[broker]\n", "[broker]\n"+lines+"\n", 1) }
	for lines, want := range map[string]string{
		"":                                  "on",
		`mailbox = "on"`:                    "on",
		`mailbox = "off"`:                   "off",
		`relay = "off"`:                     "off",
		"relay = \"off\"\nmailbox = \"on\"": "off",
	} {
		if p, err := load(t, with(lines)); err != nil || p.Broker.Mailbox != want {
			t.Errorf("%q: mailbox %q, %v, want %q", lines, p.Broker.Mailbox, err, want)
		}
	}
	if _, err := load(t, with(`mailbox = "sometimes"`)); err == nil {
		t.Error(`mailbox = "sometimes" was taken`)
	}
}

func TestAPortOutsideTheRangeAndANegativeViewSessionAreRefusedAtLoad(t *testing.T) {
	host := "address = \"10.100.100.14\"\n"
	for _, port := range []string{"70000", "-1", "65536"} {
		_, err := load(t, strings.Replace(good, host, host+"port = "+port+"\n", 1))
		if err == nil || !strings.Contains(err.Error(), "port") {
			t.Errorf("port %s: %v", port, err)
		}
	}
	for _, port := range []string{"0", "22", "65535", "1"} {
		if _, err := load(t, strings.Replace(good, host, host+"port = "+port+"\n", 1)); err != nil {
			t.Errorf("port %s was refused: %v", port, err)
		}
	}
	with := func(line string) string { return strings.Replace(good, "[broker]\n", "[broker]\n"+line+"\n", 1) }
	if _, err := load(t, with(`view_session = "-5h"`)); err == nil || !strings.Contains(err.Error(), "view_session") {
		t.Errorf("negative view_session: %v", err)
	}
	if p, err := load(t, with(`view_session = "2h"`)); err != nil || p.Broker.ViewSession.Duration != 2*time.Hour {
		t.Errorf("view_session 2h: %v", err)
	}
}

func TestPlainHTTPRelayIsOnlyForThisMac(t *testing.T) {
	with := func(line string) string { return strings.Replace(good, "[broker]\n", "[broker]\n"+line+"\n", 1) }
	for _, ok := range []string{"http://localhost:8787", "http://[::1]:8787", "http://127.0.0.2:8787"} {
		if _, err := load(t, with(`relay = "`+ok+`"`)); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://10.0.0.5:8787", "http://127.0.0.1.evil.example"} {
		if _, err := load(t, with(`relay = "`+bad+`"`)); err == nil {
			t.Errorf("%s was taken", bad)
		}
	}
}
