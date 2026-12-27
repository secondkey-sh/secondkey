package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

const editBase = `# Written by hand; this comment must survive every edit.
[broker]
public_url = "https://mac.example.ts.net:9443"

[audit]
local_only = true

[[approver]]
name = "ivan"

# This computer's local agent.
[[agent]]
name   = "mac"
pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHUOZjmRLaqyBTZbs4n8+ERDW4CSllCQiT7dnS0vxYBk test"

[[host]]
name    = "ibvm"
address = "10.0.0.5"
labels  = ["ibvm"]

[[key]]
name    = "ibvm"
agent   = "mac"
hosts   = "label:ibvm"
users   = ["ubuntu"]
max_ttl = "2h"
`

func writePolicy(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.toml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAKeyAddedByCommandOpensItsNewAndExistingServers(t *testing.T) {
	path := writePolicy(t, editBase)
	servers, err := ParseServers("web1=203.0.113.10 nas=192.168.1.20:2222, ibvm")
	if err != nil {
		t.Fatal(err)
	}
	if err := AddKey(path, NewKey{Name: "work", Servers: servers, Users: []string{"root"}, MaxTTL: 90 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	p, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	k := p.Key("work")
	if k == nil || k.Agent != "mac" || strings.Join(k.HostNames, ",") != "ibvm,nas,web1" || k.MaxTTL.Duration != 90*time.Minute {
		t.Fatalf("key as loaded: %+v", k)
	}
	if h := p.Host("nas"); h == nil || h.Port != 2222 || h.Address != "192.168.1.20" {
		t.Fatalf("nas as loaded: %+v", h)
	}
	if !strings.HasPrefix(read(t, path), "# Written by hand; this comment must survive every edit.\n") {
		t.Fatal("the hand-written comment at the top was lost")
	}
}

func TestAddingAKeyRefusesWhatWouldBeWrong(t *testing.T) {
	cases := map[string]NewKey{
		"a taken name":           {Name: "ibvm", Servers: []NewServer{{Name: "ibvm"}}, Users: []string{"root"}},
		"an unknown bare server": {Name: "x", Servers: []NewServer{{Name: "web9", Port: 22}}, Users: []string{"root"}},
		"a known server moved":   {Name: "x", Servers: []NewServer{{Name: "ibvm", Address: "10.9.9.9", Port: 22}}, Users: []string{"root"}},
		"no users":               {Name: "x", Servers: []NewServer{{Name: "ibvm"}}},
		"a bad user":             {Name: "x", Servers: []NewServer{{Name: "ibvm"}}, Users: []string{"ro ot"}},
		"a bad name":             {Name: "-x", Servers: []NewServer{{Name: "ibvm"}}, Users: []string{"root"}},
		"no servers":             {Name: "x", Users: []string{"root"}},
	}
	for what, k := range cases {
		path := writePolicy(t, editBase)
		if err := AddKey(path, k); err == nil {
			t.Errorf("%s: accepted", what)
		}
		if read(t, path) != editBase {
			t.Errorf("%s: the file changed although the edit was refused", what)
		}
	}
}

func TestRemovingAKeyTakesItsCommentAndTheServersOnlyItUsed(t *testing.T) {
	path := writePolicy(t, editBase)
	if err := AddKey(path, NewKey{Name: "work", Servers: []NewServer{{Name: "web1", Address: "203.0.113.10", Port: 22}, {Name: "ibvm"}}, Users: []string{"root"}}); err != nil {
		t.Fatal(err)
	}
	gone, err := RemoveKey(path, "work")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(gone, ",") != "web1" {
		t.Fatalf("removed hosts %v, want web1 only (ibvm is still used by the key ibvm)", gone)
	}
	if got := read(t, path); got != editBase {
		t.Fatalf("after add and remove the file is not as it was:\n%s", got)
	}
}

func TestRemovingTheLastKeyOfAServerRemovesTheServer(t *testing.T) {
	path := writePolicy(t, editBase)
	gone, err := RemoveKey(path, "ibvm")
	if err != nil {
		t.Fatal(err)
	}
	text := read(t, path)
	if strings.Join(gone, ",") != "ibvm" || strings.Contains(text, "[[host]]") || strings.Contains(text, "[[key]]") {
		t.Fatalf("removed %v; file now:\n%s", gone, text)
	}
	if !strings.Contains(text, "# This computer's local agent.\n[[agent]]") {
		t.Fatal("the comment above another block was lost")
	}
	if _, err := RemoveKey(path, "ibvm"); err == nil {
		t.Fatal("removing a key that is not there was accepted")
	}
}

func TestAnAddressIsAddedToTheAgentsListAndKeepsTheRestOfTheFile(t *testing.T) {
	path := writePolicy(t, strings.Replace(editBase, `name   = "mac"`, "name   = \"mac\"\nsource_addresses = [\"10.77.0.1\", \"10.200.106.172\"]  # from the tailnet", 1))
	changed, err := AllowFrom(path, "", "10.100.100.90")
	if err != nil || !changed {
		t.Fatalf("changed=%v, err=%v", changed, err)
	}
	text := read(t, path)
	if !strings.Contains(text, `source_addresses = ["10.77.0.1", "10.200.106.172", "10.100.100.90"]  # from the tailnet`) {
		t.Fatalf("the list is not as expected:\n%s", text)
	}
	if !strings.Contains(text, "# Written by hand; this comment must survive every edit.") {
		t.Fatal("the edit lost a comment")
	}
	p, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Agent("mac").SourceAddresses; len(got) != 3 || got[2] != "10.100.100.90/32" {
		t.Fatalf("the agent's addresses are %v", got)
	}
	if changed, err := AllowFrom(path, "mac", "10.100.100.90"); err != nil || changed {
		t.Fatalf("adding it again: changed=%v, err=%v", changed, err)
	}
}

func TestAnAgentAllowedFromAnywhereNeedsNoAddress(t *testing.T) {
	path := writePolicy(t, editBase)
	if changed, err := AllowFrom(path, "", "10.100.100.90"); err != nil || changed {
		t.Fatalf("changed=%v, err=%v", changed, err)
	}
	if read(t, path) != editBase {
		t.Fatal("the file changed")
	}
}

func TestAllowingFromRefusesWhatIsNotAnAddress(t *testing.T) {
	path := writePolicy(t, strings.Replace(editBase, `name   = "mac"`, "name   = \"mac\"\nsource_addresses = [\"10.77.0.1\"]", 1))
	for _, bad := range []string{"", "10.0.0.0/8", "example.com", `1.2.3.4"]`, "1.2.3.4\nx"} {
		if _, err := AllowFrom(path, "", bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if _, err := AllowFrom(path, "nobody", "10.0.0.1"); err == nil {
		t.Error("an unknown agent was accepted")
	}
}

func TestAnImportDeclaresNewKeysAndGivesExistingOnesTheirNewServersInOneChange(t *testing.T) {
	path := writePolicy(t, editBase)
	if err := AddKey(path, NewKey{Name: "runners", Servers: []NewServer{{Name: "r1", Address: "10.1.0.1", Port: 22}}, Users: []string{"ubuntu"}}); err != nil {
		t.Fatal(err)
	}
	err := Import(path, []NewKey{
		{Name: "runners", Users: []string{"ubuntu"}, Servers: []NewServer{{Name: "r2", Address: "10.1.0.2", Port: 22}, {Name: "r1", Address: "10.1.0.1", Port: 22}}},
		{Name: "hetzner", Users: []string{"root"}, Servers: []NewServer{{Name: "h1", Address: "h1.example.com", Port: 2222}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if k := p.Key("runners"); k == nil || strings.Join(k.HostNames, ",") != "r1,r2" {
		t.Fatalf("runners as loaded: %+v", k)
	}
	if k := p.Key("hetzner"); k == nil || strings.Join(k.HostNames, ",") != "h1" || p.Host("h1").Port != 2222 {
		t.Fatalf("hetzner as loaded: %+v", k)
	}
	if !strings.HasPrefix(read(t, path), "# Written by hand;") {
		t.Fatal("the hand-written comment at the top was lost")
	}
}

func TestAnImportChangesNothingIfAnyPartOfItIsWrong(t *testing.T) {
	path := writePolicy(t, editBase)
	before := read(t, path)
	cases := map[string][]NewKey{
		"other users, key with a label":         {{Name: "ibvm", Users: []string{"root"}, Servers: []NewServer{{Name: "x", Address: "10.0.0.9", Port: 22}}}},
		"a key that names its servers by label": {{Name: "ibvm", Users: []string{"ubuntu"}, Servers: []NewServer{{Name: "x", Address: "10.0.0.9", Port: 22}}}},
		"a known server at another address":     {{Name: "new", Users: []string{"root"}, Servers: []NewServer{{Name: "ibvm", Address: "10.9.9.9", Port: 22}}}},
		"a good key, then a bad one": {
			{Name: "fine", Users: []string{"root"}, Servers: []NewServer{{Name: "ok", Address: "10.0.0.8", Port: 22}}},
			{Name: "bad name!", Users: []string{"root"}, Servers: []NewServer{{Name: "y", Address: "10.0.0.7", Port: 22}}},
		},
	}
	for what, keys := range cases {
		if err := Import(path, keys); err == nil {
			t.Errorf("%s was imported", what)
		}
		if read(t, path) != before {
			t.Fatalf("%s: the policy file changed", what)
		}
	}
}

func TestAKeyLogsInAsTheUserWrittenWithAServer(t *testing.T) {
	path := writePolicy(t, editBase+`
[[host]]
name    = "web1"
address = "10.0.1.1"

[[host]]
name    = "web2"
address = "10.0.1.2"

[[host]]
name    = "proxy"
address = "10.0.1.3"

[[key]]
name    = "fleet"
agent   = "mac"
hosts   = "web1,web2,ubuntu@proxy,admin@proxy"
users   = ["root"]
max_ttl = "2h"

[[key]]
name    = "labelled"
agent   = "mac"
hosts   = "web1,deploy@label:ibvm"
users   = ["root"]
max_ttl = "2h"
`)
	p, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	k := p.Key("fleet")
	if strings.Join(k.HostNames, ",") != "proxy,web1,web2" {
		t.Fatalf("its servers: %v", k.HostNames)
	}
	if got := strings.Join(k.UsersOn("proxy"), ","); got != "admin,ubuntu" {
		t.Errorf("on the server written with users it logs in as %s", got)
	}
	if got := strings.Join(k.UsersOn("web1"), ","); got != "root" {
		t.Errorf("on a server written plainly it logs in as %s", got)
	}
	// What an approval states and signs.
	if got := k.KeyUsers().String(); got != "admin@proxy,ubuntu@proxy,root@web1,root@web2" {
		t.Errorf("an approval would say %q", got)
	}
	if got := p.Key("ibvm").KeyUsers().String(); got != "ubuntu" {
		t.Errorf("a key with the same users everywhere says %q, which must stay as it always was", got)
	}
	if got := p.Key("labelled").KeyUsers().String(); got != "deploy@ibvm,root@web1" {
		t.Errorf("a user written with a label: %q", got)
	}
	for what, hosts := range map[string]string{
		"a user that is not a name": "web1,ro ot@proxy",
		"a user with no server":     "web1,ubuntu@",
		"a server nobody has":       "web1,ubuntu@nowhere",
	} {
		bad := writePolicy(t, strings.Replace(read(t, path), `"web1,web2,ubuntu@proxy,admin@proxy"`, `"`+hosts+`"`, 1))
		if _, _, err := Load(bad); err == nil {
			t.Errorf("%s was loaded", what)
		}
	}
}

func TestServersAreAddedWithTheirOwnUsersWhereTheyDiffer(t *testing.T) {
	path := writePolicy(t, editBase)
	servers, err := ParseServers("web1=10.0.1.1 web2=10.0.1.2 ubuntu@proxy=10.0.1.3:2222")
	if err != nil || len(servers) != 3 || strings.Join(servers[2].Users, ",") != "ubuntu" || servers[2].Name != "proxy" || servers[2].Port != 2222 {
		t.Fatalf("read %+v: %v", servers, err)
	}
	if _, err := ParseServers("ro!ot@proxy=10.0.1.3"); err == nil {
		t.Error("a user that is not a name was read")
	}
	if err := AddKey(path, NewKey{Name: "fleet", Servers: servers, Users: []string{"root"}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, path), `hosts   = "web1,web2,ubuntu@proxy"`) {
		t.Fatalf("the key was written as:\n%s", read(t, path))
	}
	// More servers for the key that exists: one as the key's own user, one as another, and the
	// plan's own users are not the key's.
	err = Import(path, []NewKey{{Name: "fleet", Users: []string{"ubuntu"}, Servers: []NewServer{
		{Name: "bastion", Address: "10.0.1.4", Port: 22},
		{Name: "web3", Address: "10.0.1.5", Port: 22, Users: []string{"root"}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Key("fleet").KeyUsers().String(); got != "ubuntu@bastion,ubuntu@proxy,root@web1,root@web2,root@web3" {
		t.Fatalf("the key now logs in as %q", got)
	}
	if !strings.Contains(read(t, path), `hosts   = "web1,web2,ubuntu@proxy,ubuntu@bastion,web3"`) {
		t.Fatalf("the key was written as:\n%s", read(t, path))
	}
	// A server it has already keeps its user: that is a person's edit.
	before := read(t, path)
	err = AddServers(path, "fleet", []NewServer{{Name: "web1", Users: []string{"ubuntu"}}})
	if err == nil || !strings.Contains(err.Error(), "already a server of key fleet, as root") {
		t.Fatalf("giving a server another user: %v", err)
	}
	if err := AddServers(path, "fleet", []NewServer{{Name: "web1", Users: []string{"root"}}}); err != nil || read(t, path) != before {
		t.Fatalf("naming a server it has, with the user it has, changed something: %v", err)
	}
}

func TestTheBackupNotificationIsSwitchedAndAnNtfyTopicIsKeptWhenTurnedOff(t *testing.T) {
	path := writePolicy(t, editBase)
	letters := func(n int) (string, error) { return strings.Repeat("a", n), nil }
	topic, err := SetNotify(path, NewNotify{Kind: "ntfy"}, letters)
	if err != nil {
		t.Fatal(err)
	}
	if topic != "https://ntfy.sh/secondkey-"+strings.Repeat("a", 24) {
		t.Fatalf("topic %q", topic)
	}
	p, _, err := Load(path)
	if err != nil || len(p.Broker.Notify) != 1 || p.Broker.Notify[0] != "ntfy" || p.Notify.Ntfy.URL != topic {
		t.Fatalf("ntfy on: %v %+v", err, p.Broker.Notify)
	}
	if !strings.Contains(read(t, path), "this comment must survive every edit") || !strings.Contains(read(t, path), `hosts   = "label:ibvm"`) {
		t.Error("the rest of the file changed")
	}

	// Off: the topic stays, so that on again needs nothing new in the ntfy app.
	if _, err := SetNotify(path, NewNotify{Kind: "none"}, letters); err != nil {
		t.Fatal(err)
	}
	p, _, _ = Load(path)
	if len(p.Broker.Notify) != 0 || p.Notify.Ntfy == nil || p.Notify.Ntfy.URL != topic {
		t.Fatalf("ntfy off: %+v %+v", p.Broker.Notify, p.Notify.Ntfy)
	}
	other := func(n int) (string, error) { return strings.Repeat("b", n), nil }
	if again, err := SetNotify(path, NewNotify{Kind: "ntfy"}, other); err != nil || again != topic {
		t.Fatalf("on again: %q %v, want the kept topic", again, err)
	}
	if fresh, err := SetNotify(path, NewNotify{Kind: "ntfy", NewTopic: true}, other); err != nil || fresh == topic || strings.Count(read(t, path), "[notify.ntfy]") != 1 {
		t.Fatalf("a new topic: %q %v", fresh, err)
	}

	// Telegram takes ntfy's place; a token that is not one changes nothing.
	before := read(t, path)
	if _, err := SetNotify(path, NewNotify{Kind: "telegram", Token: "nonsense", Chat: "12345"}, letters); err == nil || read(t, path) != before {
		t.Fatal("a bad token was taken, or the file changed")
	}
	token := "123456789:" + strings.Repeat("A", 35)
	if _, err := SetNotify(path, NewNotify{Kind: "telegram", Token: token, Chat: "12345"}, letters); err != nil {
		t.Fatal(err)
	}
	p, _, err = Load(path)
	if err != nil || len(p.Broker.Notify) != 1 || p.Broker.Notify[0] != "telegram" || p.Notify.Telegram.Token != token || p.Notify.Ntfy == nil {
		t.Fatalf("telegram on: %v %+v", err, p.Broker.Notify)
	}
	if _, err := SetNotify(path, NewNotify{Kind: "pigeon"}, letters); err == nil {
		t.Error("an unknown kind was taken")
	}
}

func TestAKeysTimesChangeInPlaceAndKeepTheRestOfTheFile(t *testing.T) {
	path := writePolicy(t, editBase+"\n# The NAS, by hand.\n[[host]]\nname = \"nas\"\naddress = \"192.168.1.20\"\n")
	if err := SetTimes(path, "ibvm", 8*time.Hour, 90*time.Minute); err != nil {
		t.Fatal(err)
	}
	p, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if k := p.Key("ibvm"); k.MaxTTL.Duration != 8*time.Hour || k.DefaultTTL.Duration != 90*time.Minute {
		t.Fatalf("times as loaded: %s, usually %s", k.MaxTTL.Duration, k.DefaultTTL.Duration)
	}
	text := read(t, path)
	if !strings.Contains(text, "max_ttl = \"8h\"\ndefault_ttl = \"90m\"\n") || strings.Count(text, "default_ttl") != 1 {
		t.Fatalf("the key's block:\n%s", text)
	}
	if !strings.HasPrefix(text, "# Written by hand;") || !strings.Contains(text, "# The NAS, by hand.\n[[host]]") {
		t.Fatalf("a hand-written line was lost:\n%s", text)
	}
	// Again: the usual time is replaced, not added twice; none takes it out.
	if err := SetTimes(path, "ibvm", time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	if text := read(t, path); strings.Contains(text, "default_ttl") || !strings.Contains(text, "max_ttl = \"1h\"") {
		t.Fatalf("after taking the usual time out:\n%s", text)
	}
}

func TestAKeysTimesRefuseWhatWouldBeWrong(t *testing.T) {
	cases := map[string]struct {
		key        string
		max, usual time.Duration
	}{
		"an unknown key":                  {"web", time.Hour, 0},
		"no longest time":                 {"ibvm", 0, 0},
		"longer than a day":               {"ibvm", 25 * time.Hour, 0},
		"a usual time beyond the longest": {"ibvm", time.Hour, 2 * time.Hour},
		"a usual time of seconds":         {"ibvm", time.Hour, 30 * time.Second},
	}
	for what, c := range cases {
		path := writePolicy(t, editBase)
		if err := SetTimes(path, c.key, c.max, c.usual); err == nil {
			t.Errorf("%s: accepted", what)
		}
		if read(t, path) != editBase {
			t.Errorf("%s: the file changed although the edit was refused", what)
		}
	}
}

func TestAPolicyRefusesAUsualUnlockLongerThanTheLongest(t *testing.T) {
	path := writePolicy(t, strings.Replace(editBase, "max_ttl = \"2h\"", "max_ttl = \"2h\"\ndefault_ttl = \"3h\"", 1))
	if _, _, err := Load(path); err == nil || !strings.Contains(err.Error(), "default_ttl") {
		t.Fatalf("loaded, or another error: %v", err)
	}
}

// fleetBase is editBase with a key of plain server names, one of them logged in to as another
// user, and a server another key uses too.
const fleetBase = editBase + `
[[host]]
name    = "web1"
address = "203.0.113.10"

[[host]]
name    = "db1"
address = "203.0.113.11"

# The proxy, kept by hand.
[[host]]
name    = "proxy"
address = "203.0.113.12"

# The fleet, by hand.
[[key]]
name    = "fleet"
agent   = "mac"
hosts   = "web1, db1,ubuntu@proxy" # the web and database servers
users   = ["root"]  # who it logs in as
max_ttl = "2h"

[[key]]
name    = "db"
agent   = "mac"
hosts   = "db1"
users   = ["postgres"]
max_ttl = "1h"
`

func TestOpenOnlyIsTurnedOnAndOffInTheKeysBlockAlone(t *testing.T) {
	path := writePolicy(t, fleetBase)
	if err := SetOpenOnly(path, "fleet", true); err != nil {
		t.Fatal(err)
	}
	p, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Key("fleet").OpenOnly || p.Key("db").OpenOnly || p.Key("ibvm").OpenOnly {
		t.Fatalf("open_only as loaded: fleet %v, db %v, ibvm %v", p.Key("fleet").OpenOnly, p.Key("db").OpenOnly, p.Key("ibvm").OpenOnly)
	}
	if err := SetOpenOnly(path, "fleet", true); err != nil {
		t.Fatal(err)
	}
	text := read(t, path)
	if strings.Count(text, "open_only") != 1 || !strings.Contains(text, "max_ttl = \"2h\"\nopen_only = true\n") {
		t.Fatalf("the key's block:\n%s", text)
	}
	if !strings.Contains(text, "# The fleet, by hand.\n[[key]]") || !strings.Contains(text, "# who it logs in as") {
		t.Fatalf("a hand-written line was lost:\n%s", text)
	}
	if err := SetOpenOnly(path, "fleet", false); err != nil {
		t.Fatal(err)
	}
	if read(t, path) != fleetBase {
		t.Fatalf("turned off again, the file is not as it was:\n%s", read(t, path))
	}
	if err := SetOpenOnly(path, "web", true); err == nil {
		t.Error("an unknown key was accepted")
	}
}

func TestAKeysUsersChangeAndAServerWithItsOwnUserKeepsIt(t *testing.T) {
	path := writePolicy(t, fleetBase)
	if err := SetUsers(path, "fleet", []string{"root", "deploy", "root"}); err != nil {
		t.Fatal(err)
	}
	p, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	k := p.Key("fleet")
	if strings.Join(k.Users, ",") != "deploy,root" || strings.Join(k.UsersOn("proxy"), ",") != "ubuntu" || strings.Join(k.UsersOn("web1"), ",") != "deploy,root" {
		t.Fatalf("users as loaded: %v; on proxy %v, on web1 %v", k.Users, k.UsersOn("proxy"), k.UsersOn("web1"))
	}
	if text := read(t, path); !strings.Contains(text, "users   = [\"deploy\", \"root\"]  # who it logs in as\n") {
		t.Fatalf("the users line:\n%s", text)
	}
	if strings.Join(p.Key("db").Users, ",") != "postgres" {
		t.Fatal("another key's users changed")
	}
}

func TestAKeysUsersRefuseWhatWouldBeWrong(t *testing.T) {
	git := editBase + "\n[[host]]\nname = \"github\"\naddress = \"github.com\"\n\n[[key]]\nname = \"gh\"\nagent = \"mac\"\nhosts = \"github\"\nusers = [\"git\"]\nmax_ttl = \"1h\"\n"
	aws := editBase + "\n[[host]]\nname = \"aws-123456789012\"\naddress = \"sts.amazonaws.com\"\nport = 443\n\n[[key]]\nname = \"prod\"\nagent = \"mac\"\nhosts = \"aws-123456789012\"\nusers = [\"aws\"]\nmax_ttl = \"1h\"\n"
	signs := editBase + "\n[[host]]\nname = \"sign-secondkey-release\"\naddress = \"ssh-keygen\"\n\n[[key]]\nname = \"release\"\nagent = \"mac\"\nhosts = \"sign-secondkey-release\"\nusers = [\"sign\"]\nmax_ttl = \"1h\"\n"
	cases := map[string]struct {
		base, key string
		users     []string
	}{
		"a key that signs files":            {signs, "release", []string{"root"}},
		"a server key given sign alone":     {fleetBase, "fleet", []string{"sign"}},
		"an unknown key":                    {fleetBase, "web", []string{"root"}},
		"no users":                          {fleetBase, "fleet", nil},
		"a user with a space":               {fleetBase, "fleet", []string{"ro ot"}},
		"a user with a quote":               {fleetBase, "fleet", []string{`root"`}},
		"a key for git hosts":               {git, "gh", []string{"root"}},
		"a key for an AWS account":          {aws, "prod", []string{"root"}},
		"a server key made a git key":       {fleetBase, "fleet", []string{"git"}},
		"a server key given aws for user":   {fleetBase, "fleet", []string{"aws"}},
		"a key for an Azure tenant":         {editBase + "\n[[host]]\nname = \"azure-11111111-2222-3333-4444-555555555555\"\naddress = \"login.microsoftonline.com\"\nport = 443\n\n[[key]]\nname = \"work\"\nagent = \"mac\"\nhosts = \"azure-11111111-2222-3333-4444-555555555555\"\nusers = [\"azure\"]\nmax_ttl = \"1h\"\n", "work", []string{"root"}},
		"a server key given azure for user": {fleetBase, "fleet", []string{"azure"}},
	}
	for what, c := range cases {
		path := writePolicy(t, c.base)
		if err := SetUsers(path, c.key, c.users); err == nil {
			t.Errorf("%s: accepted", what)
		}
		if read(t, path) != c.base {
			t.Errorf("%s: the file changed although the edit was refused", what)
		}
	}
}

func TestRemovingAServerTakesItOutOfTheKeyAndOutOfThePolicyWhenNothingElseUsesIt(t *testing.T) {
	path := writePolicy(t, fleetBase)
	gone, err := RemoveServer(path, "fleet", "proxy")
	if err != nil || !gone {
		t.Fatalf("proxy: gone %v, %v", gone, err)
	}
	p, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.Key("fleet").HostNames, ",") != "db1,web1" || p.Host("proxy") != nil {
		t.Fatalf("after taking proxy out: %v, host %+v", p.Key("fleet").HostNames, p.Host("proxy"))
	}
	text := read(t, path)
	if strings.Contains(text, "The proxy, kept by hand") || !strings.Contains(text, `hosts   = "web1,db1" # the web and database servers`) {
		t.Fatalf("the file:\n%s", text)
	}
	// db1 is the db key's too: it leaves the fleet key and stays in the policy.
	if gone, err := RemoveServer(path, "fleet", "db1"); err != nil || gone {
		t.Fatalf("db1: gone %v, %v", gone, err)
	}
	if p, _, _ := Load(path); strings.Join(p.Key("fleet").HostNames, ",") != "web1" || p.Host("db1") == nil || strings.Join(p.Key("db").HostNames, ",") != "db1" {
		t.Fatal("db1 went from the policy although the db key uses it")
	}
	if !strings.HasPrefix(read(t, path), "# Written by hand;") {
		t.Fatal("the hand-written comment at the top was lost")
	}
}

func TestRemovingAServerRefusesTheLastOneALabelAndOneTheKeyLacks(t *testing.T) {
	cases := map[string]struct{ key, server string }{
		"the key's last server":           {"db", "db1"},
		"a key that names hosts by label": {"ibvm", "ibvm"},
		"a server the key does not have":  {"db", "web1"},
		"an unknown key":                  {"web", "web1"},
		"a bad server name":               {"fleet", "web1,db1"},
	}
	for what, c := range cases {
		path := writePolicy(t, fleetBase)
		if _, err := RemoveServer(path, c.key, c.server); err == nil {
			t.Errorf("%s: accepted", what)
		}
		if read(t, path) != fleetBase {
			t.Errorf("%s: the file changed although the edit was refused", what)
		}
	}
}

func TestMovingAServerToANewKeyGivesItTheOldKeysUsersTimesAndOpenOnly(t *testing.T) {
	path := writePolicy(t, fleetBase)
	if err := SetTimes(path, "fleet", 8*time.Hour, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := SetOpenOnly(path, "fleet", true); err != nil {
		t.Fatal(err)
	}
	created, retired, err := MoveServer(path, "fleet", "proxy", "proxy")
	if err != nil || !created || retired {
		t.Fatalf("created %v, retired %v, %v", created, retired, err)
	}
	p, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	k := p.Key("proxy")
	if k == nil || strings.Join(k.HostNames, ",") != "proxy" || strings.Join(k.UsersOn("proxy"), ",") != "ubuntu" {
		t.Fatalf("the new key: %+v", k)
	}
	if k.Agent != "mac" || k.MaxTTL.Duration != 8*time.Hour || k.DefaultTTL.Duration != time.Hour || !k.OpenOnly {
		t.Fatalf("the new key's agent, times and open_only: %+v", k)
	}
	if strings.Join(p.Key("fleet").HostNames, ",") != "db1,web1" || p.Host("proxy") == nil {
		t.Fatalf("fleet keeps %v; the host is %+v", p.Key("fleet").HostNames, p.Host("proxy"))
	}
	if !strings.Contains(read(t, path), "# The proxy, kept by hand.") {
		t.Fatal("the server's own block, with its comment, was lost")
	}
}

func TestMovingAServerToAKeyThatExistsAddsItThereAsTheUsersItHad(t *testing.T) {
	path := writePolicy(t, fleetBase)
	created, retired, err := MoveServer(path, "fleet", "web1", "db")
	if err != nil || created || retired {
		t.Fatalf("created %v, retired %v, %v", created, retired, err)
	}
	p, _, _ := Load(path)
	if db := p.Key("db"); strings.Join(db.HostNames, ",") != "db1,web1" || strings.Join(db.UsersOn("web1"), ",") != "root" || strings.Join(db.UsersOn("db1"), ",") != "postgres" {
		t.Fatalf("db: %v, as %v on web1", db.HostNames, db.UsersOn("web1"))
	}
	if strings.Join(p.Key("fleet").HostNames, ",") != "db1,proxy" || p.Host("web1") == nil {
		t.Fatalf("fleet keeps %v", p.Key("fleet").HostNames)
	}
}

func TestAKeysOnlyServerMovesOnlyToAKeyThatExistsAndTheOldKeyLeavesThePolicy(t *testing.T) {
	path := writePolicy(t, fleetBase)
	if _, _, err := MoveServer(path, "fleet", "proxy", "proxy"); err != nil {
		t.Fatal(err)
	}
	created, retired, err := MoveServer(path, "proxy", "proxy", "db")
	if err != nil || created || !retired {
		t.Fatalf("created %v, retired %v, %v", created, retired, err)
	}
	p, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if p.Key("proxy") != nil {
		t.Fatal("the key with no server left is still in the policy")
	}
	if db := p.Key("db"); strings.Join(db.HostNames, ",") != "db1,proxy" || strings.Join(db.UsersOn("proxy"), ",") != "ubuntu" {
		t.Fatalf("db: %v, as %v on proxy", db.HostNames, db.UsersOn("proxy"))
	}
	if p.Host("proxy") == nil || !strings.Contains(read(t, path), "# The proxy, kept by hand.") {
		t.Fatal("the server's own block went with the old key")
	}
}

func TestMovingAServerRefusesWhatWouldLeaveAKeyEmptyOrTakeItTwice(t *testing.T) {
	cases := map[string]struct{ from, server, to string }{
		"the key's last server":               {"db", "db1", "dbnew"},
		"a key that names hosts by label":     {"ibvm", "ibvm", "vm"},
		"a server the key does not have":      {"db", "web1", "web"},
		"an unknown key":                      {"web", "web1", "w"},
		"a server the other key has":          {"fleet", "db1", "db"},
		"the same key":                        {"fleet", "web1", "fleet"},
		"a bad name for the new key":          {"fleet", "web1", "web 1"},
		"a key that names its hosts by label": {"fleet", "web1", "ibvm"},
	}
	for what, c := range cases {
		path := writePolicy(t, fleetBase)
		if _, _, err := MoveServer(path, c.from, c.server, c.to); err == nil {
			t.Errorf("%s: accepted", what)
		}
		if read(t, path) != fleetBase {
			t.Errorf("%s: the file changed although the move was refused", what)
		}
	}
}

// A policy gains a second agent when another Mac asks through this broker. A key added after
// that must say whose it is: the commands and the app name this Mac's agent.
func TestWithSeveralAgentsAKeyGoesToTheOneNamedAndToNoneUnnamed(t *testing.T) {
	two := editBase + "\n[[agent]]\nname   = \"laptop\"\npubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK4eJLH2SHVNqgHB91IoiLIvo+iViDjCQOoCS/JKxNdr test\"\n"
	k := NewKey{Name: "work", Servers: []NewServer{{Name: "ibvm"}}, Users: []string{"root"}}
	path := writePolicy(t, two)
	if err := AddKey(path, k); err == nil || !strings.Contains(err.Error(), "more than one agent") {
		t.Fatalf("a key for no agent, with two in the policy: %v", err)
	}
	if read(t, path) != two {
		t.Fatal("the file changed although the edit was refused")
	}
	k.Agent = "laptop"
	if err := AddKey(path, k); err != nil {
		t.Fatal(err)
	}
	p, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Key("work"); got == nil || got.Agent != "laptop" {
		t.Fatalf("the key is not the named agent's: %+v", got)
	}
	k = NewKey{Name: "other", Agent: "nobody", Servers: []NewServer{{Name: "ibvm"}}, Users: []string{"root"}}
	if err := AddKey(path, k); err == nil {
		t.Fatal("a key for an agent the policy does not have was accepted")
	}
}

func TestTheMailboxIsSwitchedInPlaceAndOnIsTheAbsenceOfTheLine(t *testing.T) {
	path := writePolicy(t, editBase)
	before := read(t, path)
	if err := SetMailbox(path, false); err != nil {
		t.Fatal(err)
	}
	if p, _, err := Load(path); err != nil || p.Broker.Mailbox != "off" {
		t.Fatalf("off: %v", err)
	}
	if !strings.Contains(read(t, path), "this comment must survive every edit") || strings.Count(read(t, path), "mailbox") != 1 {
		t.Errorf("the file after off:\n%s", read(t, path))
	}
	// Off twice is off once.
	if err := SetMailbox(path, false); err != nil || strings.Count(read(t, path), "mailbox") != 1 {
		t.Fatalf("off again: %v", err)
	}
	if err := SetMailbox(path, true); err != nil {
		t.Fatal(err)
	}
	if read(t, path) != before {
		t.Errorf("on again does not give the file back:\n%s", read(t, path))
	}

	// With the whole relay off there is nothing to turn on.
	off := writePolicy(t, strings.Replace(editBase, "[broker]\n", "[broker]\nrelay = \"off\"\n", 1))
	was := read(t, off)
	if err := SetMailbox(off, true); err == nil || !strings.Contains(err.Error(), "relay") || read(t, off) != was {
		t.Errorf("on with the relay off: %v", err)
	}
}

// The folder is the signer's, and root edits the file there: a link the signer's account put in
// the way must not lead root to another file.
func TestAnEditNeverWritesThroughALinkNorReadsOne(t *testing.T) {
	path := writePolicy(t, editBase)
	other := filepath.Join(t.TempDir(), "roots-own")
	if err := os.WriteFile(other, []byte("root's"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, path+".new"); err != nil {
		t.Fatal(err)
	}
	if err := SetTimes(path, "ibvm", time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	if got := read(t, other); got != "root's" {
		t.Errorf("the edit went through the link: %q", got)
	}
	if !strings.Contains(read(t, path), "1h") {
		t.Error("the edit was lost")
	}
	real := path + ".real"
	if err := os.Rename(path, real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, path); err != nil {
		t.Fatal(err)
	}
	if err := SetTimes(path, "ibvm", 2*time.Hour, 0); err == nil || !strings.Contains(err.Error(), "link") {
		t.Errorf("a policy that is a link was edited: %v", err)
	}
}

func TestAKeyIsMadeToStayUnlockedUntilLockedAndBackAndASigningKeyIsRefused(t *testing.T) {
	path := writePolicy(t, fleetBase)
	if err := SetUntilLocked(path, "fleet", true); err != nil {
		t.Fatal(err)
	}
	p, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	k := p.Key("fleet")
	if !k.UntilLocked || p.Key("db").UntilLocked {
		t.Fatalf("until_locked as loaded: fleet %v, db %v", k.UntilLocked, p.Key("db").UntilLocked)
	}
	if k.Longest() != wire.UntilLockedLongest || k.Usual() != wire.UntilLockedLongest || k.OpenLongest() != wire.UntilLockedLongest {
		t.Errorf("longest %s, usual %s, opened on the pages %s", k.Longest(), k.Usual(), k.OpenLongest())
	}
	if k.MaxTTL.Duration != 2*time.Hour {
		t.Errorf("max_ttl changed to %s; it counts again once until_locked is off", k.MaxTTL.Duration)
	}
	text := read(t, path)
	if strings.Count(text, "until_locked") != 1 || !strings.Contains(text, "max_ttl = \"2h\"\nuntil_locked = true\n") {
		t.Fatalf("the key's block:\n%s", text)
	}
	if err := SetUntilLocked(path, "fleet", false); err != nil {
		t.Fatal(err)
	}
	if read(t, path) != fleetBase {
		t.Fatalf("turned off again, the file is not as it was:\n%s", read(t, path))
	}
	if p, _, _ = Load(path); p.Key("fleet").Longest() != 2*time.Hour || p.Key("fleet").OpenLongest() != 2*time.Hour {
		t.Errorf("off: longest %s", p.Key("fleet").Longest())
	}

	signing := writePolicy(t, editBase+"\n[[host]]\nname = \"sign-secondkey-release\"\naddress = \"ssh-keygen\"\n\n[[key]]\nname = \"release\"\nagent = \"mac\"\nhosts = \"sign-secondkey-release\"\nusers = [\"sign\"]\nmax_ttl = \"1h\"\n")
	if err := SetUntilLocked(signing, "release", true); err == nil || !strings.Contains(err.Error(), "signs files") {
		t.Errorf("a key that signs files was made to stay unlocked: %v", err)
	}
}
