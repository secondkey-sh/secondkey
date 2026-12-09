package signer

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/audit"
	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/passkey/softkey"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// actOut runs one passkey-signed action as ivan and decodes what the signer answers.
func (f *fixture) actOut(in wire.UIRequest, out any) int {
	f.t.Helper()
	in.Token = f.token
	var ch wire.UIChallenge
	if status := f.ui("act.begin", in, &ch); status != 200 {
		return status
	}
	return f.ui("act.finish", wire.UIRequest{Token: f.token, ChallengeID: ch.ChallengeID, Assertion: f.key.Assert(decodeChallenge(f.t, ch))}, out)
}

func (f *fixture) home() wire.UIHome {
	f.t.Helper()
	var h wire.UIHome
	if status := f.ui("home", wire.UIRequest{Token: f.token}, &h); status != 200 {
		f.t.Fatalf("home: %d", status)
	}
	return h
}

func keyOn(h wire.UIHome, name string) wire.UIKey {
	for _, k := range h.Keys {
		if k.Name == name {
			return k
		}
	}
	return wire.UIKey{}
}

func TestTheFirstPageShowsOneStatePerKey(t *testing.T) {
	f := setup(t)
	if k := keyOn(f.home(), "fleet"); k.Status != "missing" || k.Unlocked || k.Online {
		t.Fatalf("a key nobody made: %+v", k)
	}
	f.readyKey("fleet")
	k := keyOn(f.home(), "fleet")
	if k.Status != "ready" || k.Unlocked || k.Waiting || k.Code == "" || !k.Online {
		t.Fatalf("a locked key, its agent just heard from: %+v", k)
	}
	before := f.home().State

	// The approver unlocks from their side: the key waits for the agent machine.
	if f.act(wire.UIRequest{Action: "open", Key: "fleet", Duration: "1h", Note: "morning"}) != 200 {
		t.Fatal("open failed")
	}
	k = keyOn(f.home(), "fleet")
	if !k.Waiting || k.Unlocked || !k.ByYou || k.Grant == "" || k.Note != "morning" {
		t.Fatalf("after the approver unlocked: %+v", k)
	}
	opened := k.Grant
	if f.home().State == before {
		t.Error("the page's state did not change, so it would not reload")
	}
	// The agent machine picks it up. Still one card, and locking it means ending what was opened.
	_, v, _ := f.unlock("fleet")
	f.call("POST", "/v1/keys/fleet/signed", wire.KeySigned{Grant: v.ID, Host: "vm1", User: "root"}, nil)
	k = keyOn(f.home(), "fleet")
	if !k.Unlocked || k.Waiting || !k.ByYou || k.Grant != opened || k.Logins != 1 {
		t.Fatalf("after the agent picked it up: %+v", k)
	}
	if len(f.home().Grants) != 0 {
		t.Errorf("key unlocks also listed as other access: %+v", f.home().Grants)
	}
	if f.act(wire.UIRequest{Action: "revoke", ID: k.Grant}) != 200 {
		t.Fatal("lock failed")
	}
	if k = keyOn(f.home(), "fleet"); k.Unlocked || k.Waiting {
		t.Fatalf("after locking: %+v", k)
	}
	// An unlock the agent asked for is one card too, and names who approved.
	_, v, _ = f.unlock("fleet")
	if len(f.home().Pending) != 1 {
		t.Fatal("the request is not waiting on the first page")
	}
	f.approve(v.ID, "")
	if k = keyOn(f.home(), "fleet"); !k.Unlocked || k.ByYou || k.Grant != v.ID || k.By != "ivan" {
		t.Fatalf("after approving a request: %+v", k)
	}
	// An agent that has gone quiet is shown as such.
	f.clock = f.clock.Add(time.Minute)
	if k = keyOn(f.home(), "fleet"); k.Online || k.Seen.IsZero() {
		t.Fatalf("a minute after the agent last asked: %+v", k)
	}
}

func TestPasskeysAreAddedNamedAndRemovedWithASignature(t *testing.T) {
	f := setup(t)
	list := func() []wire.UIPasskey {
		var p wire.UIPasskeys
		f.ui("passkeys", wire.UIRequest{Token: f.token}, &p)
		return p.Passkeys
	}
	first := passkey.Fingerprint(&f.core.st.Approvers["ivan"][0].Credential)
	if l := list(); len(l) != 1 || !l[0].Current || l[0].Code != first {
		t.Fatalf("one passkey to begin with: %+v", l)
	}
	if status := f.act(wire.UIRequest{Action: "remove_passkey", ID: first}); status != 409 {
		t.Fatalf("the only passkey was removable: %d", status)
	}
	// Adding takes a code from the console and a signature from a passkey already held; the
	// link it gives then needs nothing more.
	if status := f.ui("act.begin", wire.UIRequest{Action: "add_passkey"}, nil); status != 401 {
		t.Fatalf("a passkey could be added without a sign-in: %d", status)
	}
	code, err := f.core.ApproverCode("ivan")
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]string
	if status := f.actOut(wire.UIRequest{Action: "add_passkey", Code: code}, &out); status != 200 || out["enrol_token"] == "" {
		t.Fatalf("add_passkey: %d %v", status, out)
	}
	var ch wire.UIChallenge
	if status := f.ui("enrol.begin", wire.UIRequest{EnrolToken: out["enrol_token"]}, &ch); status != 200 {
		t.Fatalf("enrol.begin: %d", status)
	}
	second := softkey.New(testRP)
	var done map[string]string
	if status := f.ui("enrol.finish", wire.UIRequest{EnrolToken: out["enrol_token"], ChallengeID: ch.ChallengeID, Attestation: second.Register(decodeChallenge(t, ch))}, &done); status != 200 || done["enrolled"] != "yes" {
		t.Fatalf("enrol.finish: %d %v", status, done)
	}
	if status := f.ui("enrol.begin", wire.UIRequest{EnrolToken: out["enrol_token"]}, nil); status == 200 {
		t.Error("the link worked twice")
	}
	if len(list()) != 2 {
		t.Fatalf("the new passkey is not listed: %+v", list())
	}
	token2 := f.signin(second)
	if token2 == "" {
		t.Fatal("the new passkey cannot sign in")
	}
	// Rename the new one, then remove it: its sign-in ends with it.
	code2 := done["fingerprint"]
	if status := f.act(wire.UIRequest{Action: "rename_passkey", ID: code2, Name: "iPad"}); status != 200 {
		t.Fatalf("rename: %d", status)
	}
	named := false
	for _, p := range list() {
		named = named || (p.Code == code2 && p.Name == "iPad")
	}
	if !named {
		t.Errorf("the name was not kept: %+v", list())
	}
	if status := f.act(wire.UIRequest{Action: "rename_passkey", ID: code2, Name: strings.Repeat("x", 41)}); status != 400 {
		t.Errorf("an over-long name: %d", status)
	}
	if status := f.act(wire.UIRequest{Action: "remove_passkey", ID: code2}); status != 200 {
		t.Fatalf("remove: %d", status)
	}
	if status := f.ui("session", wire.UIRequest{Token: token2}, nil); status != 401 {
		t.Errorf("a removed passkey's sign-in still works: %d", status)
	}
	if f.signin(second) != "" {
		t.Error("a removed passkey can still sign in")
	}
	if len(list()) != 1 {
		t.Errorf("after removal: %+v", list())
	}
}

func TestServersAddedOnThePages(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	hostsOf := func(key string) map[string]wire.HostAddr {
		var list wire.KeyList
		f.call("GET", "/v1/keys", nil, &list)
		out := map[string]wire.HostAddr{}
		for _, k := range list.Keys {
			if k.Name == key {
				for _, h := range k.Hosts {
					out[h.Name] = h
				}
			}
		}
		return out
	}
	if len(hostsOf("fleet")) != 2 {
		t.Fatalf("the policy file gives fleet two hosts: %v", hostsOf("fleet"))
	}
	// Adding is a change, so it takes a signature, and the signature covers the list.
	text := "web1 10.0.0.1\nweb2=10.0.0.2:2222\n# a comment\n10.0.0.3\n"
	if status := f.ui("act.begin", wire.UIRequest{Action: "add_hosts", Key: "fleet", Text: text}, nil); status != 401 {
		t.Fatalf("servers could be added without a sign-in: %d", status)
	}
	if status := f.act(wire.UIRequest{Action: "add_hosts", Key: "fleet", Text: text}); status != 200 {
		t.Fatalf("add_hosts: %d", status)
	}
	got := hostsOf("fleet")
	if len(got) != 5 || got["web1"].Address != "10.0.0.1" || got["web1"].Port != 22 || got["web2"].Port != 2222 || got["10.0.0.3"].Address != "10.0.0.3" {
		t.Fatalf("after adding: %v", got)
	}
	if len(hostsOf("crown")) != 1 {
		t.Errorf("servers added to fleet also appeared on crown: %v", hostsOf("crown"))
	}
	for _, bad := range []string{"", "bad name! 10.0.0.9", "web9 10.0.0.9:port", "vm1 10.9.9.9", "a b c d"} {
		if status := f.act(wire.UIRequest{Action: "add_hosts", Key: "fleet", Text: bad}); status == 200 {
			t.Errorf("accepted %q", bad)
		}
	}
	if status := f.act(wire.UIRequest{Action: "add_hosts", Key: "nosuch", Text: "x 10.0.0.9"}); status != 400 {
		t.Errorf("servers were added to a key that does not exist: %d", status)
	}
	// A new unlock covers them; they are in what the approver is shown.
	_, v, _ := f.unlock("fleet")
	if len(v.Hosts) != 5 {
		t.Errorf("an unlock request lists %d hosts, want 5", len(v.Hosts))
	}

	// The agent machine is asked to check, answers, and the page shows it.
	var before wire.GrantList
	f.call("GET", "/v1/grants", nil, &before)
	if before.CheckHosts != 0 {
		t.Fatal("a check was wanted before anyone asked")
	}
	if status := f.ui("hosts.check", wire.UIRequest{Token: f.token}, nil); status != 200 {
		t.Fatalf("hosts.check: %d", status)
	}
	var after wire.GrantList
	f.call("GET", "/v1/grants", nil, &after)
	if after.CheckHosts == 0 {
		t.Fatal("the agent machine is not told that a check is wanted")
	}
	var page wire.UIHosts
	f.ui("hosts", wire.UIRequest{Token: f.token}, &page)
	if !page.Checking {
		t.Error("the page does not say a check is under way")
	}
	if status := f.call("POST", "/v1/keys/fleet/hosts", wire.HostChecks{At: after.CheckHosts, Checks: []wire.HostCheck{
		{Host: "web1", User: "root", State: "installed"}, {Host: "web2", User: "root", State: "refused"},
		{Host: "pve1", User: "root", State: "installed"},  // not one of this key's hosts
		{Host: "vm1", User: "nobody", State: "installed"}, // not one of this key's users
		{Host: "vm2", User: "root", State: "made up"},
	}}, nil); status != 200 {
		t.Fatalf("report: %d", status)
	}
	f.approve(v.ID, "")
	if status := f.call("POST", "/v1/keys/fleet/signed", wire.KeySigned{Grant: v.ID, Host: "web1", User: "root"}, nil); status != 200 {
		t.Fatalf("signed: %d", status)
	}
	page = wire.UIHosts{}
	f.ui("hosts", wire.UIRequest{Token: f.token}, &page)
	rows := map[string]wire.UIHost{}
	for _, h := range page.Hosts {
		rows[h.Name] = h
	}
	if page.Checking || len(rows["web1"].Checks) != 1 || rows["web1"].Checks[0].State != "installed" || rows["web2"].Checks[0].State != "refused" {
		t.Fatalf("after the report: checking=%t web1=%+v web2=%+v", page.Checking, rows["web1"], rows["web2"])
	}
	if len(rows["pve1"].Checks) != 0 || len(rows["vm1"].Checks) != 0 || len(rows["vm2"].Checks) != 0 {
		t.Errorf("answers about other hosts, other users or made-up states were kept: %+v %+v %+v", rows["pve1"], rows["vm1"], rows["vm2"])
	}
	if !rows["web1"].Added || rows["vm1"].Added || rows["web1"].LastLogin.IsZero() {
		t.Errorf("web1=%+v vm1=%+v", rows["web1"], rows["vm1"])
	}
	// Only what was added on the pages is removed there; the policy file's hosts are its own.
	if status := f.act(wire.UIRequest{Action: "remove_host", Key: "fleet", ID: "vm1"}); status != 409 {
		t.Errorf("a host from the policy file was removed on the pages: %d", status)
	}
	if status := f.act(wire.UIRequest{Action: "remove_host", Key: "fleet", ID: "web2"}); status != 200 {
		t.Fatalf("remove_host: %d", status)
	}
	if _, still := hostsOf("fleet")["web2"]; still {
		t.Error("web2 is still one of fleet's hosts")
	}
	// A policy reload keeps what was added.
	if _, err := f.core.Reload(); err != nil {
		t.Fatal(err)
	}
	if len(hostsOf("fleet")) != 4 {
		t.Errorf("after a reload: %v", hostsOf("fleet"))
	}
}

func TestSignInsAndAddedServersSurviveARestart(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	if f.act(wire.UIRequest{Action: "add_hosts", Key: "fleet", Text: "web1 10.0.0.1"}) != 200 {
		t.Fatal("add_hosts failed")
	}
	f.core.Close()
	core, _, err := Open(filepath.Join(f.dir, "policy.toml"), f.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	f.core = core
	core.now = func() time.Time { return f.clock }
	var s wire.UISession
	if status := f.ui("session", wire.UIRequest{Token: f.token}, &s); status != 200 || s.Approver != "ivan" {
		t.Fatalf("the sign-in did not survive the restart: %d", status)
	}
	var page wire.UIHosts
	f.ui("hosts", wire.UIRequest{Token: f.token}, &page)
	found := false
	for _, h := range page.Hosts {
		found = found || h.Name == "web1"
	}
	if !found {
		t.Error("a server added on the pages was lost in the restart")
	}
	// The state file holds only the hash of the sign-in token.
	if b, _ := os.ReadFile(filepath.Join(f.dir, "state.json")); strings.Contains(string(b), f.token) {
		t.Error("the state file contains a sign-in token")
	}
}

func TestALoginNoUnlockAccountsForIsFound(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet") // on vm1 and vm2
	var list wire.KeyList
	f.call("GET", "/v1/keys", nil, &list)
	fp := ""
	for _, k := range list.Keys {
		if k.Name == "fleet" {
			fp = k.Fingerprint
		}
	}
	report := func(host string, entries ...wire.HostLogin) int {
		t.Helper()
		var out map[string]int
		if status := f.call("POST", "/v1/keys/fleet/logins", wire.HostLogins{Host: host, Entries: entries}, &out); status != 200 {
			t.Fatalf("report: %d", status)
		}
		return out["findings"]
	}
	login := func(fingerprint string) wire.HostLogin {
		return wire.HostLogin{Time: f.clock, User: "root", From: "10.0.5.6", Fingerprint: fingerprint}
	}
	before := login(fp)
	before.Time = f.clock.Add(-time.Hour)

	// Unlocked: logins with the key are expected. What happened before the first reading of
	// the logs is not judged, and other people's keys are only counted.
	_, v, _ := f.unlock("fleet")
	f.approve(v.ID, "")
	if n := report("vm1", login(fp), before, login("SHA256:someoneelse")); n != 0 {
		t.Fatalf("logins while unlocked raised %d findings", n)
	}
	f.call("DELETE", "/v1/requests/"+v.ID, nil, nil)

	// Ten minutes after it was locked again, the host's log shows a login with the key.
	f.clock = f.clock.Add(10 * time.Minute)
	if n := report("vm1", login(fp)); n != 1 {
		t.Fatalf("a login with the key while it was locked: %d findings", n)
	}
	if n := report("vm1", login(fp)); n != 0 {
		t.Errorf("the same log line was counted twice")
	}
	h := f.home()
	if len(h.Findings) != 1 || h.Findings[0].Kind != "outside" || h.Findings[0].Host != "vm1" || h.Findings[0].Key != "fleet" {
		t.Fatalf("the first page: %+v", h.Findings)
	}
	if a := f.core.Alerts(); len(a) != 1 {
		t.Fatalf("the approver is told once: %d", len(a))
	}
	if a := f.core.Alerts(); len(a) != 0 {
		t.Error("the approver was told twice")
	}

	// An unlock for vm1 only does not account for a login to vm2.
	priv, _ := sealbox.NewKey()
	var narrow wire.RequestView
	f.call("POST", "/v1/requests", wire.RequestCreate{Mode: "key", Key: "fleet", Hosts: []string{"vm1"}, Recipient: base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())}, &narrow)
	f.approve(narrow.ID, "")
	if n := report("vm1", login(fp)); n != 0 {
		t.Errorf("a login to the host the unlock is for raised a finding")
	}
	if n := report("vm2", login(fp)); n != 1 {
		t.Fatalf("a login to a host the unlock does not cover: %d findings", n)
	}
	kinds := map[string]int{}
	for _, x := range f.home().Findings {
		kinds[x.Kind]++
	}
	if kinds["outside"] != 1 || kinds["uncovered"] != 1 {
		t.Fatalf("findings by kind: %v", kinds)
	}
	// A host that is not the key's, and a report for someone else's key, are refused.
	if status := f.call("POST", "/v1/keys/fleet/logins", wire.HostLogins{Host: "pve1"}, nil); status != 404 {
		t.Errorf("a report about a host the key is not on: %d", status)
	}
	// Dismissing is a change and takes a signature; the finding stays in the audit log.
	id := h.Findings[0].ID
	if status := f.ui("act.begin", wire.UIRequest{Action: "dismiss_finding", ID: id}, nil); status != 401 {
		t.Fatalf("a finding could be dismissed without a sign-in: %d", status)
	}
	if status := f.act(wire.UIRequest{Action: "dismiss_finding", ID: id}); status != 200 {
		t.Fatalf("dismiss: %d", status)
	}
	if len(f.home().Findings) != 1 {
		t.Errorf("after dismissing one of two: %+v", f.home().Findings)
	}
	recs, _ := audit.Read(LogPath(f.dir))
	n := 0
	for _, r := range recs {
		if r.Event == "login_without_unlock" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("the audit log has %d findings, want 2", n)
	}
	// The Servers page counts logins with other keys, and says the log was read.
	var page wire.UIHosts
	f.ui("hosts", wire.UIRequest{Token: f.token}, &page)
	for _, row := range page.Hosts {
		if row.Name == "vm1" && (row.OtherLogins != 1 || row.LogRead.IsZero() || row.LogUnreadable) {
			t.Errorf("vm1 on the Servers page: %+v", row)
		}
	}
}

func TestAKeyThatWasNeverMadeCanBeRemovedFromThePagesAndNoOther(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	if f.act(wire.UIRequest{Action: "remove_key", ID: "fleet"}) == 200 {
		t.Fatal("a key that exists on the Mac was removed from the pages")
	}
	if f.act(wire.UIRequest{Action: "remove_key", ID: "nosuch"}) == 200 {
		t.Fatal("a key that is not declared was removed")
	}
	if keyOn(f.home(), "crown").Status != "missing" {
		t.Fatal("crown should be declared and never made")
	}
	if f.act(wire.UIRequest{Action: "remove_key", ID: "crown"}) != 200 {
		t.Fatal("the never-made key was not removed")
	}
	if f.core.pol.Key("crown") != nil || keyOn(f.home(), "crown").Name != "" {
		t.Fatal("crown is still in force")
	}
	text, _ := os.ReadFile(filepath.Join(f.dir, "policy.toml"))
	if strings.Contains(string(text), `name = "crown"`) || !strings.Contains(string(text), `name = "fleet"`) {
		t.Fatalf("the policy file is not as expected:\n%s", text)
	}
	if !f.logged("key_removed") {
		t.Error("no audit entry for the removal")
	}
	// The signer reads the file again later and it stays gone.
	if _, err := f.core.Reload(); err != nil || f.core.pol.Key("crown") != nil {
		t.Fatalf("after a reload: %v", err)
	}
}
