package signer

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/audit"
	"github.com/secondkey-sh/secondkey/internal/policy"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// makeKey plays the agent machine creating an enclave key: a P-256 key and a fresh unlock
// secret, the secret sealed to the signer's box key. It returns the secret for comparison.
func (f *fixture) makeKey(name string, rotate bool) ([]byte, int) {
	f.t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	pub, _ := ssh.NewPublicKey(&priv.PublicKey)
	secret := make([]byte, 32)
	rand.Read(secret)
	box, _ := base64.StdEncoding.DecodeString(f.core.BoxPublic())
	sealed, err := sealbox.Seal(box, wire.EnrolInfo("ops-agent", name), secret)
	if err != nil {
		f.t.Fatal(err)
	}
	status := f.call("POST", "/v1/keys", wire.KeyCreate{
		Name: name, PublicKey: string(ssh.MarshalAuthorizedKey(pub)), Sealed: base64.StdEncoding.EncodeToString(sealed), Rotate: rotate,
	}, nil)
	return secret, status
}

func (f *fixture) readyKey(name string) []byte {
	f.t.Helper()
	secret, status := f.makeKey(name, false)
	if status != 200 {
		f.t.Fatalf("create key %s: %d", name, status)
	}
	if status := f.act(wire.UIRequest{Action: "confirm_key", ID: name}); status != 200 {
		f.t.Fatalf("confirm key %s: %d", name, status)
	}
	return secret
}

// unlock asks for a key as the local agent would, with a fresh one-time recipient key.
func (f *fixture) unlock(name string) (int, wire.RequestView, *ecdh.PrivateKey) {
	f.t.Helper()
	priv, _ := sealbox.NewKey()
	var v wire.RequestView
	status := f.call("POST", "/v1/requests", wire.RequestCreate{
		Mode: "key", Key: name, Recipient: base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}, &v)
	return status, v, priv
}

func (f *fixture) liveIDs() map[string]bool {
	var list wire.GrantList
	f.call("GET", "/v1/grants", nil, &list)
	out := map[string]bool{}
	for _, g := range list.Grants {
		out[g.ID] = true
	}
	return out
}

func TestAKeysLineNamesNoAddressesThoughTheAgentHasSome(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	line, err := f.core.KeyAuthorized("fleet")
	if err != nil {
		t.Fatal(err)
	}
	// The chip is what ties the key to the Mac; an address list only refused it behind a router.
	if strings.Contains(line, "from=") || !strings.HasPrefix(line, "restrict,pty ecdsa-sha2-nistp256 ") {
		t.Errorf("the line should start with the options and name no addresses: %s", line)
	}
}

func TestAKeyIsUselessUntilCreatedAndConfirmed(t *testing.T) {
	f := setup(t)
	if status, _, _ := f.unlock("fleet"); status != 403 {
		t.Fatalf("a key that was never created was unlocked: %d", status)
	}
	if _, status := f.makeKey("nosuch", false); status != 403 {
		t.Errorf("a key the policy does not declare was accepted: %d", status)
	}
	if _, status := f.makeKey("fleet", false); status != 200 {
		t.Fatalf("create: %d", status)
	}
	if status, _, _ := f.unlock("fleet"); status != 403 {
		t.Fatalf("an unconfirmed key was unlocked: %d", status)
	}
	// Confirming needs the approver's passkey: a view session alone is not enough.
	if status := f.ui("act.finish", wire.UIRequest{Token: f.token}, nil); status == 200 {
		t.Fatal("a key was confirmed without a signature")
	}
	if status := f.act(wire.UIRequest{Action: "confirm_key", ID: "fleet"}); status != 200 {
		t.Fatalf("confirm: %d", status)
	}
	if status, v, _ := f.unlock("fleet"); status != 202 || v.Status != "pending" || v.Key != "fleet" || v.Fingerprint == "" {
		t.Fatalf("a confirmed key did not go to the approver: %d %+v", status, v)
	}
	// Another agent cannot ask for it, and it cannot be created twice.
	other := f.envelope("other", f.agent, "GET", "/v1/keys", nil)
	if status, _ := f.core.HandleAPI(t.Context(), other); status != 401 {
		t.Errorf("another agent's name with this agent's key was accepted: %d", status)
	}
	if _, status := f.makeKey("fleet", false); status != 409 {
		t.Errorf("a second create replaced a confirmed key: %d", status)
	}
}

func TestTheSecretGoesOnlyToTheApprovedRequestsRecipient(t *testing.T) {
	f := setup(t)
	fleet := f.readyKey("fleet")
	crown := f.readyKey("crown")
	if bytes.Equal(fleet, crown) {
		t.Fatal("test keys share a secret")
	}

	status, v, priv := f.unlock("fleet")
	if status != 202 {
		t.Fatalf("unlock: %d", status)
	}
	if v.Grant != nil || len(v.Hosts) != 2 || v.User != "root" {
		t.Fatalf("pending view: %+v", v)
	}
	if f.approve(v.ID, "30m") != 200 {
		t.Fatal("approve failed")
	}
	var got wire.RequestView
	f.call("GET", "/v1/requests/"+v.ID, nil, &got)
	if got.Grant == nil || got.Grant.Sealed == "" || got.Grant.Left != 30*60 {
		t.Fatalf("approved view: %+v", got.Grant)
	}
	box, _ := base64.StdEncoding.DecodeString(got.Grant.Sealed)
	secret, err := sealbox.Open(priv, wire.UnlockInfo(priv.PublicKey().Bytes(), "fleet"), box)
	if err != nil || !bytes.Equal(secret, fleet) {
		t.Fatalf("the recipient could not open its secret: %v", err)
	}
	if bytes.Contains(box, fleet) {
		t.Fatal("the secret travels in clear")
	}
	stranger, _ := sealbox.NewKey()
	if _, err := sealbox.Open(stranger, wire.UnlockInfo(priv.PublicKey().Bytes(), "fleet"), box); err == nil {
		t.Error("someone else's key opened the secret")
	}
	if _, err := sealbox.Open(priv, wire.UnlockInfo(priv.PublicKey().Bytes(), "crown"), box); err == nil {
		t.Error("the box opens as another key's secret")
	}
	// The list of grants, which any holder of the enrolment key can read later, has no secret.
	var list wire.GrantList
	f.call("GET", "/v1/grants", nil, &list)
	if len(list.Grants) != 1 || list.Grants[0].Sealed != "" || list.Grants[0].Key != "fleet" {
		t.Errorf("grant list: %+v", list.Grants)
	}

	// A front end that swaps the recipient after the approver saw the request gets nothing: the
	// passkey signed the request with its recipient.
	_, v2, _ := f.unlock("crown")
	var ch wire.UIChallenge
	if status := f.ui("act.begin", wire.UIRequest{Token: f.token, Action: "approve", ID: v2.ID}, &ch); status != 200 {
		t.Fatalf("act.begin: %d", status)
	}
	f.core.mu.Lock()
	f.core.st.Requests[v2.ID].Recipient = stranger.PublicKey().Bytes()
	f.core.mu.Unlock()
	if status := f.ui("act.finish", wire.UIRequest{Token: f.token, ChallengeID: ch.ChallengeID, Assertion: f.key.Assert(decodeChallenge(t, ch))}, nil); status != 409 {
		t.Fatalf("an approval was accepted for a request whose recipient changed: %d", status)
	}
	// A key request must carry a real recipient, and nothing but the key's name.
	if status := f.call("POST", "/v1/requests", wire.RequestCreate{Mode: "key", Key: "crown", Recipient: "AAAA"}, nil); status != 403 {
		t.Errorf("a bad recipient was accepted: %d", status)
	}
	if status := f.call("POST", "/v1/requests", wire.RequestCreate{Mode: "key", Key: "crown", Hosts: []string{"vm1"},
		Recipient: base64.StdEncoding.EncodeToString(stranger.PublicKey().Bytes())}, nil); status != 403 {
		t.Errorf("a key request that names hosts was accepted: %d", status)
	}
	// Key grants are not renewable: there is no certificate.
	if status := f.call("POST", "/v1/grants/"+v.ID+"/renew", nil, nil); status != 400 {
		t.Errorf("renew of a key grant: %d", status)
	}
}

func TestAKeyGrantOpenedByTheApproverAndRevoked(t *testing.T) {
	f := setup(t)
	fleet := f.readyKey("fleet")
	if status := f.act(wire.UIRequest{Action: "open", Key: "fleet", Duration: "3h"}); status != 403 {
		t.Fatalf("an opened grant longer than the key's max_ttl: %d", status)
	}
	if status := f.act(wire.UIRequest{Action: "open", Key: "fleet", Duration: "1h", Note: "morning"}); status != 200 {
		t.Fatalf("open: %d", status)
	}
	status, v, priv := f.unlock("fleet")
	if status != 200 || v.Grant == nil || v.Grant.Parent == "" || v.Grant.Sealed == "" {
		t.Fatalf("a request under the opened grant was not answered at once: %d %+v", status, v)
	}
	box, _ := base64.StdEncoding.DecodeString(v.Grant.Sealed)
	if secret, err := sealbox.Open(priv, wire.UnlockInfo(priv.PublicKey().Bytes(), "fleet"), box); err != nil || !bytes.Equal(secret, fleet) {
		t.Fatalf("secret under the opened grant: %v", err)
	}
	// The opened grant is for this key only.
	f.readyKey("crown")
	if status, _, _ := f.unlock("crown"); status != 202 {
		t.Fatalf("an opened grant for fleet answered a request for crown: %d", status)
	}
	if !f.liveIDs()[v.ID] {
		t.Fatal("the grant is not listed as live")
	}
	// The local agent reports a login; it shows in the story of the grant.
	if status := f.call("POST", "/v1/keys/fleet/signed", wire.KeySigned{Grant: v.ID, Host: "vm1", User: "root"}, nil); status != 200 {
		t.Fatalf("signed: %d", status)
	}
	if status := f.call("POST", "/v1/keys/crown/signed", wire.KeySigned{Grant: v.ID}, nil); status != 404 {
		t.Errorf("a login was recorded against the wrong key: %d", status)
	}
	var act wire.UIActivity
	f.ui("activity", wire.UIRequest{Token: f.token}, &act)
	found := false
	for _, st := range act.Stories {
		if st.ID == v.ID {
			found = st.Key == "fleet" && st.Released && st.Signatures == 1 && len(st.SignedHosts) == 1 && st.Status == "live"
		}
	}
	if !found {
		t.Errorf("the activity page does not tell the key grant's story: %+v", act.Stories)
	}
	// Revoking the opened grant ends what was unlocked under it: the agent machine sees the
	// grant gone on its next poll and forgets the secret.
	if status := f.act(wire.UIRequest{Action: "revoke", ID: v.Grant.Parent}); status != 200 {
		t.Fatalf("revoke: %d", status)
	}
	if f.liveIDs()[v.ID] {
		t.Fatal("the grant is still live after the revoke")
	}
	// The end time is enforced here too.
	_, v3, _ := f.unlock("fleet")
	f.approve(v3.ID, "10m")
	f.clock = f.clock.Add(11 * time.Minute)
	if f.liveIDs()[v3.ID] {
		t.Fatal("the grant is still live after its end")
	}
	recs, _ := audit.Read(LogPath(f.dir))
	seen := map[string]int{}
	for _, r := range recs {
		seen[r.Event]++
	}
	for _, e := range []string{"key_created", "key_confirmed", "secret_released", "key_signature", "grant_opened"} {
		if seen[e] == 0 {
			t.Errorf("the audit log has no %s entry", e)
		}
	}
	if b, _ := os.ReadFile(LogPath(f.dir)); bytes.Contains(b, []byte(base64.StdEncoding.EncodeToString(fleet))) {
		t.Error("the audit log contains an unlock secret")
	}
}

func TestReplacingAKeyEndsItsGrants(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	_, v, _ := f.unlock("fleet")
	f.approve(v.ID, "")
	if !f.liveIDs()[v.ID] {
		t.Fatal("not live")
	}
	if _, status := f.makeKey("fleet", true); status != 200 {
		t.Fatalf("rotate: %d", status)
	}
	if f.liveIDs()[v.ID] {
		t.Fatal("a grant for the old key is still live after rotation")
	}
	if status, _, _ := f.unlock("fleet"); status != 403 {
		t.Fatalf("the new key was usable before anyone confirmed it: %d", status)
	}
	if status := f.call("DELETE", "/v1/keys/fleet", nil, nil); status != 200 {
		t.Fatalf("delete: %d", status)
	}
	var list wire.KeyList
	f.call("GET", "/v1/keys", nil, &list)
	for _, k := range list.Keys {
		if k.Name == "fleet" && k.Status != "missing" {
			t.Errorf("deleted key is %s", k.Status)
		}
	}
}

func TestAKeyIsNeverARuleMode(t *testing.T) {
	f := setup(t)
	b, _ := os.ReadFile(filepath.Join(f.dir, "policy.toml"))
	bad := strings.Replace(string(b), `modes = ["auto"]`, `modes = ["auto", "key"]`, 1)
	path := filepath.Join(f.dir, "bad.toml")
	os.WriteFile(path, []byte(bad), 0o600)
	if _, _, err := policy.Load(path); err == nil || !strings.Contains(err.Error(), "every unlock needs an approval") {
		t.Fatalf("a policy with key as a rule mode was accepted: %v", err)
	}
}

func TestAnUnlockCanBeForSomeOfTheKeysHosts(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet") // installed on vm1 and vm2
	ask := func(hosts ...string) (int, wire.RequestView) {
		priv, _ := sealbox.NewKey()
		var v wire.RequestView
		status := f.call("POST", "/v1/requests", wire.RequestCreate{
			Mode: "key", Key: "fleet", Hosts: hosts, Recipient: base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
		}, &v)
		return status, v
	}
	names := func(g *wire.GrantView) string {
		var s []string
		for _, h := range g.Hosts {
			s = append(s, h.Name)
		}
		return strings.Join(s, ",")
	}
	granted := func(id string) *wire.GrantView {
		var v wire.RequestView
		f.call("GET", "/v1/requests/"+id, nil, &v)
		if v.Grant == nil {
			t.Fatalf("request %s has no grant: %+v", id, v)
		}
		return v.Grant
	}

	// The agent asks for one host: that is what the approver sees and what is granted.
	status, v := ask("vm1")
	if status != 202 || strings.Join(v.Hosts, ",") != "vm1" {
		t.Fatalf("asking for one host: %d %+v", status, v.Hosts)
	}
	f.approve(v.ID, "")
	if g := granted(v.ID); !g.Narrow || names(g) != "vm1" {
		t.Fatalf("granted: narrow=%t hosts=%s", g.Narrow, names(g))
	}
	if k := keyOn(f.home(), "fleet"); strings.Join(k.Limited, ",") != "vm1" {
		t.Errorf("the first page does not say the unlock is limited: %+v", k)
	}
	f.call("DELETE", "/v1/requests/"+v.ID, nil, nil)
	if status, _ := ask("pve1"); status != 403 {
		t.Errorf("a host the key is not installed on was accepted: %d", status)
	}

	// The agent asks for all; the approver allows fewer, and signs for exactly those.
	_, v = ask()
	if len(v.Hosts) != 2 {
		t.Fatalf("asking for all: %v", v.Hosts)
	}
	if status := f.act(wire.UIRequest{Action: "approve", ID: v.ID, Hosts: []string{"pve1"}}); status != 400 {
		t.Fatalf("the approver could approve a host that was not asked for: %d", status)
	}
	if status := f.act(wire.UIRequest{Action: "approve", ID: v.ID, Hosts: []string{"vm2"}}); status != 200 {
		t.Fatalf("approve for fewer: %d", status)
	}
	if g := granted(v.ID); !g.Narrow || names(g) != "vm2" {
		t.Fatalf("after the approver narrowed: narrow=%t hosts=%s", g.Narrow, names(g))
	}
	f.call("DELETE", "/v1/requests/"+v.ID, nil, nil)
	// An unlock for all hosts is not marked narrow.
	_, v = ask()
	f.approve(v.ID, "")
	if g := granted(v.ID); g.Narrow || names(g) != "vm1,vm2" {
		t.Fatalf("an unlock for all: narrow=%t hosts=%s", g.Narrow, names(g))
	}
	f.call("DELETE", "/v1/requests/"+v.ID, nil, nil)

	// The approver opens the key for one host. The agent, asking for nothing in particular, gets
	// that. Asking for another host is a new request for the approver.
	if status := f.act(wire.UIRequest{Action: "open", Key: "fleet", Duration: "1h", Hosts: []string{"vm1"}}); status != 200 {
		t.Fatalf("open for one host: %d", status)
	}
	if k := keyOn(f.home(), "fleet"); !k.Waiting || strings.Join(k.Limited, ",") != "vm1" {
		t.Fatalf("opened for one host: %+v", k)
	}
	status, v = ask()
	if status != 200 || v.Grant == nil || !v.Grant.Narrow || names(v.Grant) != "vm1" {
		t.Fatalf("picking up what was opened: %d %+v", status, v.Grant)
	}
	if status, _ := ask("vm2"); status != 202 {
		t.Fatalf("a host outside what was opened was granted without asking: %d", status)
	}
	if status := f.act(wire.UIRequest{Action: "open", Key: "fleet", Duration: "1h", Hosts: []string{"pve1"}}); status != 400 {
		t.Errorf("the key was opened for a host it is not installed on: %d", status)
	}
}

func TestAKeysUsersByServerAreWhatThePasskeySignsAndWhatTheMacIsTold(t *testing.T) {
	f := setup(t)
	// fleet logs in to vm1 as root and to vm2 as deploy.
	path := filepath.Join(f.dir, "policy.toml")
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	before, key, found := strings.Cut(string(text), `name = "fleet"`)
	if !found {
		t.Fatal("the test policy has no key fleet where this test looks")
	}
	key = strings.Replace(key, `hosts = "label:guest"`, `hosts = "vm1,deploy@vm2"`, 1)
	if err := os.WriteFile(path, []byte(before+`name = "fleet"`+key), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.core.Reload(); err != nil {
		t.Fatal(err)
	}
	f.readyKey("fleet")
	f.readyKey("crown")

	// The Mac is told the users of each server, and nothing per server for a key that has the
	// same users everywhere.
	var list wire.KeyList
	f.call("GET", "/v1/keys", nil, &list)
	for _, k := range list.Keys {
		on := map[string]string{}
		for _, h := range k.Hosts {
			on[h.Name] = strings.Join(h.Users, ",")
		}
		switch k.Name {
		case "fleet":
			if strings.Join(k.Users, ",") != "deploy,root" || on["vm1"] != "root" || on["vm2"] != "deploy" {
				t.Errorf("fleet as the Mac is told: users %v, by server %v", k.Users, on)
			}
		case "crown":
			if strings.Join(k.Users, ",") != "root" || on["pve1"] != "" {
				t.Errorf("crown as the Mac is told: users %v, by server %v", k.Users, on)
			}
		}
	}

	// The request, the page and the grant all say it the way the passkey signs it.
	const who = "root@vm1,deploy@vm2"
	status, v, priv := f.unlock("fleet")
	if status != 202 || v.User != who {
		t.Fatalf("the request says %q (%d)", v.User, status)
	}
	shown := ""
	for _, p := range f.home().Pending {
		if p.ID == v.ID {
			shown = p.User
		}
	}
	if shown != who {
		t.Errorf("the approval page is given %q", shown)
	}
	dur, _ := time.ParseDuration(v.Duration)
	facts := &wire.RequestFacts{
		ID: v.ID, Agent: "ops-agent", Hosts: v.Hosts, User: who, Mode: "key", Duration: dur,
		Created: v.Created, Key: "fleet", Fingerprint: v.Fingerprint, Recipient: priv.PublicKey().Bytes(),
	}
	hash := hex.EncodeToString(wire.RequestHash(facts))
	if v.Hash != hash {
		t.Fatal("the hash the approver signs does not cover who the key logs in as on each server")
	}
	facts.User = "deploy,root"
	if v.Hash == hex.EncodeToString(wire.RequestHash(facts)) {
		t.Fatal("the signature would also stand for both users on both servers")
	}
	if status := f.approve(v.ID, ""); status != 200 {
		t.Fatalf("approve: %d", status)
	}
	f.call("GET", "/v1/requests/"+v.ID, nil, &v)
	if v.Grant == nil || v.Grant.User != who {
		t.Fatalf("the grant: %+v", v.Grant)
	}
	f.call("DELETE", "/v1/requests/"+v.ID, nil, nil)

	// An unlock the approver starts says the same.
	var ch wire.UIChallenge
	if status := f.ui("act.begin", wire.UIRequest{Token: f.token, Action: "open", Key: "fleet", Duration: "30m"}, &ch); status != 200 {
		t.Fatalf("starting an unlock from the phone: %d", status)
	}
	if o, err := wire.ParseIntent(ch.Intent); err != nil || o.User != who {
		t.Fatalf("an unlock from the phone says %+v: %v", o, err)
	}

	// A check of a user the key does not have on that server is not written down.
	f.call("POST", "/v1/keys/fleet/hosts", wire.HostChecks{Checks: []wire.HostCheck{
		{Host: "vm1", User: "root", State: "installed"}, {Host: "vm1", User: "deploy", State: "installed"},
		{Host: "vm2", User: "deploy", State: "refused"}, {Host: "vm2", User: "root", State: "installed"},
	}}, nil)
	var got []string
	var hosts wire.UIHosts
	f.ui("hosts", wire.UIRequest{Token: f.token}, &hosts)
	for _, h := range hosts.Hosts {
		for _, c := range h.Checks {
			if c.Key == "fleet" {
				got = append(got, h.Name+":"+c.User+":"+c.State)
			}
		}
	}
	if strings.Join(got, " ") != "vm1:root:installed vm2:deploy:refused" {
		t.Errorf("the Servers page has %v", got)
	}
}

func TestAnUnlockThatNamesNoTimeLastsTheKeysUsualTime(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	status, v, _ := f.unlock("fleet")
	if status != 202 || v.Duration != (2*time.Hour).String() {
		t.Fatalf("with no usual time: %d %q", status, v.Duration)
	}
	f.core.mu.Lock()
	f.core.pol.Key("fleet").DefaultTTL = policy.Duration{Duration: 20 * time.Minute}
	f.core.mu.Unlock()
	if status, v, _ := f.unlock("fleet"); status != 202 || v.Duration != (20*time.Minute).String() {
		t.Fatalf("with a usual time of 20m: %d %q", status, v.Duration)
	}
	// A time the request names still wins, up to the longest.
	priv, _ := sealbox.NewKey()
	status = f.call("POST", "/v1/requests", wire.RequestCreate{Mode: "key", Key: "fleet", Duration: "45m",
		Recipient: base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())}, &v)
	if status != 202 || v.Duration != (45*time.Minute).String() {
		t.Fatalf("a request for 45m: %d %q", status, v.Duration)
	}
}

func TestTheMacIsToldWhichServersCameFromThePagesAndWhetherTheyAreNamedByLabel(t *testing.T) {
	f := setup(t)
	if f.act(wire.UIRequest{Action: "add_hosts", Key: "fleet", Text: "web1 10.0.0.1"}) != 200 {
		t.Fatal("add_hosts failed")
	}
	var list wire.KeyList
	f.call("GET", "/v1/keys", nil, &list)
	views := map[string]wire.KeyView{}
	for _, k := range list.Keys {
		views[k.Name] = k
	}
	if fl := views["fleet"]; !fl.ByLabel || strings.Join(fl.Added, ",") != "web1" {
		t.Errorf("fleet: by label %v, added %v", fl.ByLabel, fl.Added)
	}
	if cr := views["crown"]; cr.ByLabel || len(cr.Added) > 0 {
		t.Errorf("crown: by label %v, added %v", cr.ByLabel, cr.Added)
	}
}

func TestAReloadForgetsWhatWasFoundForAUserTheKeyNoLongerHas(t *testing.T) {
	f := setup(t)
	if status := f.call("POST", "/v1/keys/crown/hosts", wire.HostChecks{Checks: []wire.HostCheck{
		{Host: "pve1", User: "root", State: "installed"}}}, nil); status != 200 {
		t.Fatalf("report: %d", status)
	}
	f.core.mu.Lock()
	n := len(f.core.st.HostChecks)
	f.core.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d checks recorded, want 1", n)
	}
	if err := policy.SetUsers(f.core.polPath, "crown", []string{"admin"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.core.Reload(); err != nil {
		t.Fatal(err)
	}
	f.core.mu.Lock()
	defer f.core.mu.Unlock()
	if len(f.core.st.HostChecks) != 0 {
		t.Errorf("the check for root on pve1 is still there: %v", f.core.st.HostChecks)
	}
}

func TestAKeyThatStaysUntilLockedUnlocksForAWeekForOneAppAndForAnyProgramOnlyWhenAsked(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	f.core.mu.Lock()
	f.core.pol.Key("fleet").UntilLocked = true
	f.core.mu.Unlock()
	ask := func(scope, program, dur string) (int, wire.RequestView) {
		priv, _ := sealbox.NewKey()
		var v wire.RequestView
		status := f.call("POST", "/v1/requests", wire.RequestCreate{Mode: "key", Key: "fleet", Duration: dur, Scope: scope, Program: program,
			Recipient: base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())}, &v)
		if status == 202 {
			// Taken back, so that the next one is not refused for too many waiting.
			f.call("DELETE", "/v1/requests/"+v.ID, nil, nil)
		}
		return status, v
	}
	if status, v := ask("app", "T3 Code", ""); status != 202 || v.Duration != wire.UntilLockedLongest.String() {
		t.Errorf("for one app, with no time asked: %d %q, want a week", status, v.Duration)
	}
	if status, v := ask("session", "claude (process 42) in T3 Code", "2h"); status != 202 || v.Duration != (2*time.Hour).String() {
		t.Errorf("for one session, asked for 2h: %d %q", status, v.Duration)
	}
	if status, v := ask("any", "", ""); status != 202 || v.Duration != wire.AnyProgramLongest.String() {
		t.Errorf("for any program, with no time asked: %d %q, want a day", status, v.Duration)
	}
	if status, v := ask("any", "", "168h"); status != 202 || v.Duration != wire.UntilLockedLongest.String() {
		t.Errorf("for any program, asked for a week: %d %q, want a week", status, v.Duration)
	}
	if status, _ := ask("any", "", "200h"); status != 403 {
		t.Errorf("for any program, asked for longer than a week: %d, want 403", status)
	}
	if status, _ := ask("app", "T3 Code", "200h"); status != 403 {
		t.Errorf("for one app, asked for longer than a week: %d, want 403", status)
	}
	// Opened on the pages, an unlock is for any program.
	if status := f.act(wire.UIRequest{Action: "open", Key: "fleet", Duration: "200h"}); status != 403 {
		t.Errorf("opened on the pages for longer than a week: %d, want 403", status)
	}
	if status := f.act(wire.UIRequest{Action: "open", Key: "fleet", Duration: "168h"}); status != 200 {
		t.Errorf("opened on the pages for a week: %d, want 200", status)
	}
	var list wire.KeyList
	f.call("GET", "/v1/keys", nil, &list)
	for _, k := range list.Keys {
		if k.Name == "fleet" && (!k.UntilLocked || k.MaxTTL != wire.UntilLockedLongest.String() || k.DefaultTTL != wire.UntilLockedLongest.String()) {
			t.Errorf("the Mac is told: until locked %v, longest %q, usual %q", k.UntilLocked, k.MaxTTL, k.DefaultTTL)
		}
	}
}

func TestAnUnlockForAnyProgramIsRefusedLongerThanADayForAKeyThatDoesNotStayUnlocked(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	f.core.mu.Lock()
	f.core.pol.Key("fleet").MaxTTL = policy.Duration{Duration: 72 * time.Hour}
	f.core.mu.Unlock()
	for dur, want := range map[string]int{"48h": 403, "24h": 202} {
		priv, _ := sealbox.NewKey()
		var v wire.RequestView
		status := f.call("POST", "/v1/requests", wire.RequestCreate{Mode: "key", Key: "fleet", Duration: dur,
			Recipient: base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())}, &v)
		if status != want {
			t.Errorf("a key whose max_ttl is three days, for any program, asked for %s: %d, want %d", dur, status, want)
		}
		if status == 202 {
			f.call("DELETE", "/v1/requests/"+v.ID, nil, nil)
		}
	}
	if status := f.act(wire.UIRequest{Action: "open", Key: "fleet", Duration: "48h"}); status != 403 {
		t.Errorf("opened on the pages for two days: %d, want 403", status)
	}
}
