package signer

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/audit"
	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// checkProof checks a proof the way the local agent will: against the passkey as enrolled, for
// this site, over the hash of the nonce and the text; and the text reads back.
func (f *fixture) checkProof(p *wire.Proof) *wire.Intent {
	f.t.Helper()
	if p == nil {
		f.t.Fatal("the grant carries no passkey signature")
	}
	cred := f.core.st.Approvers["ivan"][0].Credential
	cred.SignCount = 0 // the agent keeps no counter
	if _, err := passkey.VerifyAssertion(testRP, wire.Challenge(p.Nonce, p.Intent), &cred, &p.Assertion); err != nil {
		f.t.Fatalf("the signature does not check against the enrolled passkey: %v", err)
	}
	in, err := wire.ParseIntent(p.Intent)
	if err != nil {
		f.t.Fatalf("the signed text does not read back: %v\n%s", err, p.Intent)
	}
	return in
}

// grants is what the agent reads from GET /v1/grants, by id.
func (f *fixture) grants() map[string]wire.GrantView {
	f.t.Helper()
	var list wire.GrantList
	f.call("GET", "/v1/grants", nil, &list)
	out := map[string]wire.GrantView{}
	for _, g := range list.Grants {
		out[g.ID] = g
	}
	return out
}

func (f *fixture) events() []audit.Record {
	f.t.Helper()
	recs, err := audit.Read(LogPath(f.dir))
	if err != nil {
		f.t.Fatal(err)
	}
	return recs
}

func (f *fixture) stories() map[string]wire.Story {
	f.t.Helper()
	var act wire.UIActivity
	if status := f.ui("activity", wire.UIRequest{Token: f.token}, &act); status != 200 {
		f.t.Fatalf("activity: %d", status)
	}
	out := map[string]wire.Story{}
	for _, s := range act.Stories {
		out[s.ID] = s
	}
	return out
}

func TestTheAgentsViewCarriesThePasskeySignatureForAnApprovedUnlock(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	status, v, _ := f.unlock("fleet")
	if status != 202 || v.Grant != nil {
		t.Fatalf("unlock: %d %+v", status, v)
	}
	if f.approve(v.ID, "30m") != 200 {
		t.Fatal("approve failed")
	}
	var got wire.RequestView
	f.call("GET", "/v1/requests/"+v.ID, nil, &got)
	if got.Grant == nil {
		t.Fatal("no grant")
	}
	in := f.checkProof(got.Grant.Proof)
	if in.Action != "approve" || in.Request != v.ID || in.Duration != 30*time.Minute || in.Only {
		t.Errorf("the signed text is not this approval: %+v", in)
	}
	// The list of grants, which the agent reads on every poll, carries the same signature.
	listed := f.grants()[v.ID]
	if listed.Proof == nil || listed.Proof.Intent != got.Grant.Proof.Intent || !bytes.Equal(listed.Proof.Assertion.Signature, got.Grant.Proof.Assertion.Signature) {
		t.Errorf("the list of grants does not carry the signature: %+v", listed.Proof)
	}
	// A signature for another text does not pass as this one.
	other := *got.Grant.Proof
	other.Intent = strings.Replace(other.Intent, "\n1800", "\n7200", 1)
	cred := f.core.st.Approvers["ivan"][0].Credential
	cred.SignCount = 0
	if _, err := passkey.VerifyAssertion(testRP, wire.Challenge(other.Nonce, other.Intent), &cred, &other.Assertion); err == nil {
		t.Error("the signature checks for a longer time than was signed")
	}
	// It is kept across a restart: the agent may ask again after one.
	f.core.Close()
	core, _, err := Open(filepath.Join(f.dir, "policy.toml"), f.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	f.core = core
	core.now = func() time.Time { return f.clock }
	f.checkProof(f.grants()[v.ID].Proof)

	// A certificate grant has no key to unlock and carries none.
	_, s := f.request("session", "root", "", "vm1")
	f.approve(s.ID, "")
	var session wire.RequestView
	f.call("GET", "/v1/requests/"+s.ID, nil, &session)
	if session.Grant == nil || session.Grant.Certificate == "" || session.Grant.Proof != nil {
		t.Errorf("a session grant: %+v", session.Grant)
	}
}

func TestAGrantUnderAnOpenedUnlockCarriesTheOpenedUnlocksSignature(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	if status := f.act(wire.UIRequest{Action: "open", Key: "fleet", Duration: "1h", Note: "morning"}); status != 200 {
		t.Fatalf("open: %d", status)
	}
	var opened wire.GrantView
	for _, g := range f.grants() {
		opened = g
	}
	// The agent reads the opened grant from the list, and checks it before it asks under it.
	in := f.checkProof(opened.Proof)
	if !opened.Open || in.Action != "open-key" || in.Agent != "ops-agent" || in.Key != "fleet" || in.Fingerprint != opened.Fingerprint ||
		in.User != "root" || strings.Join(in.Hosts, ",") != "vm1,vm2" || in.Duration != time.Hour || in.Note != "morning" || !in.All {
		t.Fatalf("the signed text is not this unlock: %+v", in)
	}
	status, v, _ := f.unlock("fleet")
	if status != 200 || v.Grant == nil || v.Grant.Parent != opened.ID {
		t.Fatalf("a request under the opened grant: %d %+v", status, v)
	}
	// Nobody signed for the request itself, so its grant shows what the approver did sign.
	if v.Grant.Proof == nil || v.Grant.Proof.Intent != opened.Proof.Intent {
		t.Fatalf("the grant under the opened one does not carry its signature: %+v", v.Grant.Proof)
	}
	f.checkProof(v.Grant.Proof)
	if child := f.grants()[v.ID]; child.Proof == nil || child.Proof.Intent != opened.Proof.Intent {
		t.Errorf("the list of grants shows the child without the signature: %+v", child.Proof)
	}
	if f.core.st.Grants[v.ID].Proof != nil {
		t.Error("the child keeps a second copy of the signature")
	}
}

func TestTheOpenKeyIntentSaysWhenItWasIssuedAndWhetherItIsForAllServers(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet") // on vm1 and vm2
	f.clock = f.clock.Truncate(time.Second).Add(700 * time.Millisecond)
	begin := func(hosts ...string) (wire.UIChallenge, *wire.Intent) {
		t.Helper()
		var ch wire.UIChallenge
		if status := f.ui("act.begin", wire.UIRequest{Token: f.token, Action: "open", Key: "fleet", Duration: "20m", Hosts: hosts}, &ch); status != 200 {
			t.Fatalf("act.begin: %d", status)
		}
		in, err := wire.ParseIntent(ch.Intent)
		if err != nil {
			t.Fatalf("the intent does not read back: %v\n%s", err, ch.Intent)
		}
		return ch, in
	}
	ch, in := begin()
	if !in.All || strings.Join(in.Hosts, ",") != "vm1,vm2" {
		t.Errorf("an unlock nobody narrowed: all=%t hosts=%v", in.All, in.Hosts)
	}
	if in.Issued.Unix() != f.clock.Unix() || in.Duration != 20*time.Minute {
		t.Errorf("issued %d, want the signer's clock %d", in.Issued.Unix(), f.clock.Unix())
	}
	want := wire.OpenKeyIntent(&wire.OpenKey{
		Agent: "ops-agent", Key: "fleet", Fingerprint: in.Fingerprint, User: "root", Hosts: []string{"vm1", "vm2"},
		Duration: 20 * time.Minute, Issued: f.clock, All: true,
	})
	if ch.Intent != want {
		t.Errorf("the intent is not the shared one:\n%q\n%q", ch.Intent, want)
	}
	if _, in := begin("vm2"); in.All || strings.Join(in.Hosts, ",") != "vm2" {
		t.Errorf("an unlock for one server: all=%t hosts=%v", in.All, in.Hosts)
	}
	// Naming every server is the same unlock as naming none.
	if _, in := begin("vm2", "vm1"); !in.All {
		t.Error("an unlock for every server, each named, is not marked as for all")
	}
	// "All" was signed for the servers the key had. One added before the signature arrives is
	// not among them, so the signature is not taken for it.
	all, _ := begin()
	if f.act(wire.UIRequest{Action: "add_hosts", Key: "fleet", Text: "web1 10.0.0.1"}) != 200 {
		t.Fatal("add_hosts failed")
	}
	if status := f.ui("act.finish", wire.UIRequest{Token: f.token, ChallengeID: all.ChallengeID, Assertion: f.key.Assert(decodeChallenge(t, all))}, nil); status != 409 {
		t.Errorf("an unlock for all servers, signed before one was added: %d, want 409", status)
	}
	if n := len(f.grants()); n != 0 {
		t.Errorf("%d grants, want none", n)
	}

	// Where the browser locks the password, the text still ends by naming the recipient.
	g := setup(t)
	g.createSplit("fleet")
	g.pageAct(g.key, g.token, wire.UIRequest{Action: "seal_key", ID: "fleet"})
	standing, _ := sealbox.NewKey()
	recipient := b64.EncodeToString(standing.PublicKey().Bytes())
	g.call("POST", "/v1/keys/fleet/recipient", map[string]string{"recipient": recipient}, nil)
	if status := g.ui("act.begin", wire.UIRequest{Token: g.token, Action: "open", Key: "fleet", Duration: "20m"}, &ch); status != 200 {
		t.Fatalf("act.begin for a key kept with passkeys: %d", status)
	}
	if in, err := wire.ParseIntent(ch.Intent); err != nil || in.UnlockKey != "fleet" || in.UnlockRecipient != recipient || !in.All {
		t.Errorf("a key kept with passkeys: %v %+v", err, in)
	}
}

func TestAnApprovalIsRefusedWhenTheReasonChangedAfterThePrompt(t *testing.T) {
	f := setup(t)
	_, pub := newKey(t)
	var v wire.RequestView
	if status := f.call("POST", "/v1/requests", wire.RequestCreate{
		Hosts: []string{"vm1"}, User: "root", Mode: "session", Reason: "restart nginx", PublicKey: pub,
	}, &v); status != 202 {
		t.Fatalf("request: %d", status)
	}
	var ch wire.UIChallenge
	if status := f.ui("act.begin", wire.UIRequest{Token: f.token, Action: "approve", ID: v.ID}, &ch); status != 200 {
		t.Fatalf("act.begin: %d", status)
	}
	// The approver read one reason. If the record says another by the time the signature
	// arrives, the signature is not for it.
	r := f.core.st.Requests[v.ID]
	before := requestHash(r)
	r.Reason = "wipe the disk"
	if bytes.Equal(before, requestHash(r)) {
		t.Fatal("the approval hash does not cover the reason")
	}
	if status := f.ui("act.finish", wire.UIRequest{Token: f.token, ChallengeID: ch.ChallengeID, Assertion: f.key.Assert(decodeChallenge(t, ch))}, nil); status != 409 {
		t.Fatalf("an approval for a request whose reason changed: %d, want 409", status)
	}
	if n := len(f.core.LiveGrants()); n != 0 {
		t.Errorf("%d grants after a refused approval", n)
	}
}

func TestTheHashAnAgentWorksOutFromWhatItAskedIsTheOneThePasskeySigned(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	f.clock = f.clock.Add(123456789 * time.Nanosecond) // the time of asking is hashed to the nanosecond
	// ask plays the local agent: it keeps what it asked for, and takes from the reply only what
	// the signer decided (the id, the time, the servers and users, the length, the fingerprint).
	ask := func(hosts []string, duration string) (wire.RequestView, *wire.RequestFacts) {
		t.Helper()
		priv, _ := sealbox.NewKey()
		recipient := priv.PublicKey().Bytes()
		var v wire.RequestView
		if status := f.call("POST", "/v1/requests", wire.RequestCreate{
			Mode: "key", Key: "fleet", Hosts: hosts, Duration: duration, Reason: "deploy 4.2\nand a second line",
			Recipient: b64.EncodeToString(recipient),
		}, &v); status != 202 {
			t.Fatalf("unlock: %d", status)
		}
		dur, err := time.ParseDuration(v.Duration)
		if err != nil {
			t.Fatal(err)
		}
		return v, &wire.RequestFacts{
			ID: v.ID, Agent: "ops-agent", Hosts: v.Hosts, User: v.User, Mode: "key", Duration: dur,
			Reason: "deploy 4.2\nand a second line", Created: v.Created, Key: "fleet", Fingerprint: v.Fingerprint, Recipient: recipient,
		}
	}
	signed := func(id string) *wire.Intent {
		t.Helper()
		var got wire.RequestView
		f.call("GET", "/v1/requests/"+id, nil, &got)
		if got.Grant == nil {
			t.Fatalf("request %s has no grant", id)
		}
		return f.checkProof(got.Grant.Proof)
	}

	v, facts := ask([]string{"vm1"}, "45m")
	if v.Hash != hex.EncodeToString(wire.RequestHash(facts)) {
		t.Fatal("the hash the signer shows is not the one the agent works out from its own request")
	}
	if f.approve(v.ID, "10m") != 200 {
		t.Fatal("approve failed")
	}
	if in := signed(v.ID); !bytes.Equal(in.Hash, wire.RequestHash(facts)) || in.Duration != 10*time.Minute {
		t.Errorf("the passkey signed another hash than the agent's: %+v", in)
	}
	// Any one thing the agent did not ask for gives another hash.
	wrong := *facts
	wrong.Reason = "deploy 4.2"
	if bytes.Equal(wire.RequestHash(&wrong), wire.RequestHash(facts)) {
		t.Error("the hash does not cover the reason")
	}
	f.call("DELETE", "/v1/requests/"+v.ID, nil, nil)

	// The approver allows fewer servers. The hash is still of what was asked, and the narrower
	// choice is beside it in the signed text. It also holds after a restart in between.
	v, facts = ask(nil, "")
	f.core.Close()
	core, _, err := Open(filepath.Join(f.dir, "policy.toml"), f.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	f.core = core
	core.now = func() time.Time { return f.clock }
	if status := f.act(wire.UIRequest{Action: "approve", ID: v.ID, Hosts: []string{"vm2"}}); status != 200 {
		t.Fatalf("approve for fewer: %d", status)
	}
	in := signed(v.ID)
	if !bytes.Equal(in.Hash, wire.RequestHash(facts)) {
		t.Error("after the approver narrowed, the signed hash is not of what the agent asked")
	}
	if !in.Only || strings.Join(in.Hosts, ",") != "vm2" || strings.Join(facts.Hosts, ",") != "vm1,vm2" {
		t.Errorf("the narrower choice is not in the signed text: %+v", in)
	}
}

func TestARefusedUnlockEndsTheGrantAndTheOpenedUnlockAboveIt(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	if status := f.act(wire.UIRequest{Action: "open", Key: "fleet", Duration: "1h"}); status != 200 {
		t.Fatalf("open: %d", status)
	}
	status, v, _ := f.unlock("fleet")
	if status != 200 || v.Grant == nil || v.Grant.Parent == "" {
		t.Fatalf("unlock under the opened grant: %d %+v", status, v)
	}
	parent := v.Grant.Parent
	var reply map[string]any
	if status := f.call("POST", "/v1/keys/fleet/refused", wire.KeyRefused{Grant: v.ID, Reason: wire.RefusedUnknown}, &reply); status != 200 || len(reply) != 0 {
		t.Fatalf("refused: %d %v", status, reply)
	}
	if live := f.liveIDs(); live[v.ID] || live[parent] {
		t.Fatalf("still live after the Mac refused: %v", live)
	}
	if k := keyOn(f.home(), "fleet"); k.Unlocked || k.Waiting {
		t.Errorf("the first page still shows the key as unlocked: %+v", k)
	}
	// The log says who refused what and why, before it says what ended.
	var order []string
	for _, r := range f.events() {
		switch r.Event {
		case "unlock_refused":
			if r.Data["grant"] != v.ID || r.Data["key"] != "fleet" || r.Data["agent"] != "ops-agent" || r.Data["reason"] != wire.RefusedUnknown || r.Data["under"] != parent {
				t.Errorf("unlock_refused entry: %v", r.Data)
			}
			order = append(order, r.Event)
		case "released":
			order = append(order, r.Event)
		}
	}
	if strings.Join(order, " ") != "unlock_refused released released" {
		t.Errorf("the audit log reads %v", order)
	}
	// Saying it again changes nothing and is not written twice.
	if status := f.call("POST", "/v1/keys/fleet/refused", wire.KeyRefused{Grant: v.ID, Reason: wire.RefusedSignature}, nil); status != 200 {
		t.Errorf("refused, a second time: %d", status)
	}
	n := 0
	for _, r := range f.events() {
		if r.Event == "unlock_refused" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d unlock_refused entries, want 1", n)
	}
	// Activity can say so for both.
	st := f.stories()
	for _, id := range []string{v.ID, parent} {
		if s := st[id]; s.Refused != wire.RefusedUnknown || s.Status != "revoked" || s.Ended.IsZero() {
			t.Errorf("story of %s: refused=%q status=%s", id, s.Refused, s.Status)
		}
	}

	// The agent may refuse an opened unlock before it asks under it.
	if status := f.act(wire.UIRequest{Action: "open", Key: "fleet", Duration: "1h"}); status != 200 {
		t.Fatalf("open: %d", status)
	}
	var opened string
	for id := range f.liveIDs() {
		opened = id
	}
	if status := f.call("POST", "/v1/keys/fleet/refused", wire.KeyRefused{Grant: opened, Reason: wire.RefusedStale}, nil); status != 200 {
		t.Fatalf("refusing an opened unlock: %d", status)
	}
	if len(f.liveIDs()) != 0 {
		t.Error("the opened unlock is still live")
	}
	// And one it asked for itself and an approver approved: nothing opened answers it now.
	if status, v, _ = f.unlock("fleet"); status != 202 {
		t.Fatalf("a request after the opened unlock was refused: %d, want 202 pending", status)
	}
	if f.approve(v.ID, "") != 200 {
		t.Fatal("approve failed")
	}
	if status := f.call("POST", "/v1/keys/fleet/refused", wire.KeyRefused{Grant: v.ID, Reason: wire.RefusedMore}, nil); status != 200 {
		t.Fatalf("refusing an approved unlock: %d", status)
	}
	if f.liveIDs()[v.ID] {
		t.Error("the approved unlock is still live")
	}
	if s := f.stories()[v.ID]; s.Refused != wire.RefusedMore {
		t.Errorf("story of the approved unlock: %+v", s)
	}
}

func TestARefusalWithAnUnknownReasonOrForAnotherAgentsGrantChangesNothing(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	f.readyKey("crown")
	_, v, _ := f.unlock("fleet")
	if f.approve(v.ID, "") != 200 {
		t.Fatal("approve failed")
	}
	_, s := f.request("session", "root", "", "vm1")
	f.approve(s.ID, "")

	// Only the fixed codes: whatever else an agent machine writes never reaches the pages.
	for _, reason := range []string{"", "because", "unknown\n", "<b>unknown</b>", strings.Repeat("x", 300)} {
		if status := f.call("POST", "/v1/keys/fleet/refused", wire.KeyRefused{Grant: v.ID, Reason: reason}, nil); status != 400 {
			t.Errorf("reason %q: %d, want 400", reason, status)
		}
	}
	for _, reason := range wire.RefusedReasons {
		if !slices.Contains([]string{"no-list", "no-proof", "unknown", "signature", "other", "more", "stale", "recipient", "memory", "password"}, reason) {
			t.Errorf("reason %q is not one this test knows; say what the pages do with it", reason)
		}
	}
	// Another agent, even with its own good signature, cannot end this one's unlock.
	body := wire.KeyRefused{Grant: v.ID, Reason: wire.RefusedUnknown}
	if status, _ := f.core.HandleAPI(context.Background(), f.envelope("other", f.other, "POST", "/v1/keys/fleet/refused", body)); status != 404 {
		t.Errorf("another agent's refusal: %d, want 404", status)
	}
	// Nor does a grant for another key, a grant that is no key unlock, or one that does not exist.
	for path, grant := range map[string]string{
		"/v1/keys/crown/refused":  v.ID,
		"/v1/keys/fleet/refused":  s.ID,
		"/v1/keys/nosuch/refused": v.ID,
	} {
		if status := f.call("POST", path, wire.KeyRefused{Grant: grant, Reason: wire.RefusedUnknown}, nil); status != 404 {
			t.Errorf("%s for grant %s: %d, want 404", path, grant, status)
		}
	}
	if status := f.call("POST", "/v1/keys/fleet/refused", wire.KeyRefused{Grant: "000000000000", Reason: wire.RefusedUnknown}, nil); status != 404 {
		t.Errorf("a grant that does not exist: %d, want 404", status)
	}
	if live := f.liveIDs(); !live[v.ID] || !live[s.ID] {
		t.Errorf("a refused refusal ended something: %v", live)
	}
	for _, r := range f.events() {
		if r.Event == "unlock_refused" {
			t.Errorf("the audit log has an unlock_refused entry: %v", r.Data)
		}
	}
}

func TestThePasskeysPageShowsWhichPasskeysTheMacAccepts(t *testing.T) {
	f := setup(t)
	page := func() wire.UIPasskeys {
		t.Helper()
		var p wire.UIPasskeys
		if status := f.ui("passkeys", wire.UIRequest{Token: f.token}, &p); status != 200 {
			t.Fatalf("passkeys: %d", status)
		}
		return p
	}
	// Before any Mac has said anything, the page knows nothing either way.
	p := page()
	if p.Reported || len(p.Passkeys) != 1 || p.Passkeys[0].Accepted {
		t.Fatalf("before any report: %+v", p)
	}
	mine := p.Passkeys[0].Code
	var reply map[string]any
	if status := f.call("POST", "/v1/trust", wire.TrustReport{Codes: []string{mine, "0000-1111-2222"}}, &reply); status != 200 || len(reply) != 0 {
		t.Fatalf("trust report: %d %v", status, reply)
	}
	second := f.enrol("ivan", true) // a passkey the Mac has not been told about
	p = page()
	if !p.Reported || strings.Join(p.ReportedBy, ",") != "ops-agent" || !p.ReportedAt.Equal(f.clock) {
		t.Errorf("after a report: reported=%t by=%v at=%s", p.Reported, p.ReportedBy, p.ReportedAt)
	}
	for _, k := range p.Passkeys {
		switch k.Code {
		case mine:
			if !k.Accepted || strings.Join(k.AcceptedBy, ",") != "ops-agent" {
				t.Errorf("the passkey on the Mac's list: %+v", k)
			}
		case second.Code():
			if k.Accepted || len(k.AcceptedBy) != 0 {
				t.Errorf("a passkey the Mac does not know: %+v", k)
			}
		default:
			t.Errorf("an unexpected passkey: %+v", k)
		}
	}
	// A passkey the Mac still accepts and the broker no longer has.
	if strings.Join(p.Unknown, ",") != "0000-1111-2222" {
		t.Errorf("unknown = %v", p.Unknown)
	}
	// Only codes, and not many: what is sent ends up on the approver's screen.
	many := make([]string, 65)
	for i := range many {
		many[i] = "0000-0000-0000"
	}
	for name, codes := range map[string][]string{
		"capitals":  {"AB12-CD34-EF56"},
		"markup":    {"<b>ab12-cd34-ef56</b>"},
		"too short": {"ab12-cd34"},
		"a line":    {"ab12-cd34-ef56\n"},
		"too many":  many,
	} {
		if status := f.call("POST", "/v1/trust", wire.TrustReport{Codes: codes}, nil); status != 400 {
			t.Errorf("%s: %d, want 400", name, status)
		}
	}
	if p = page(); len(p.Unknown) != 1 || !p.Reported {
		t.Errorf("a refused report replaced the last good one: %+v", p)
	}
	// The latest report is the one shown, and an empty list is a report too.
	f.clock = f.clock.Add(time.Minute)
	if status := f.call("POST", "/v1/trust", wire.TrustReport{}, nil); status != 200 {
		t.Fatalf("an empty report: %d", status)
	}
	p = page()
	if !p.Reported || len(p.Unknown) != 0 || !p.ReportedAt.Equal(f.clock) {
		t.Errorf("after an empty report: %+v", p)
	}
	for _, k := range p.Passkeys {
		if k.Accepted {
			t.Errorf("accepted after the Mac's list became empty: %+v", k)
		}
	}
	// It is something to show and nothing more: the signer's own passkeys are as they were, and
	// one the Mac does not list still approves here. Whether the Mac then unlocks is the Mac's.
	if n := len(f.core.st.Approvers["ivan"]); n != 2 {
		t.Errorf("%d passkeys after the reports, want 2", n)
	}
	_, v := f.request("session", "root", "", "vm1")
	if f.approve(v.ID, "") != 200 {
		t.Error("a report changed who may approve")
	}
	// Another agent's Mac is told apart.
	if status, _ := f.core.HandleAPI(context.Background(), f.envelope("other", f.other, "POST", "/v1/trust", wire.TrustReport{Codes: []string{mine}})); status != 200 {
		t.Fatalf("the other agent's report: %d", status)
	}
	p = page()
	if strings.Join(p.ReportedBy, ",") != "ops-agent,other" {
		t.Errorf("reported by %v", p.ReportedBy)
	}
	for _, k := range p.Passkeys {
		if k.Code == mine && strings.Join(k.AcceptedBy, ",") != "other" {
			t.Errorf("accepted by %v, want only the other agent's Mac", k.AcceptedBy)
		}
	}
}

func TestTheConsoleExportsThePasskeysAMacShouldAccept(t *testing.T) {
	f := setup(t)
	list, err := f.core.ApproverExport("")
	if err != nil {
		t.Fatal(err)
	}
	mine := f.core.st.Approvers["ivan"][0]
	if list.RPID != testRP.ID || list.Origin != testRP.Origin || len(list.Passkeys) != 1 {
		t.Fatalf("export: %+v", list)
	}
	if k := list.Passkeys[0]; k.Approver != "ivan" || k.Code != passkey.Fingerprint(&mine.Credential) || k.Code != f.key.Code() ||
		!bytes.Equal(k.Credential, mine.ID) || !bytes.Equal(k.PublicKey, mine.PublicKey) {
		t.Errorf("exported passkey: %+v", k)
	}
	// What is exported is enough to check an approval with, and it travels as JSON.
	f.readyKey("fleet")
	_, v, _ := f.unlock("fleet")
	f.approve(v.ID, "")
	raw, _ := json.Marshal(list)
	var carried wire.TrustList
	if err := json.Unmarshal(raw, &carried); err != nil {
		t.Fatal(err)
	}
	proof := f.grants()[v.ID].Proof
	cred := passkey.Credential{ID: carried.Passkeys[0].Credential, PublicKey: carried.Passkeys[0].PublicKey}
	if _, err := passkey.VerifyAssertion(passkey.RP{ID: carried.RPID, Origin: carried.Origin}, wire.Challenge(proof.Nonce, proof.Intent), &cred, &proof.Assertion); err != nil {
		t.Errorf("an approval does not check against the exported list: %v", err)
	}

	// A passkey waiting for the console's confirmation is not one yet.
	f.enrol("maria", false)
	if list, _ = f.core.ApproverExport(""); len(list.Passkeys) != 1 {
		t.Errorf("an unconfirmed passkey was exported: %+v", list.Passkeys)
	}
	maria := f.enrol("maria", true)
	if list, _ = f.core.ApproverExport(""); len(list.Passkeys) != 2 || list.Passkeys[0].Approver != "ivan" || list.Passkeys[1].Approver != "maria" {
		t.Errorf("every approver: %+v", list.Passkeys)
	}
	if list, err = f.core.ApproverExport("maria"); err != nil || len(list.Passkeys) != 1 || list.Passkeys[0].Code != maria.Code() {
		t.Errorf("one approver: %v %+v", err, list.Passkeys)
	}
	if _, err := f.core.ApproverExport("mallory"); err == nil {
		t.Error("an approver outside the policy was exported")
	}
}

func TestTheProgramAKeyIsForIsSignedLoggedAndChecked(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	priv, _ := sealbox.NewKey()
	recipient := priv.PublicKey().Bytes()
	ask := func(scope, program string) (int, wire.RequestView) {
		var v wire.RequestView
		status := f.call("POST", "/v1/requests", wire.RequestCreate{
			Mode: "key", Key: "fleet", Reason: "deploy", Recipient: b64.EncodeToString(recipient),
			Scope: scope, Program: program,
		}, &v)
		return status, v
	}
	status, v := ask("session", "claude (process 4121) in T3 Code")
	if status != 202 || v.Scope != "session" || v.Program != "claude (process 4121) in T3 Code" {
		t.Fatalf("unlock: %d %+v", status, v)
	}
	dur, _ := time.ParseDuration(v.Duration)
	facts := &wire.RequestFacts{
		ID: v.ID, Agent: "ops-agent", Hosts: v.Hosts, User: v.User, Mode: "key", Duration: dur,
		Reason: "deploy", Created: v.Created, Key: "fleet", Fingerprint: v.Fingerprint, Recipient: recipient,
		Scope: "session", Program: "claude (process 4121) in T3 Code",
	}
	if v.Hash != hex.EncodeToString(wire.RequestHash(facts)) {
		t.Fatal("the hash the approver signs does not cover the program the key is for")
	}
	log, _ := os.ReadFile(filepath.Join(f.dir, "audit.log"))
	if !strings.Contains(string(log), `"program":"claude (process 4121) in T3 Code"`) {
		t.Error("the audit log does not say which program the key was asked for")
	}
	for _, bad := range [][2]string{{"session", ""}, {"everyone", ""}, {"any", "zsh"}, {"session", "zsh\nany"}} {
		if status, _ := ask(bad[0], bad[1]); status != 403 {
			t.Errorf("scope %q, program %q: %d, want 403", bad[0], bad[1], status)
		}
	}
	if status := f.call("POST", "/v1/requests", wire.RequestCreate{Mode: "session", User: "deploy", Hosts: []string{"vm1"}, Scope: "any"}, nil); status != 403 {
		t.Errorf("a scope on a certificate request: %d, want 403", status)
	}
}

func TestAKeyCanBeUnlockedForTwoProgramsAndLockingEndsBoth(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	ask := func(program string) (int, wire.RequestView) {
		priv, _ := sealbox.NewKey()
		var v wire.RequestView
		status := f.call("POST", "/v1/requests", wire.RequestCreate{
			Mode: "key", Key: "fleet", Reason: "deploy", Recipient: b64.EncodeToString(priv.PublicKey().Bytes()),
			Scope: "session", Program: program,
		}, &v)
		return status, v
	}
	_, first := ask("claude (process 700) in T3 Code")
	_, second := ask("zsh (process 812) in Terminal")
	var again wire.RequestView
	f.call("GET", "/v1/requests/"+first.ID, nil, &again)
	if again.Status != StatusPending {
		t.Fatalf("a second program's request cancelled the first's: %s", again.Status)
	}
	if f.approve(first.ID, "") != 200 || f.approve(second.ID, "") != 200 {
		t.Fatal("approving both failed")
	}
	f.core.mu.Lock()
	home := f.core.homeLocked(&session{Approver: "ivan"})
	f.core.mu.Unlock()
	var card *wire.UIKey
	for i := range home.Keys {
		if home.Keys[i].Name == "fleet" {
			card = &home.Keys[i]
		}
	}
	if card == nil || len(card.Programs) != 2 {
		t.Fatalf("the key's card does not name both programs: %+v", card)
	}
	if f.act(wire.UIRequest{Action: "revoke", ID: card.Grant}) != 200 {
		t.Fatal("lock failed")
	}
	for _, id := range []string{first.ID, second.ID} {
		if g := f.core.st.Grants[id]; g == nil || f.core.liveLocked(g) {
			t.Errorf("unlock %s is still live after the key was locked", id)
		}
	}
	// Denying one program's request leaves another free to ask.
	_, third := ask("claude (process 700) in T3 Code")
	f.act(wire.UIRequest{Action: "deny", ID: third.ID})
	if status, _ := ask("zsh (process 812) in Terminal"); status != 202 {
		t.Errorf("after an agent's request was denied, another program's got %d", status)
	}
	if status, _ := ask("claude (process 700) in T3 Code"); status != 403 {
		t.Errorf("the denied program asking again at once got %d, want 403", status)
	}
}
