package signer

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/passkey/softkey"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// ui makes one web-page call the way the front end would and decodes the reply.
func (f *fixture) ui(op string, in wire.UIRequest, out any) int {
	f.t.Helper()
	payload, _ := json.Marshal(in)
	status, resp := f.core.HandleUI(op, payload)
	b, _ := json.Marshal(resp)
	if out != nil && status < 400 {
		if err := json.Unmarshal(b, out); err != nil {
			f.t.Fatal(err)
		}
	}
	return status
}

func decodeChallenge(t *testing.T, ch wire.UIChallenge) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(ch.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// enrol registers a new software passkey for an approver through the one-time link.
func (f *fixture) enrol(name string, confirm bool) *softkey.Key {
	f.t.Helper()
	link, err := f.core.ApproverAdd(name)
	if err != nil {
		f.t.Fatal(err)
	}
	token := link[strings.LastIndex(link, "/")+1:]
	var ch wire.UIChallenge
	if status := f.ui("enrol.begin", wire.UIRequest{EnrolToken: token}, &ch); status != 200 {
		f.t.Fatalf("enrol.begin: %d", status)
	}
	key := softkey.New(testRP)
	var done map[string]string
	if status := f.ui("enrol.finish", wire.UIRequest{EnrolToken: token, ChallengeID: ch.ChallengeID, Attestation: key.Register(decodeChallenge(f.t, ch))}, &done); status != 200 {
		f.t.Fatalf("enrol.finish: %d", status)
	}
	if confirm {
		if err := f.core.ApproverConfirm(name, done["fingerprint"]); err != nil {
			f.t.Fatal(err)
		}
	}
	return key
}

func (f *fixture) signin(key *softkey.Key) string {
	f.t.Helper()
	var ch wire.UIChallenge
	f.ui("signin.begin", wire.UIRequest{}, &ch)
	var s wire.UISession
	if status := f.ui("signin.finish", wire.UIRequest{ChallengeID: ch.ChallengeID, Assertion: key.Assert(decodeChallenge(f.t, ch))}, &s); status != 200 {
		return ""
	}
	return s.Token
}

// act runs one passkey-signed action as ivan and returns the status of the final step.
func (f *fixture) act(in wire.UIRequest) int {
	f.t.Helper()
	in.Token = f.token
	in = f.withCode(in)
	var ch wire.UIChallenge
	if status := f.ui("act.begin", in, &ch); status != 200 {
		return status
	}
	return f.ui("act.finish", wire.UIRequest{Token: f.token, ChallengeID: ch.ChallengeID, Assertion: f.key.Assert(decodeChallenge(f.t, ch))}, nil)
}

// withCode adds to a key's confirmation the code the page shows for it, as app.js does.
func (f *fixture) withCode(in wire.UIRequest) wire.UIRequest {
	if in.Action == "confirm_key" && in.Code == "" {
		for _, k := range f.home().Keys {
			if k.Name == in.ID {
				in.Code = k.Code
			}
		}
	}
	return in
}

func (f *fixture) approve(id, dur string) int {
	f.t.Helper()
	return f.act(wire.UIRequest{Action: "approve", ID: id, Duration: dur})
}

func TestPagesNeedASignInAndActionsNeedASignature(t *testing.T) {
	f := setup(t)
	_, v := f.request("session", "root", "", "vm1")

	for _, op := range []string{"inbox", "grants", "activity", "act.begin", "session"} {
		if status := f.ui(op, wire.UIRequest{Token: "guess", Action: "approve", ID: v.ID}, nil); status != 401 {
			t.Errorf("%s without a session: got %d, want 401", op, status)
		}
	}
	// There is no operation that approves without a passkey signature.
	for _, op := range []string{"approve", "act.approve", "admin.approve"} {
		if status := f.ui(op, wire.UIRequest{Token: f.token, ID: v.ID}, nil); status != 404 {
			t.Errorf("op %q: got %d, want 404", op, status)
		}
	}
	// The front end holds the session but not the passkey: finishing with no signature, or
	// with a stranger's, fails.
	var ch wire.UIChallenge
	f.ui("act.begin", wire.UIRequest{Token: f.token, Action: "approve", ID: v.ID}, &ch)
	if status := f.ui("act.finish", wire.UIRequest{Token: f.token, ChallengeID: ch.ChallengeID}, nil); status != 403 {
		t.Errorf("finish without a signature: got %d, want 403", status)
	}
	f.ui("act.begin", wire.UIRequest{Token: f.token, Action: "approve", ID: v.ID}, &ch)
	stranger := softkey.New(testRP)
	if status := f.ui("act.finish", wire.UIRequest{Token: f.token, ChallengeID: ch.ChallengeID, Assertion: stranger.Assert(decodeChallenge(t, ch))}, nil); status != 403 {
		t.Errorf("finish with an unknown passkey: got %d, want 403", status)
	}
	if n := len(f.core.LiveGrants()); n != 0 {
		t.Errorf("%d grants exist after failed approvals", n)
	}
}

// Acceptance 6: an approval signed for request X cannot approve request Y.
func TestAnApprovalIsBoundToOneRequest(t *testing.T) {
	f := setup(t)
	_, x := f.request("command", "root", "uptime", "vm1")
	_, y := f.request("session", "root", "", "label:guest")

	var chX, chY wire.UIChallenge
	f.ui("act.begin", wire.UIRequest{Token: f.token, Action: "approve", ID: x.ID}, &chX)
	f.ui("act.begin", wire.UIRequest{Token: f.token, Action: "approve", ID: y.ID}, &chY)
	forX := f.key.Assert(decodeChallenge(t, chX))

	// A front end that shows X and submits the signature against Y's challenge gets nothing.
	if status := f.ui("act.finish", wire.UIRequest{Token: f.token, ChallengeID: chY.ChallengeID, Assertion: forX}, nil); status != 403 {
		t.Errorf("signature for X used for Y: got %d, want 403", status)
	}
	if status := f.ui("act.finish", wire.UIRequest{Token: f.token, ChallengeID: chX.ChallengeID, Assertion: forX}, nil); status != 200 {
		t.Fatalf("the genuine approval of X: got %d", status)
	}
	// The same signature again is a replay: its challenge is spent.
	if status := f.ui("act.finish", wire.UIRequest{Token: f.token, ChallengeID: chX.ChallengeID, Assertion: forX}, nil); status != 400 {
		t.Errorf("replayed approval: got %d, want 400", status)
	}
	// A signature that approves for ten minutes cannot be used to deny.
	var chDeny wire.UIChallenge
	f.ui("act.begin", wire.UIRequest{Token: f.token, Action: "deny", ID: y.ID}, &chDeny)
	f.ui("act.begin", wire.UIRequest{Token: f.token, Action: "approve", ID: y.ID, Duration: "10m"}, &chY)
	short := f.key.Assert(decodeChallenge(t, chY))
	if status := f.ui("act.finish", wire.UIRequest{Token: f.token, ChallengeID: chDeny.ChallengeID, Assertion: short}, nil); status != 403 {
		t.Errorf("approval signature used to deny: got %d, want 403", status)
	}
	if grants := f.core.LiveGrants(); len(grants) != 1 || grants[0].ID != x.ID {
		t.Errorf("live grants = %+v, want only X", grants)
	}
	// A challenge left unanswered for more than two minutes is dead.
	f.ui("act.begin", wire.UIRequest{Token: f.token, Action: "approve", ID: y.ID}, &chY)
	late := f.key.Assert(decodeChallenge(t, chY))
	f.clock = f.clock.Add(3 * time.Minute)
	if status := f.ui("act.finish", wire.UIRequest{Token: f.token, ChallengeID: chY.ChallengeID, Assertion: late}, nil); status != 400 {
		t.Errorf("late approval: got %d, want 400", status)
	}
}

func TestOnlyConfirmedPasskeysCount(t *testing.T) {
	f := setup(t)
	// Registered through the link but never confirmed on the console.
	unconfirmed := f.enrol("maria", false)
	if tok := f.signin(unconfirmed); tok != "" {
		t.Error("an unconfirmed passkey could sign in")
	}
	if err := f.core.ApproverConfirm("maria", "0000-0000-0000"); err == nil {
		t.Error("a wrong fingerprint was confirmed")
	}
	if tok := f.signin(softkey.New(testRP)); tok != "" {
		t.Error("a passkey that was never enrolled could sign in")
	}
	// A signature made on a look-alike site does not work here.
	phish := *f.key
	phish.RP.Origin = "http://localhost.evil.example:8443"
	if tok := f.signin(&phish); tok != "" {
		t.Error("a signature made on another origin was accepted")
	}
	// An enrolment link works once.
	link, _ := f.core.ApproverAdd("maria")
	token := link[strings.LastIndex(link, "/")+1:]
	var ch wire.UIChallenge
	f.ui("enrol.begin", wire.UIRequest{EnrolToken: token}, &ch)
	f.ui("enrol.finish", wire.UIRequest{EnrolToken: token, ChallengeID: ch.ChallengeID, Attestation: softkey.New(testRP).Register(decodeChallenge(t, ch))}, nil)
	if status := f.ui("enrol.begin", wire.UIRequest{EnrolToken: token}, nil); status != 404 {
		t.Errorf("second use of an enrolment link: got %d, want 404", status)
	}
	if _, err := f.core.ApproverAdd("mallory"); err == nil {
		t.Error("an approver outside the policy could be enrolled")
	}
	// Removing an approver ends their session and their passkeys.
	if _, err := f.core.ApproverRemove("ivan"); err != nil {
		t.Fatal(err)
	}
	if status := f.ui("inbox", wire.UIRequest{Token: f.token}, nil); status != 401 {
		t.Errorf("session of a removed approver: got %d, want 401", status)
	}
	if tok := f.signin(f.key); tok != "" {
		t.Error("a removed approver could sign in")
	}
}

func TestGrantOpenedByTheApprover(t *testing.T) {
	f := setup(t)
	if status := f.act(wire.UIRequest{Action: "open", Agent: "ops-agent", User: "root", Hosts: []string{"pve1"}, Duration: "5m"}); status != 403 {
		t.Errorf("opening a session grant on a command-only host: got %d, want 403", status)
	}
	if status := f.act(wire.UIRequest{Action: "open", Agent: "ops-agent", User: "root", Hosts: []string{"label:guest"}, Duration: "3h"}); status != 403 {
		t.Errorf("opening a grant longer than max_ttl: got %d, want 403", status)
	}
	if status := f.act(wire.UIRequest{Action: "open", Agent: "ops-agent", User: "root", Hosts: []string{"vm1"}, Duration: "1h", Note: "kernel patch"}); status != 200 {
		t.Fatalf("open: got %d", status)
	}
	open := f.core.LiveGrants()[0]
	if !open.Open || open.Approver != "ivan" {
		t.Fatalf("opened grant = %+v", open)
	}

	// A matching request is answered at once, with no prompt.
	status, v := f.request("session", "root", "", "vm1")
	if status != 200 || v.Status != StatusApproved || v.Grant == nil || v.Grant.Parent != open.ID {
		t.Fatalf("matching request: got %d %s", status, v.Status)
	}
	if left := v.Grant.Ends.Sub(f.clock); left != time.Hour {
		t.Errorf("child grant lasts %s, want no longer than the opened grant (1h)", left)
	}
	if cert := parseCert(t, v.Grant.Certificate); cert.KeyId != v.ID+"/ops-agent/ivan" {
		t.Errorf("key id = %s", cert.KeyId)
	}
	if n := len(f.core.Pending()); n != 0 {
		t.Errorf("%d pending, want 0", n)
	}
	// Anything outside the opened grant still needs a prompt.
	if status, _ := f.request("session", "root", "", "vm2"); status != 202 {
		t.Errorf("request for another host: got %d, want 202 pending", status)
	}
	if status, _ := f.request("command", "root", "uptime", "vm1"); status != 202 {
		t.Errorf("command request: got %d, want 202 pending", status)
	}
	// The opened grant has no key of its own.
	if status := f.call("POST", "/v1/grants/"+open.ID+"/renew", nil, nil); status != 410 {
		t.Errorf("renewing the opened grant itself: got %d, want 410", status)
	}
	// Revoking it ends what was issued under it.
	if status := f.act(wire.UIRequest{Action: "revoke", ID: open.ID}); status != 200 {
		t.Fatalf("revoke: got %d", status)
	}
	if status := f.call("POST", "/v1/grants/"+v.ID+"/renew", nil, nil); status != 410 {
		t.Errorf("renewing under a revoked grant: got %d, want 410", status)
	}
	f.core.Deny(f.core.Pending()[0].ID, "console:root")
	f.core.Deny(f.core.Pending()[0].ID, "console:root")
	if status, _ := f.request("session", "root", "", "vm1"); status != 202 {
		t.Errorf("request after the opened grant was revoked: got %d, want 202 pending", status)
	}
}

func TestActivityTellsEachRequestsStory(t *testing.T) {
	f := setup(t)
	_, approved := f.request("command", "root", "uptime", "vm1")
	f.approve(approved.ID, "")
	f.call("POST", "/v1/grants/"+approved.ID+"/renew", nil, nil)
	_, denied := f.request("session", "root", "", "vm2")
	f.act(wire.UIRequest{Action: "deny", ID: denied.ID})
	f.request("session", "root", "", "pve1") // refused by policy
	_, auto := f.request("auto", "sk-read", "", "vm1")
	f.call("DELETE", "/v1/requests/"+auto.ID, nil, nil)

	var act wire.UIActivity
	if status := f.ui("activity", wire.UIRequest{Token: f.token}, &act); status != 200 {
		t.Fatalf("activity: got %d", status)
	}
	by := map[string]wire.Story{}
	for _, s := range act.Stories {
		by[s.Status] = s
	}
	if s := by["live"]; s.ID != approved.ID || s.Approver != "ivan" || !s.Passkey || s.Certificates != 2 || s.Command != "uptime" {
		t.Errorf("approved story = %+v", s)
	}
	if s := by["denied"]; s.ID != denied.ID || s.Approver != "ivan" || !s.Passkey {
		t.Errorf("denied story = %+v", s)
	}
	if s := by["refused"]; s.Why == "" || s.Agent != "ops-agent" {
		t.Errorf("refused story = %+v", s)
	}
	if s := by["released"]; s.ID != auto.ID || s.Approver != "auto" || s.EndedBy != "agent" {
		t.Errorf("released story = %+v", s)
	}
	if act.Stories[0].ID != auto.ID {
		t.Error("stories are not newest first")
	}
	// Filters.
	f.ui("activity", wire.UIRequest{Token: f.token, Host: "vm2"}, &act)
	if len(act.Stories) != 1 || act.Stories[0].ID != denied.ID {
		t.Errorf("host filter returned %d stories", len(act.Stories))
	}
	f.ui("activity", wire.UIRequest{Token: f.token, Status: "refused"}, &act)
	if len(act.Stories) != 1 {
		t.Errorf("status filter returned %d stories", len(act.Stories))
	}
	// The approval in the log carries the passkey signature, so it can be checked later.
	log, _ := os.ReadFile(LogPath(f.dir))
	if !strings.Contains(string(log), `"client_data_json"`) || !strings.Contains(string(log), `"nonce"`) {
		t.Error("the audit log does not contain the passkey assertion for the approval")
	}
}
