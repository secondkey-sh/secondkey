package signer

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// callAs is an agent API call from another agent of the policy.
func (f *fixture) callAs(agent string, key ssh.Signer, method, path string, body, out any) int {
	f.t.Helper()
	status, resp := f.core.HandleAPI(context.Background(), f.envelope(agent, key, method, path, body))
	b, _ := json.Marshal(resp)
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			f.t.Fatal(err)
		}
	}
	return status
}

// asOther is a call from the Mac named "other", which approves with its Touch ID.
func (f *fixture) asOther(method, path string, body, out any) int {
	f.t.Helper()
	return f.callAs("other", f.other, method, path, body, out)
}

// allowMac offers k as the Touch ID keys of the Mac "other" and allows them with ivan's passkey.
func (f *fixture) allowMac(k *touchIDKey) {
	f.t.Helper()
	if status := f.asOther("POST", "/v1/touchid", k.offer(), nil); status != 200 {
		f.t.Fatalf("offer: %d", status)
	}
	if status := f.act(wire.UIRequest{Action: "allow_touch_id", ID: "other", Code: k.code()}); status != 200 {
		f.t.Fatalf("allow: %d", status)
	}
}

func (f *fixture) approvals() wire.ApprovalList {
	f.t.Helper()
	var list wire.ApprovalList
	if status := f.asOther("GET", "/v1/approvals", nil, &list); status != 200 {
		f.t.Fatalf("approvals: %d", status)
	}
	return list
}

func (f *fixture) macChallenge(id string) (int, wire.TouchIDChallenge) {
	f.t.Helper()
	var ch wire.TouchIDChallenge
	status := f.asOther("POST", "/v1/approvals/"+id+"/touchid/challenge", nil, &ch)
	return status, ch
}

func TestTouchIDOnAnotherMacApprovesOnlyOnceAPasskeyAllowedItsKeys(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	air := newTouchIDKey(t)
	_, v, _ := f.unlock("fleet")

	// Offered, not allowed: it is shown no request and gets no challenge.
	if status := f.asOther("POST", "/v1/touchid", air.offer(), nil); status != 200 {
		t.Fatalf("offer: %d", status)
	}
	if list := f.approvals(); len(list.Requests) != 0 {
		t.Fatalf("a Mac no passkey allowed is shown requests: %+v", list)
	}
	if status, _ := f.macChallenge(v.ID); status != 403 {
		t.Errorf("a challenge for a Mac no passkey allowed: %d, want 403", status)
	}
	if status := f.act(wire.UIRequest{Action: "allow_touch_id", ID: "other", Code: air.code()}); status != 200 {
		t.Fatalf("allow: %d", status)
	}

	// Allowed: it sees the other Mac's waiting request, with all the request's hash covers.
	list := f.approvals()
	if len(list.Requests) != 1 || !list.Requests[0].Ready || list.Requests[0].Request.ID != v.ID {
		t.Fatalf("the approving Mac is shown %+v", list)
	}
	shown := list.Requests[0]
	r := f.core.st.Requests[v.ID]
	dur, _ := time.ParseDuration(shown.Request.Duration)
	facts := &wire.RequestFacts{
		ID: shown.Request.ID, Agent: shown.Request.Agent, Hosts: shown.Request.Hosts, User: shown.Request.User, Mode: "key",
		Duration: dur, Reason: shown.Request.Reason, Created: shown.Request.Created, Key: shown.Request.Key,
		Fingerprint: shown.Request.Fingerprint, Recipient: shown.Recipient, Scope: shown.Request.Scope, Program: shown.Request.Program,
	}
	if !bytes.Equal(wire.RequestHash(facts), requestHash(r)) {
		t.Fatal("what the approving Mac is shown does not make the request's hash")
	}
	// The Mac that asked is not offered its own request this way, and a Mac cannot approve
	// its own request as if it were another's.
	var own wire.ApprovalList
	f.call("GET", "/v1/approvals", nil, &own)
	if len(own.Requests) != 0 {
		t.Errorf("the Mac that asked is shown its own request as another's: %+v", own)
	}
	if status := f.call("POST", "/v1/approvals/"+v.ID+"/touchid/challenge", nil, nil); status == 200 {
		t.Error("a Mac got a challenge for its own request by the other Macs' way")
	}

	// A signature by another key is refused, and the nonce is spent with it.
	status, ch := f.macChallenge(v.ID)
	if status != 200 || ch.Intent != wire.ApproveIntent("approve", v.ID, requestHash(r), r.Duration, nil) || len(ch.Ephemeral) != 0 {
		t.Fatalf("challenge: %d %+v", status, ch)
	}
	stranger := newTouchIDKey(t)
	if status := f.asOther("POST", "/v1/approvals/"+v.ID+"/touchid", wire.MacApproval{Proof: *stranger.sign(t, ch)}, nil); status != 403 {
		t.Errorf("an approval by a key no passkey allowed: %d, want 403", status)
	}
	if status := f.asOther("POST", "/v1/approvals/"+v.ID+"/touchid", wire.MacApproval{Proof: *air.sign(t, ch)}, nil); status != 409 {
		t.Errorf("a nonce used a second time: %d, want 409", status)
	}
	// A nonce issued for the Mac's own Touch ID is not one for another Mac.
	_, ch = f.macChallenge(v.ID)
	if status := f.call("POST", "/v1/requests/"+v.ID+"/touchid", air.sign(t, ch), nil); status == 200 {
		t.Fatal("the other Mac's signature approved as the asking Mac's own Touch ID")
	}

	_, ch = f.macChallenge(v.ID)
	if status := f.asOther("POST", "/v1/approvals/"+v.ID+"/touchid", wire.MacApproval{Proof: *air.sign(t, ch)}, nil); status != 200 {
		t.Fatalf("approve: %d", status)
	}
	g := f.core.st.Grants[v.ID]
	if g == nil || g.Approver != "Touch ID on other" || g.Proof == nil || g.Proof.Local == nil || !bytes.Equal(g.Proof.Local.PublicKey, air.pub) {
		t.Fatalf("the grant is %+v", g)
	}
	if len(f.approvals().Requests) != 0 {
		t.Error("an approved request still waits for the other Mac")
	}
	if status, _ := f.macChallenge(v.ID); status != 409 {
		t.Errorf("a challenge for a request already approved: %d, want 409", status)
	}
	log := readFile(t, filepath.Join(f.dir, "audit.log"))
	if !strings.Contains(log, `"mac":"other"`) || !strings.Contains(log, `"touch_id":"`+air.code()+`"`) {
		t.Error("the audit log does not say which Mac's Touch ID approved")
	}
	if _, out := f.core.RequestOutcome(v.ID); out.(wire.RequestOutcome).By != "touch_id" {
		t.Errorf("the outcome is %+v", out)
	}

	// Removed on the Passkeys page, it sees and approves nothing.
	_, v2, _ := f.unlock("fleet")
	if status := f.act(wire.UIRequest{Action: "remove_touch_id", ID: "other", Code: air.code()}); status != 200 {
		t.Fatalf("remove: %d", status)
	}
	if len(f.approvals().Requests) != 0 {
		t.Error("a Mac whose Touch ID was removed is still shown requests")
	}
	if status, _ := f.macChallenge(v2.ID); status != 403 {
		t.Errorf("a challenge after removal: %d, want 403", status)
	}
}

// macCopy adds to a change of halves the copy the asking Mac's agent locks to another Mac's
// Touch ID, and keeps the half it holds in *got.
func macCopy(t *testing.T, k *touchIDKey, mac, key string, got *[]byte) func(*wire.KeyHalves, []byte) {
	return func(h *wire.KeyHalves, half []byte) {
		box, err := sealbox.SealP256(k.boxPub(), wire.TouchIDHalfInfo("ops-agent", key), half)
		if err != nil {
			t.Fatal(err)
		}
		h.Macs = map[string]string{mac: b64.EncodeToString(box)}
		h.MacKeys = map[string]string{mac: b64.EncodeToString(k.boxPub())}
		*got = bytes.Clone(half)
	}
}

func TestAnotherMacApprovesAKeyKeptWithPasskeysOnlyWithItsOwnCopyAndItsAnswerIsPassedOnUnopened(t *testing.T) {
	f := setup(t)
	k := f.createSplit("fleet")
	if status, _ := f.pageAct(f.key, f.token, wire.UIRequest{Action: "seal_key", ID: "fleet"}); status != 200 {
		t.Fatalf("hand over: %d", status)
	}
	air := newTouchIDKey(t)
	f.allowMac(air)

	// No copy yet: the request is shown as not ready, and the phone approves this one.
	_, v, _ := f.unlock("fleet")
	if list := f.approvals(); len(list.Requests) != 1 || list.Requests[0].Ready || list.Requests[0].Why == "" {
		t.Fatalf("a key with no copy for the other Mac is shown as %+v", list)
	}
	if status, _ := f.macChallenge(v.ID); status != 409 {
		t.Errorf("a challenge with no copy: %d, want 409", status)
	}
	f.call("DELETE", "/v1/requests/"+v.ID, nil, nil)
	id, _, _ := f.unlockAndGet(k, f.key, f.token)

	// A copy locked to a key other than the one a passkey allowed for that Mac is not kept.
	stranger := newTouchIDKey(t)
	var half []byte
	if status := f.resplitWith(k, id, macCopy(t, stranger, "other", "fleet", &half)); status != 200 {
		t.Fatalf("halves with a stranger's copy: %d", status)
	}
	if len(f.core.st.Keys["fleet"].MacCopies) != 0 {
		t.Fatal("kept a copy locked to a key no passkey allowed")
	}
	if status := f.resplitWith(k, id, macCopy(t, air, "other", "fleet", &half)); status != 200 {
		t.Fatalf("halves with the other Mac's copy: %d", status)
	}
	if len(f.core.st.Keys["fleet"].MacCopies["other"]) == 0 || !strings.Contains(readFile(t, filepath.Join(f.dir, "audit.log")), `"macs":["other"]`) {
		t.Fatal("the other Mac's copy was not taken, or not logged")
	}
	f.call("DELETE", "/v1/requests/"+id, nil, nil)

	// It approves: the challenge names the copy's ephemeral key, and the approval must bring
	// the chip's answer, which the signer passes on as it came.
	_, v, priv := f.unlock("fleet")
	if list := f.approvals(); len(list.Requests) != 1 || !list.Requests[0].Ready || !bytes.Equal(list.Requests[0].Recipient, priv.PublicKey().Bytes()) {
		t.Fatalf("the request is shown as %+v", list)
	}
	status, ch := f.macChallenge(v.ID)
	if status != 200 || len(ch.Ephemeral) != sealbox.P256KeySize {
		t.Fatalf("challenge: %d %+v", status, ch)
	}
	if status := f.asOther("POST", "/v1/approvals/"+v.ID+"/touchid", wire.MacApproval{Proof: *air.sign(t, ch)}, nil); status != 400 {
		t.Errorf("an approval without the chip's answer: %d, want 400", status)
	}
	_, ch = f.macChallenge(v.ID)
	eph, _ := ecdh.P256().NewPublicKey(ch.Ephemeral)
	shared, _ := air.box.ECDH(eph)
	copyInfo := wire.TouchIDHalfInfo("ops-agent", "fleet")
	answerKey, err := sealbox.P256BoxKey(shared, ch.Ephemeral, air.boxPub(), copyInfo)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := sealbox.Seal(priv.PublicKey().Bytes(), wire.AnswerKeyInfo("ops-agent", "fleet", v.ID), answerKey)
	if err != nil {
		t.Fatal(err)
	}
	if status := f.asOther("POST", "/v1/approvals/"+v.ID+"/touchid", wire.MacApproval{Proof: *air.sign(t, ch), AnswerKey: answer}, nil); status != 200 {
		t.Fatalf("approve: %d", status)
	}
	// The Mac that asked gets the copy and the answer, and with its one-time key and nothing
	// from the signer makes the half.
	var got wire.RequestView
	f.call("GET", "/v1/requests/"+v.ID, nil, &got)
	if got.Grant == nil || got.Grant.AnswerKey == "" || got.Grant.Answer != "" || got.Grant.Approver != "Touch ID on other" {
		t.Fatalf("the asking Mac is given %+v", got.Grant)
	}
	sealed, _ := b64.DecodeString(got.Grant.AnswerKey)
	opened, err := sealbox.Open(priv, wire.AnswerKeyInfo("ops-agent", "fleet", v.ID), sealed)
	if err != nil || !bytes.Equal(opened, answerKey) {
		t.Fatalf("the answer does not open with the request's one-time key: %v", err)
	}
	box, _ := b64.DecodeString(got.Grant.Sealed)
	made, err := sealbox.OpenP256Key(opened, copyInfo, box)
	if err != nil || !bytes.Equal(made, half) || !bytes.Equal(xor(made, k.half), k.password) {
		t.Fatalf("the copy and the answer do not make the password with the agent's half: %v", err)
	}
	if !strings.Contains(readFile(t, filepath.Join(f.dir, "audit.log")), `"copy":"mac"`) {
		t.Error("the audit log does not say the other Mac's copy was released")
	}

	// New keys on the other Mac, or its removal, leave no copy behind.
	if status := f.asOther("POST", "/v1/touchid", newTouchIDKey(t).offer(), nil); status != 200 {
		t.Fatal("offer of new keys")
	}
	if len(f.core.st.Keys["fleet"].MacCopies) != 0 {
		t.Fatal("a copy outlived the keys it was locked to")
	}
}

func TestAMacAPasskeyAllowedIsToldTheOtherMacsKeysAndWhetherTheyAreUnlockedAndNothingThatUnlocks(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	air := newTouchIDKey(t)

	// Offered, not allowed: it is told of no key.
	if status := f.asOther("POST", "/v1/touchid", air.offer(), nil); status != 200 {
		t.Fatalf("offer: %d", status)
	}
	if list := f.approvals(); len(list.Keys) != 0 {
		t.Fatalf("a Mac no passkey allowed is told of keys: %+v", list.Keys)
	}
	if status := f.act(wire.UIRequest{Action: "allow_touch_id", ID: "other", Code: air.code()}); status != 200 {
		t.Fatalf("allow: %d", status)
	}

	locked := f.approvals()
	if len(locked.Keys) != 1 {
		t.Fatalf("the approving Mac is told of %+v", locked.Keys)
	}
	k := locked.Keys[0]
	if k.Agent != "ops-agent" || k.Name != "fleet" || len(k.Hosts) == 0 || len(k.Users) == 0 || !k.Ready || k.Unlocked || k.Left != 0 {
		t.Fatalf("a locked key is told as %+v", k)
	}
	// The Mac that has the key is not told of it as another's.
	var own wire.ApprovalList
	f.call("GET", "/v1/approvals", nil, &own)
	if len(own.Keys) != 0 {
		t.Errorf("the Mac that has the key is told of it as another Mac's: %+v", own.Keys)
	}

	_, v, _ := f.unlock("fleet")
	_, ch := f.macChallenge(v.ID)
	if status := f.asOther("POST", "/v1/approvals/"+v.ID+"/touchid", wire.MacApproval{Proof: *air.sign(t, ch)}, nil); status != 200 {
		t.Fatalf("approve: %d", status)
	}
	open := f.approvals()
	k = open.Keys[0]
	if !k.Unlocked || k.Left <= 0 || k.By != "Touch ID on other" || len(k.Programs) != 1 {
		t.Fatalf("an unlocked key is told as %+v", k)
	}
	if open.Have == locked.Have {
		t.Error("an unlock does not change the list's name, so a Mac that waits would not hear of it")
	}
	// Names and state only: no address, and nothing of the key's password.
	b, _ := json.Marshal(open)
	for _, no := range []string{"10.1.0.", "sealed", "secret", "answer"} {
		if strings.Contains(string(b), no) {
			t.Errorf("what the approving Mac is told has %q in it: %s", no, b)
		}
	}

	if status := f.act(wire.UIRequest{Action: "revoke", ID: v.ID}); status != 200 {
		t.Fatalf("lock: %d", status)
	}
	if again := f.approvals(); again.Keys[0].Unlocked || again.Have != locked.Have {
		t.Errorf("after a lock the key is told as %+v", again.Keys[0])
	}

	// Removed on the Passkeys page, it is told nothing.
	if status := f.act(wire.UIRequest{Action: "remove_touch_id", ID: "other", Code: air.code()}); status != 200 {
		t.Fatalf("remove: %d", status)
	}
	if list := f.approvals(); len(list.Keys) != 0 {
		t.Errorf("a Mac whose Touch ID was removed is still told of keys: %+v", list.Keys)
	}
}

func TestAMacsNameIsALabelItsOtherMacsAreToldAndTheAuditLogRecords(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	f.allowMac(newTouchIDKey(t))
	before := f.approvals().Have
	if status := f.call("PUT", "/v1/name", wire.AgentName{Name: "Office Mac"}, nil); status != 200 {
		t.Fatalf("naming the Mac: %d", status)
	}
	list := f.approvals()
	if list.Names["ops-agent"] != "Office Mac" || list.Have == before {
		t.Fatalf("the other Mac is told %v (have %s, before %s)", list.Names, list.Have, before)
	}
	if !f.logged("agent_named") {
		t.Error("the new name is not in the audit log")
	}
	var keys wire.KeyList
	f.call("GET", "/v1/keys", nil, &keys)
	if keys.Name != "Office Mac" {
		t.Errorf("the Mac itself is told it is called %q", keys.Name)
	}
	if status := f.asOther("PUT", "/v1/name", wire.AgentName{Name: "Laptop"}, nil); status != 200 {
		t.Fatalf("naming the other Mac: %d", status)
	}
	if _, ok := f.approvals().Names["other"]; ok {
		t.Error("a Mac is told its own name among the others")
	}
	for _, bad := range []string{"two\nlines", " padded", strings.Repeat("x", wire.MaxDisplayName+1)} {
		if status := f.call("PUT", "/v1/name", wire.AgentName{Name: bad}, nil); status != 400 {
			t.Errorf("%q: %d", bad, status)
		}
	}
	if f.approvals().Names["ops-agent"] != "Office Mac" {
		t.Error("a refused name changed the one kept")
	}
	f.call("PUT", "/v1/name", wire.AgentName{}, nil)
	if _, ok := f.approvals().Names["ops-agent"]; ok {
		t.Error("an empty name did not take the name away")
	}
	// A label only: what an approval names is the agent's name in the policy.
	if f.core.pol.Agent("ops-agent") == nil {
		t.Error("the agent's name in the policy changed")
	}
}
