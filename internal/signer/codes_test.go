package signer

import (
	"bytes"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// passkeysHold hands the key fleet to the passkeys and gives the phone its copy of the half.
func (f *fixture) passkeysHold(k *splitKey, box []byte, phone string) (half []byte) {
	f.t.Helper()
	if status, _ := f.pageAct(f.key, f.token, wire.UIRequest{Action: "seal_key", ID: k.name}); status != 200 {
		f.t.Fatalf("hand over: %d", status)
	}
	id, _, _ := f.unlockAndGet(k, f.key, f.token)
	if status := f.resplitWith(k, id, phoneCopy(f.t, box, phone, k.name, &half)); status != 200 {
		f.t.Fatalf("halves with the phone's copy: %d", status)
	}
	f.call("DELETE", "/v1/requests/"+id, nil, nil)
	return half
}

func TestStateThatNamesPasskeysByTheirShortCodesIsReadAndKeepsWorking(t *testing.T) {
	f := setup(t)
	k := f.createSplit("fleet")
	if status, _ := f.pageAct(f.key, f.token, wire.UIRequest{Action: "seal_key", ID: "fleet"}); status != 200 {
		t.Fatalf("hand over: %d", status)
	}
	if f.act(wire.UIRequest{Action: "add_push", Text: subscription(t, "https://web.push.apple.com/QAbcdef")}) != 200 {
		t.Fatal("notifications were not added")
	}
	code := f.key.Code()
	short := passkey.ShortCode(code)
	// The state as a SecondKey from before wrote it: the first three groups of every code.
	f.core.mu.Lock()
	ek := f.core.st.Keys["fleet"]
	if len(ek.Wrapped[code]) == 0 {
		t.Fatalf("no copy of the half under the code %s", code)
	}
	ek.Wrapped[short] = ek.Wrapped[code]
	delete(ek.Wrapped, code)
	for _, s := range f.core.st.Sessions {
		if s.Passkey != code {
			t.Fatalf("signed in with %q, want the code %s", s.Passkey, code)
		}
		s.Passkey = short
	}
	for _, p := range f.core.st.Push.Subs {
		p.By = short
	}
	err := f.core.saveLocked()
	f.core.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	clock := f.core.now
	core, _, err := Open(filepath.Join(f.dir, "policy.toml"), f.dir)
	if err != nil {
		t.Fatal(err)
	}
	core.now = clock
	f.core = core

	// Still signed in, with the passkey that did it, which still opens its copy of the half.
	if p := f.passkeysView(); len(p.Passkeys) != 1 || !p.Passkeys[0].Current || len(p.Pushes) != 1 {
		t.Fatalf("after the upgrade the page shows %+v", p)
	}
	if by := core.st.Push.Subs[0].By; by != code {
		t.Errorf("the notifications are of the passkey %q, want %s", by, code)
	}
	if _, half, _ := f.unlockAndGet(k, f.key, f.token); !bytes.Equal(xor(half, k.half), k.password) {
		t.Fatal("a key kept only with passkeys does not unlock after the upgrade")
	}
}

func TestAnAppFromBeforeStillPairsApprovesReadsAndLocksAndSeesTheCodeItKnows(t *testing.T) {
	f := setup(t)
	k := f.createSplit("fleet")
	p, pair := f.newPhone("iphone")
	st, err := p.Enrol(pair.Token)
	if err != nil {
		t.Fatal(err)
	}
	// Such an app works out three groups and takes no other answer for its own keys.
	if st.Code != p.Code()[:14] || strings.Count(st.Code, "-") != 2 {
		t.Fatalf("an older app is told the code %q, its own is %s", st.Code, p.Code()[:14])
	}
	f.allowPhone(p)
	half := f.passkeysHold(k, p.BoxKey(), "iphone")

	// It sends the chip's bare answer, in the field it knows.
	_, v, priv := f.unlock("fleet")
	w := waiting(t, p)
	ch, err := p.Challenge(&w.Request, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	proof, _ := p.Sign(ch)
	old, err := p.OldAnswer(&w.Request, ch.Ephemeral)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Call("approve", wire.PhoneDecision{ID: v.ID, Proof: *proof, Answer: old}, nil); err != nil {
		t.Fatalf("an approval as an older app sends it: %v", err)
	}
	var got wire.RequestView
	f.call("GET", "/v1/requests/"+v.ID, nil, &got)
	if got.Grant == nil || got.Grant.Answer == "" || got.Grant.AnswerKey != "" {
		t.Fatalf("the asking Mac is given %+v", got.Grant)
	}
	sealed, _ := b64.DecodeString(got.Grant.Answer)
	shared, err := sealbox.Open(priv, wire.MacAnswerInfo("ops-agent", "fleet", v.ID), sealed)
	if err != nil {
		t.Fatal(err)
	}
	box, _ := b64.DecodeString(got.Grant.Sealed)
	if made, err := sealbox.OpenP256Shared(shared, p.BoxKey(), wire.TouchIDHalfInfo("ops-agent", "fleet"), box); err != nil || !bytes.Equal(made, half) {
		t.Fatalf("the older answer does not open the copy: %v", err)
	}
	if keys, err := p.Keys("", 0); err != nil || !slices.ContainsFunc(keys.Keys, func(k wire.PhoneKey) bool { return k.Name == "fleet" && k.Unlocked }) {
		t.Fatalf("the keys an older app reads: %+v %v", keys, err)
	}
	if _, err := p.Lock("ops-agent", "fleet"); err != nil {
		t.Fatalf("a lock from an older app: %v", err)
	}
}

func TestWhatAPhoneSendsForTheRequestItShowsOpensNoOtherKeysCopy(t *testing.T) {
	f := setup(t)
	fleet, crown := f.createSplit("fleet"), f.createSplit("crown")
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	f.passkeysHold(fleet, p.BoxKey(), "iphone")
	f.passkeysHold(crown, p.BoxKey(), "iphone")

	// A signer that shows a request for fleet with a one-time key of its own, and names the
	// ephemeral key of the copy it holds of crown.
	mine, _ := sealbox.NewKey()
	f.unlock("fleet")
	shown := waiting(t, p).Request
	shown.Recipient = mine.PublicKey().Bytes()
	copy := f.core.st.Keys["crown"].PhoneCopies["iphone"]
	eph, err := sealbox.P256Ephemeral(copy)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := p.Answer(&shown, eph)
	if err != nil {
		t.Fatal(err)
	}
	got, err := sealbox.Open(mine, wire.AnswerKeyInfo("ops-agent", "fleet", shown.ID), answer)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"crown", "fleet"} {
		info := wire.TouchIDHalfInfo("ops-agent", key)
		if _, err := sealbox.OpenP256Key(got, info, copy); err == nil {
			t.Fatal("a Face ID approval shown for fleet opened the copy of crown")
		}
		if _, err := sealbox.OpenP256Shared(got, p.BoxKey(), info, copy); err == nil {
			t.Fatal("a Face ID approval shown for fleet gave the chip's answer for crown")
		}
	}
}

func TestAnApprovalBringsOneFormOfTheAnswerAndOnlyOneTheMacThatAskedCanRead(t *testing.T) {
	f := setup(t)
	k := f.createSplit("fleet")
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	f.passkeysHold(k, p.BoxKey(), "iphone")
	_, v, _ := f.unlock("fleet")
	w := waiting(t, p)

	send := func(change func(*wire.PhoneDecision, []byte)) error {
		ch, err := p.Challenge(&w.Request, 0, false)
		if err != nil {
			t.Fatal(err)
		}
		d, err := p.Decision(&w.Request, ch)
		if err != nil {
			t.Fatal(err)
		}
		old, _ := p.OldAnswer(&w.Request, ch.Ephemeral)
		change(d, old)
		return p.Call("approve", d, nil)
	}
	wantStatus(t, "both forms at once", send(func(d *wire.PhoneDecision, old []byte) { d.Answer = old }), 400)
	wantStatus(t, "neither form", send(func(d *wire.PhoneDecision, _ []byte) { d.AnswerKey = nil }), 400)
	wantStatus(t, "far too long", send(func(d *wire.PhoneDecision, _ []byte) { d.AnswerKey = make([]byte, 257) }), 400)

	// The Mac that asked says what its SecondKey can read. One from before cannot read the form
	// of now: the approver is told so and which Mac to update, and nothing is unlocked.
	if status := f.call("POST", "/v1/trust", wire.TrustReport{Codes: []string{f.key.Code()[:14]}}, nil); status != 200 {
		t.Fatalf("a report as an older Mac sends it: %d", status)
	}
	if q := f.passkeysView(); len(q.Unknown) != 0 || !q.Passkeys[0].Accepted {
		t.Errorf("three groups from an older Mac are shown as %+v", q)
	}
	err := send(func(*wire.PhoneDecision, []byte) {})
	wantStatus(t, "for a Mac on an older version", err, 409)
	if !strings.Contains(err.Error(), "Update SecondKey on ops-agent") {
		t.Errorf("the approver reads %q", err)
	}
	if f.core.st.Requests[v.ID].Status != StatusPending {
		t.Fatal("a request was decided for a Mac that cannot read the approval")
	}
	// Updated, it reports so, and the same approval goes through.
	if status := f.call("POST", "/v1/trust", wire.TrustReport{Codes: []string{f.key.Code()}, AnswerKey: true}, nil); status != 200 {
		t.Fatalf("report: %d", status)
	}
	if err := send(func(*wire.PhoneDecision, []byte) {}); err != nil {
		t.Fatalf("after the Mac was updated: %v", err)
	}
}

func TestTheFirstThreeGroupsOfACodeAllowNoKeyAndConfirmNoPasskey(t *testing.T) {
	f := setup(t)
	p := f.pairPhone("iphone")
	air := newTouchIDKey(t)
	if status := f.asOther("POST", "/v1/touchid", air.offer(), nil); status != 200 {
		t.Fatalf("offer: %d", status)
	}
	if f.act(wire.UIRequest{Action: "allow_phone", ID: "iphone", Code: p.Code()[:14]}) == 200 {
		t.Error("a phone was allowed by three groups of its code")
	}
	if f.act(wire.UIRequest{Action: "allow_touch_id", ID: "other", Code: air.code()[:14]}) == 200 {
		t.Error("a Mac's Touch ID was allowed by three groups of its code")
	}
	f.makeSplit("fleet")
	for _, k := range f.home().Keys {
		if k.Name == "fleet" && f.act(wire.UIRequest{Action: "confirm_key", ID: "fleet", Code: k.Code[:14]}) == 200 {
			t.Error("a key was confirmed by three groups of its code")
		}
	}

	k := f.enrol("ivan", false).Code()
	err := f.core.ApproverConfirm("ivan", k[:14])
	if err == nil || !strings.Contains(err.Error(), "all five groups") {
		t.Fatalf("a passkey confirmed by three groups: %v", err)
	}
	if err := f.core.ApproverConfirm("ivan", k); err != nil {
		t.Fatalf("by the whole code: %v", err)
	}
}
