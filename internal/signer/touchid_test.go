package signer

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// touchIDKey stands in for the Mac's Secure Enclave keys: one signs, the other opens copies.
type touchIDKey struct {
	priv *ecdsa.PrivateKey
	pub  []byte
	box  *ecdh.PrivateKey
}

func (k *touchIDKey) boxPub() []byte { return k.box.PublicKey().Bytes() }
func (k *touchIDKey) code() string   { return wire.TouchIDCode(k.pub, k.boxPub()) }
func (k *touchIDKey) offer() wire.TouchIDOffer {
	return wire.TouchIDOffer{PublicKey: k.pub, BoxKey: k.boxPub()}
}

// open opens a Touch ID copy as the Mac does: the chip exchanges with its ephemeral key, the
// agent does the rest.
func (k *touchIDKey) open(agent, key string, box []byte) ([]byte, error) {
	eph, err := sealbox.P256Ephemeral(box)
	if err != nil {
		return nil, err
	}
	ephKey, _ := ecdh.P256().NewPublicKey(eph)
	shared, _ := k.box.ECDH(ephKey)
	return sealbox.OpenP256Shared(shared, k.boxPub(), wire.TouchIDHalfInfo(agent, key), box)
}

func newTouchIDKey(t *testing.T) *touchIDKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	box, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &touchIDKey{priv: priv, pub: pub, box: box}
}

func (k *touchIDKey) sign(t *testing.T, ch wire.TouchIDChallenge) *wire.Proof {
	t.Helper()
	digest := sha256.Sum256(wire.Challenge(ch.Nonce, ch.Intent))
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return &wire.Proof{Intent: ch.Intent, Nonce: ch.Nonce, Local: &wire.LocalAssertion{PublicKey: k.pub, Signature: sig}}
}

// allowTouchID offers k as ops-agent's and allows it with ivan's passkey.
func (f *fixture) allowTouchID(k *touchIDKey) {
	f.t.Helper()
	if status := f.call("POST", "/v1/touchid", k.offer(), nil); status != 200 {
		f.t.Fatalf("offer: %d", status)
	}
	if status := f.act(wire.UIRequest{Action: "allow_touch_id", ID: "ops-agent", Code: k.code()}); status != 200 {
		f.t.Fatalf("allow: %d", status)
	}
}

func (f *fixture) touchIDChallenge(id string) (int, wire.TouchIDChallenge) {
	f.t.Helper()
	var ch wire.TouchIDChallenge
	status := f.call("POST", "/v1/requests/"+id+"/touchid/challenge", nil, &ch)
	return status, ch
}

func TestTouchIDApprovesNothingUntilAPasskeyAllowsIt(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	k := newTouchIDKey(t)
	_, v, _ := f.unlock("fleet")

	// Offered, not allowed: no challenge, and a signature made anyway is refused.
	if status := f.call("POST", "/v1/touchid", k.offer(), nil); status != 200 {
		t.Fatalf("offer: %d", status)
	}
	if status, _ := f.touchIDChallenge(v.ID); status != 403 {
		t.Errorf("a challenge for a key no passkey allowed: %d, want 403", status)
	}
	forged := k.sign(t, wire.TouchIDChallenge{Intent: wire.ApproveIntent("approve", v.ID, requestHash(f.core.st.Requests[v.ID]), f.core.st.Requests[v.ID].Duration, nil), Nonce: make([]byte, 32)})
	if status := f.call("POST", "/v1/requests/"+v.ID+"/touchid", forged, nil); status != 403 {
		t.Errorf("an approval with a key no passkey allowed: %d, want 403", status)
	}

	// The page shows the code to compare, and the passkey's signature names the whole key.
	pv := f.passkeysView()
	if len(pv.TouchID) != 1 || pv.TouchID[0].Code != k.code() || pv.TouchID[0].Allowed {
		t.Fatalf("the Passkeys page shows %+v", pv.TouchID)
	}
	if status := f.act(wire.UIRequest{Action: "allow_touch_id", ID: "ops-agent", Code: "0000-0000-0000"}); status != 409 {
		t.Errorf("allowing a key by another code: %d, want 409", status)
	}
	if status := f.act(wire.UIRequest{Action: "allow_touch_id", ID: "ops-agent", Code: k.code()}); status != 200 {
		t.Fatalf("allow: %d", status)
	}
	var view wire.TouchIDView
	f.call("GET", "/v1/touchid", nil, &view)
	if !view.Allowed || view.Proof == nil {
		t.Fatalf("the agent is not given the passkey's signature: %+v", view)
	}
	agent, hash, err := wire.ParseTouchIDIntent(view.Proof.Intent)
	if err != nil || agent != "ops-agent" || string(hash) != string(wire.TouchIDHash(k.pub, k.boxPub())) {
		t.Errorf("the signed text does not name this agent and key: %q %v", view.Proof.Intent, err)
	}
	f.checkPasskeyProof(view.Proof)
	if !f.logged("touch_id_allowed") {
		t.Error("allowing Touch ID is not in the audit log")
	}
}

func TestTouchIDApprovesOneRequestOnceWithTheSignersNonce(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	k := newTouchIDKey(t)
	f.allowTouchID(k)
	_, v, _ := f.unlock("fleet")

	status, ch := f.touchIDChallenge(v.ID)
	if status != 200 || len(ch.Nonce) != 32 {
		t.Fatalf("challenge: %d %+v", status, ch)
	}
	r := f.core.st.Requests[v.ID]
	if ch.Intent != wire.ApproveIntent("approve", r.ID, requestHash(r), r.Duration, nil) {
		t.Fatalf("the text to sign is not the approval of this request: %q", ch.Intent)
	}

	// A nonce the signer did not issue is refused, and uses up the one it did.
	other := ch
	other.Nonce = make([]byte, 32)
	if status := f.call("POST", "/v1/requests/"+v.ID+"/touchid", k.sign(t, other), nil); status != 409 {
		t.Errorf("a nonce the signer did not issue: %d, want 409", status)
	}
	if status := f.call("POST", "/v1/requests/"+v.ID+"/touchid", k.sign(t, ch), nil); status != 409 {
		t.Errorf("a nonce already taken back: %d, want 409", status)
	}

	// Another key's signature, or a signature over other text, is refused.
	_, ch = f.touchIDChallenge(v.ID)
	if status := f.call("POST", "/v1/requests/"+v.ID+"/touchid", newTouchIDKey(t).sign(t, ch), nil); status != 403 {
		t.Errorf("another key: %d, want 403", status)
	}
	_, ch = f.touchIDChallenge(v.ID)
	bad := k.sign(t, ch)
	bad.Local.Signature[len(bad.Local.Signature)-1] ^= 1
	if status := f.call("POST", "/v1/requests/"+v.ID+"/touchid", bad, nil); status != 403 {
		t.Errorf("a broken signature: %d, want 403", status)
	}

	_, ch = f.touchIDChallenge(v.ID)
	var got wire.RequestView
	if status := f.call("POST", "/v1/requests/"+v.ID+"/touchid", k.sign(t, ch), &got); status != 200 {
		t.Fatalf("approve: %d", status)
	}
	f.call("GET", "/v1/requests/"+v.ID, nil, &got)
	if got.Status != StatusApproved || got.Grant == nil || got.Grant.Proof == nil || got.Grant.Proof.Local == nil {
		t.Fatalf("the grant does not carry Touch ID's signature: %+v", got)
	}
	if err := wire.VerifyTouchID(k.pub, got.Grant.Proof.Nonce, got.Grant.Proof.Intent, got.Grant.Proof.Local.Signature); err != nil {
		t.Errorf("the signature the agent gets does not check: %v", err)
	}
	if g := f.core.st.Grants[v.ID]; g.Approver != TouchIDApprover {
		t.Errorf("approver %q", g.Approver)
	}
	// Once approved, nothing more.
	if status, _ := f.touchIDChallenge(v.ID); status != 409 {
		t.Errorf("a challenge for a request already approved: %d, want 409", status)
	}
}

func TestTouchIDApprovesNoCertificate(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	f.allowTouchID(newTouchIDKey(t))
	_, s := f.request("session", "root", "", "vm1")
	if status, _ := f.touchIDChallenge(s.ID); status != 403 {
		t.Errorf("a certificate request: %d, want 403", status)
	}
}

func TestANewTouchIDKeyOrARemovedOneApprovesNothing(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	k := newTouchIDKey(t)
	f.allowTouchID(k)
	_, v, _ := f.unlock("fleet")
	_, ch := f.touchIDChallenge(v.ID)

	// The Mac offers another key: the old one stops, and the new one waits for a passkey.
	if status := f.call("POST", "/v1/touchid", newTouchIDKey(t).offer(), nil); status != 200 {
		t.Fatal("offer")
	}
	if status := f.call("POST", "/v1/requests/"+v.ID+"/touchid", k.sign(t, ch), nil); status != 403 {
		t.Errorf("the replaced key: %d, want 403", status)
	}

	f.allowTouchID(k)
	if status := f.act(wire.UIRequest{Action: "remove_touch_id", ID: "ops-agent", Code: k.code()}); status != 200 {
		t.Fatalf("remove: %d", status)
	}
	if status, _ := f.touchIDChallenge(v.ID); status != 403 {
		t.Errorf("after removal on the page: %d, want 403", status)
	}
}

// checkPasskeyProof checks a passkey's signature as the local agent will: against the passkey
// as enrolled, for this site, over the nonce and the text.
func (f *fixture) checkPasskeyProof(p *wire.Proof) {
	f.t.Helper()
	cred := f.core.st.Approvers["ivan"][0].Credential
	cred.SignCount = 0
	if _, err := passkey.VerifyAssertion(testRP, wire.Challenge(p.Nonce, p.Intent), &cred, &p.Assertion); err != nil {
		f.t.Fatalf("the signature does not check against the enrolled passkey: %v", err)
	}
}

// touchIDCopy adds to a change of halves the copy the local agent locks to the Mac's Touch ID,
// and keeps the half it holds in *got.
func touchIDCopy(t *testing.T, k *touchIDKey, key string, got *[]byte) func(*wire.KeyHalves, []byte) {
	return func(h *wire.KeyHalves, half []byte) {
		box, err := sealbox.SealP256(k.boxPub(), wire.TouchIDHalfInfo("ops-agent", key), half)
		if err != nil {
			t.Fatal(err)
		}
		h.TouchID, h.TouchIDKey = b64.EncodeToString(box), b64.EncodeToString(k.boxPub())
		*got = bytes.Clone(half)
	}
}

func TestTouchIDApprovesAKeyKeptWithPasskeysOnlyWithTheCopyLockedToItsChip(t *testing.T) {
	f := setup(t)
	k := f.createSplit("fleet")
	if status, _ := f.pageAct(f.key, f.token, wire.UIRequest{Action: "seal_key", ID: "fleet"}); status != 200 {
		t.Fatalf("hand over: %d", status)
	}
	touch := newTouchIDKey(t)
	f.allowTouchID(touch)

	// No copy yet: the phone approves this one, and Touch ID gets its copy at the change of
	// halves that follows.
	_, v, _ := f.unlock("fleet")
	if status, _ := f.touchIDChallenge(v.ID); status != 409 {
		t.Errorf("a key kept with passkeys and no Touch ID copy: %d, want 409", status)
	}
	if keyView(f, "fleet").TouchID {
		t.Error("the key says Touch ID can approve it before it has a copy")
	}
	f.call("DELETE", "/v1/requests/"+v.ID, nil, nil)
	id, _, _ := f.unlockAndGet(k, f.key, f.token)

	// A copy locked to a key other than the one a passkey allowed is not kept.
	stranger := newTouchIDKey(t)
	var half []byte
	if status := f.resplitWith(k, id, touchIDCopy(t, stranger, "fleet", &half)); status != 200 {
		t.Fatalf("halves with a stranger's copy: %d", status)
	}
	if len(f.core.st.Keys["fleet"].TouchIDCopy) != 0 {
		t.Fatal("kept a copy locked to a key no passkey allowed")
	}
	if status := f.resplitWith(k, id, touchIDCopy(t, touch, "fleet", &half)); status != 200 {
		t.Fatalf("halves with a Touch ID copy: %d", status)
	}
	if !keyView(f, "fleet").TouchID || !strings.Contains(readFile(t, filepath.Join(f.dir, "audit.log")), `"touch_id":"`+touch.code()+`"`) {
		t.Fatal("the Touch ID copy was not taken, or not logged")
	}
	f.call("DELETE", "/v1/requests/"+id, nil, nil)

	// Touch ID approves: the challenge names the copy's ephemeral key, and the approval
	// releases the copy, which opens only with the Mac's chip.
	_, v, _ = f.unlock("fleet")
	status, ch := f.touchIDChallenge(v.ID)
	if status != 200 || len(ch.Ephemeral) != sealbox.P256KeySize {
		t.Fatalf("challenge: %d %+v", status, ch)
	}
	if status := f.call("POST", "/v1/requests/"+v.ID+"/touchid", touch.sign(t, ch), nil); status != 200 {
		t.Fatalf("approve: %d", status)
	}
	got := f.releasedTo(v.ID, func(box []byte) ([]byte, error) { return touch.open("ops-agent", "fleet", box) })
	if !bytes.Equal(got, half) || !bytes.Equal(xor(got, k.half), k.password) {
		t.Fatal("the released copy does not make the password with the agent's half")
	}
	if _, err := stranger.open("ops-agent", "fleet", f.core.st.Grants[v.ID].Sealed); err == nil {
		t.Fatal("another chip opens the copy")
	}
	if !strings.Contains(readFile(t, filepath.Join(f.dir, "audit.log")), `"copy":"touch_id"`) {
		t.Error("the audit log does not say the Touch ID copy was released")
	}

	// New halves without a Touch ID copy (the agent no longer trusts the key) drop the old one.
	if status := f.resplit(k, v.ID, nil); status != 200 {
		t.Fatal("halves")
	}
	if len(f.core.st.Keys["fleet"].TouchIDCopy) != 0 {
		t.Fatal("an old Touch ID copy outlived the halves it was made from")
	}
}

func TestNewTouchIDKeysOrHalvesChangedSinceTheChallengeReleaseNoCopy(t *testing.T) {
	f := setup(t)
	k := f.createSplit("fleet")
	f.pageAct(f.key, f.token, wire.UIRequest{Action: "seal_key", ID: "fleet"})
	touch := newTouchIDKey(t)
	f.allowTouchID(touch)
	id, _, _ := f.unlockAndGet(k, f.key, f.token)
	var half []byte
	if status := f.resplitWith(k, id, touchIDCopy(t, touch, "fleet", &half)); status != 200 {
		t.Fatal("halves")
	}

	// The halves change between the challenge and the touch: the copy the chip exchanged
	// with is gone, so nothing is released.
	_, v, _ := f.unlock("fleet")
	_, ch := f.touchIDChallenge(v.ID)
	if status := f.resplitWith(k, id, touchIDCopy(t, touch, "fleet", &half)); status != 200 {
		t.Fatal("halves")
	}
	if status := f.call("POST", "/v1/requests/"+v.ID+"/touchid", touch.sign(t, ch), nil); status != 409 {
		t.Errorf("approval for a copy since replaced: %d, want 409", status)
	}

	// The Mac offers new Touch ID keys: every copy made for the old ones goes.
	if status := f.call("POST", "/v1/touchid", newTouchIDKey(t).offer(), nil); status != 200 {
		t.Fatal("offer")
	}
	if len(f.core.st.Keys["fleet"].TouchIDCopy) != 0 {
		t.Fatal("a copy for the replaced Touch ID keys is still kept")
	}
}

func keyView(f *fixture, name string) wire.KeyView {
	f.t.Helper()
	var list wire.KeyList
	f.call("GET", "/v1/keys", nil, &list)
	for _, v := range list.Keys {
		if v.Name == name {
			return v
		}
	}
	f.t.Fatalf("no key %s", name)
	return wire.KeyView{}
}

func (f *fixture) touchIDChallengeFor(id string, d time.Duration) (int, wire.TouchIDChallenge) {
	f.t.Helper()
	var ch wire.TouchIDChallenge
	status := f.call("POST", "/v1/requests/"+id+"/touchid/challenge", wire.TouchIDFor{Seconds: int64(d / time.Second)}, &ch)
	return status, ch
}

func TestTouchIDApprovesForAShorterTimeExactlyThatTimeAndNeverALongerOne(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	k := newTouchIDKey(t)
	f.allowTouchID(k)
	_, v, _ := f.unlock("fleet")
	r := f.core.st.Requests[v.ID]
	times := wire.ShorterTimes(r.Duration)
	if len(times) < 2 {
		t.Fatalf("the test request is for %s, with no shorter time", r.Duration)
	}
	short := times[len(times)-1]

	// Longer than asked, or a time that is not on offer, gets no challenge.
	for what, d := range map[string]time.Duration{
		"longer than asked":        r.Duration + time.Hour,
		"a time not on offer":      short + time.Minute,
		"less than 15 minutes":     5 * time.Minute,
		"less than nothing at all": -time.Hour,
	} {
		if status, _ := f.touchIDChallengeFor(v.ID, d); status != 400 {
			t.Errorf("a challenge %s: %d, want 400", what, status)
		}
	}

	// Each time has its own text, and a new challenge takes the one before back: a signature
	// over the asked time's text does not approve once a shorter time was asked for, nor the
	// other way round.
	_, full := f.touchIDChallenge(v.ID)
	_, shorter := f.touchIDChallengeFor(v.ID, short)
	if shorter.Intent != wire.ApproveIntent("approve", r.ID, requestHash(r), short, nil) || shorter.Intent == full.Intent {
		t.Fatalf("the shorter text is %q", shorter.Intent)
	}
	if status := f.call("POST", "/v1/requests/"+v.ID+"/touchid", k.sign(t, full), nil); status != 409 {
		t.Errorf("the asked time's signature after a shorter challenge: %d, want 409", status)
	}
	_, shorter = f.touchIDChallengeFor(v.ID, short)
	_, full = f.touchIDChallenge(v.ID)
	if status := f.call("POST", "/v1/requests/"+v.ID+"/touchid", k.sign(t, shorter), nil); status != 409 {
		t.Errorf("the shorter time's signature after a challenge for the asked time: %d, want 409", status)
	}
	// The text of one time under the nonce of another is no approval either.
	_, shorter = f.touchIDChallengeFor(v.ID, short)
	swapped := k.sign(t, wire.TouchIDChallenge{Intent: full.Intent, Nonce: shorter.Nonce})
	if status := f.call("POST", "/v1/requests/"+v.ID+"/touchid", swapped, nil); status != 409 {
		t.Errorf("the asked time's text under the shorter challenge's nonce: %d, want 409", status)
	}

	_, shorter = f.touchIDChallengeFor(v.ID, short)
	if status := f.call("POST", "/v1/requests/"+v.ID+"/touchid", k.sign(t, shorter), nil); status != 200 {
		t.Fatalf("approve for %s: %d", short, status)
	}
	g := f.core.st.Grants[v.ID]
	if g == nil || g.End.Sub(g.Start) != short || g.Proof == nil || g.Proof.Intent != shorter.Intent {
		t.Fatalf("the grant is %+v, want one for %s", g, short)
	}
}

func TestAnotherMacsTouchIDApprovesForAShorterTimeExactlyThatTimeAndNeverALongerOne(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	air := newTouchIDKey(t)
	f.allowMac(air)
	_, v, _ := f.unlock("fleet")
	r := f.core.st.Requests[v.ID]
	times := wire.ShorterTimes(r.Duration)
	short := times[len(times)-1]
	challenge := func(d time.Duration) (int, wire.TouchIDChallenge) {
		var ch wire.TouchIDChallenge
		status := f.asOther("POST", "/v1/approvals/"+v.ID+"/touchid/challenge", wire.TouchIDFor{Seconds: int64(d / time.Second)}, &ch)
		return status, ch
	}
	approve := func(ch wire.TouchIDChallenge) int {
		return f.asOther("POST", "/v1/approvals/"+v.ID+"/touchid", wire.MacApproval{Proof: *air.sign(t, ch)}, nil)
	}
	if status, _ := challenge(r.Duration + time.Hour); status != 400 {
		t.Errorf("a challenge for longer than asked: %d, want 400", status)
	}
	// The other Mac is told which shorter times this broker takes, so its window offers no
	// other: every one of them is taken here.
	var list wire.ApprovalList
	if status := f.asOther("GET", "/v1/approvals", nil, &list); status != 200 || !slices.Equal(list.Times, wire.ShorterSteps()) {
		t.Errorf("the list for the other Mac says the times %v (%d), want %v", list.Times, status, wire.ShorterSteps())
	}
	for _, d := range wire.TakenSteps(list.Times) {
		if d < r.Duration && !wire.MayApproveFor(r.Duration, d) {
			t.Errorf("a step the list names, %s, is not taken", d)
		}
	}
	_, full := f.macChallenge(v.ID)
	if _, shorter := challenge(short); shorter.Intent != wire.ApproveIntent("approve", r.ID, requestHash(r), short, nil) {
		t.Fatalf("the shorter text is %q", shorter.Intent)
	}
	if status := approve(full); status != 409 {
		t.Errorf("the asked time's signature after a shorter challenge: %d, want 409", status)
	}
	_, shorter := challenge(short)
	f.macChallenge(v.ID)
	if status := approve(shorter); status != 409 {
		t.Errorf("the shorter time's signature after a challenge for the asked time: %d, want 409", status)
	}
	_, shorter = challenge(short)
	if status := approve(shorter); status != 200 {
		t.Fatalf("approve for %s: %d", short, status)
	}
	if g := f.core.st.Grants[v.ID]; g == nil || g.End.Sub(g.Start) != short || g.Approver != "Touch ID on other" {
		t.Fatalf("the grant is %+v, want one for %s", g, short)
	}
}
