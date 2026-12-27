package client

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/passkey/softkey"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// touchKey stands in for the Mac's Secure Enclave keys: one signs, the other opens copies.
type touchKey struct {
	priv *ecdsa.PrivateKey
	pub  []byte
	box  *ecdh.PrivateKey
}

func newTouchKey(t *testing.T) *touchKey {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	box, _ := ecdh.P256().GenerateKey(rand.Reader)
	return &touchKey{priv: priv, pub: pub, box: box}
}

func (k *touchKey) boxPub() []byte { return k.box.PublicKey().Bytes() }
func (k *touchKey) code() string   { return wire.TouchIDCode(k.pub, k.boxPub()) }
func (k *touchKey) intent(agent string) string {
	return wire.TouchIDIntent(agent, k.pub, k.boxPub(), time.Now())
}

// state is what the agent keeps of these keys, as allowed by proof.
func (k *touchKey) state(proof *wire.Proof) *touchIDState {
	return &touchIDState{PublicKey: k.pub, Blob: []byte("wrapped"), BoxKey: k.boxPub(), BoxBlob: []byte("wrapped box"), Proof: proof}
}

// shared is what the chip answers for a copy's ephemeral key.
func (k *touchKey) shared(t *testing.T, box []byte) []byte {
	t.Helper()
	eph, err := sealbox.P256Ephemeral(box)
	if err != nil {
		t.Fatal(err)
	}
	ephKey, _ := ecdh.P256().NewPublicKey(eph)
	out, _ := k.box.ECDH(ephKey)
	return out
}

func (k *touchKey) sign(intent string) *wire.Proof {
	nonce := randomBytes(32)
	digest := sha256.Sum256(wire.Challenge(nonce, intent))
	sig, _ := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	return &wire.Proof{Intent: intent, Nonce: nonce, Local: &wire.LocalAssertion{PublicKey: k.pub, Signature: sig}}
}

func (k *touchKey) local() *wire.TrustedLocal {
	return &wire.TrustedLocal{PublicKey: k.pub, BoxKey: k.boxPub(), Code: k.code()}
}

func TestTouchIDUnlocksOnlyWithTheKeyAPasskeyAllowed(t *testing.T) {
	u := newUnlock()
	k := newTouchKey(t)
	intent := wire.ApproveIntent("approve", u.asked.Request, wire.RequestHash(u.facts()), u.asked.Granted, nil)

	// The Mac has allowed no Touch ID key.
	_, err := u.check(k.sign(intent))
	wantRefused(t, "no Touch ID key allowed", err, wire.RefusedUnknown)

	u.list.Local = k.local()
	got, err := u.check(k.sign(intent))
	if err != nil {
		t.Fatalf("a Touch ID approval of this request: %v", err)
	}
	if got.Approver != TouchIDApprover || got.Code != k.code() || got.For != u.asked.Granted {
		t.Errorf("approved as %+v", got)
	}

	_, err = u.check(newTouchKey(t).sign(intent))
	wantRefused(t, "another Touch ID key", err, wire.RefusedUnknown)
	bad := k.sign(intent)
	bad.Local.Signature[len(bad.Local.Signature)-1] ^= 1
	_, err = u.check(bad)
	wantRefused(t, "a broken signature", err, wire.RefusedSignature)
	other := k.sign(intent)
	other.Intent = strings.Replace(other.Intent, "\n1800", "\n7200", 1)
	_, err = u.check(other)
	wantRefused(t, "a signature over other text", err, wire.RefusedSignature)

	// Touch ID approves a request as asked, nothing the broker made narrower or started itself.
	only := wire.ApproveIntent("approve", u.asked.Request, wire.RequestHash(u.facts()), u.asked.Granted, []string{"web1"})
	_, err = u.check(k.sign(only))
	wantRefused(t, "a narrowed approval", err, wire.RefusedOther)
	_, err = u.check(k.sign(wire.OpenKeyIntent(u.opened())))
	wantRefused(t, "an unlock started from the broker's side", err, wire.RefusedOther)
}

func TestTouchIDIsAllowedOnlyByAPasskeyOnTheListForThisAgentAndKey(t *testing.T) {
	phone := softkey.New(testRP)
	list := trustFor(phone)
	k := newTouchKey(t)
	intent := k.intent("mac")
	box := k.boxPub()

	if err := CheckTouchIDAllowed(list, "mac", k.pub, box, signed(phone, intent)); err != nil {
		t.Fatalf("a passkey on the list allowing this key: %v", err)
	}
	for what, err := range map[string]error{
		"a passkey not on the list": CheckTouchIDAllowed(list, "mac", k.pub, box, signed(softkey.New(testRP), intent)),
		"for another agent":         CheckTouchIDAllowed(list, "other", k.pub, box, signed(phone, intent)),
		"for another key":           CheckTouchIDAllowed(list, "mac", newTouchKey(t).pub, box, signed(phone, intent)),
		"for another box key":       CheckTouchIDAllowed(list, "mac", k.pub, newTouchKey(t).boxPub(), signed(phone, intent)),
		"by Touch ID itself":        CheckTouchIDAllowed(list, "mac", k.pub, box, k.sign(intent)),
		"an unlock's approval":      CheckTouchIDAllowed(list, "mac", k.pub, box, signed(phone, wire.OpenKeyIntent(newUnlock().opened()))),
		"with no list":              CheckTouchIDAllowed(nil, "mac", k.pub, box, signed(phone, intent)),
	} {
		if err == nil {
			t.Errorf("%s: allowed", what)
		}
	}
}

// fromThisProcess is a connection from the test itself, as the kernel would name it.
func fromThisProcess(t *testing.T, a *KeyAgent) *agentConn {
	t.Helper()
	p, err := readProc(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	return &agentConn{a: a, peer: p.pid, peerStart: p.start}
}

func asTheApp(t *testing.T, ok bool) {
	t.Helper()
	old := installedApp
	installedApp = func(int, peerToken) error {
		if ok {
			return nil
		}
		return errors.New("not the app")
	}
	t.Cleanup(func() { installedApp = old })
}

func TestOnlyTheInstalledAppCanSetUpOrUseTouchID(t *testing.T) {
	a, b, _ := testAgent(t)
	k := newTouchKey(t)
	asTheApp(t, false)
	for _, op := range []string{"touchid.offer", "touchid.remove", "touchid.prompt", "touchid.approve", "presence"} {
		rep := a.control(&AgentRequest{Op: op, PublicKey: k.pub, Blob: []byte("wrapped"), BoxKey: k.boxPub(), BoxBlob: []byte("wrapped"), ID: "0123456789ab"}, fromThisProcess(t, a))
		if !strings.Contains(rep.Error, "SecondKey app only") {
			t.Errorf("%s from another program: %+v", op, rep)
		}
	}
	if _, err := os.Stat(touchIDPath(a.c.Home)); err == nil {
		t.Error("another program left a Touch ID key")
	}

	asTheApp(t, true)
	rep := a.control(&AgentRequest{Op: "touchid.offer", PublicKey: k.pub, Blob: []byte("wrapped"), BoxKey: k.boxPub(), BoxBlob: []byte("wrapped")}, fromThisProcess(t, a))
	if rep.Error != "" || rep.TouchID == nil || rep.TouchID.State != "offered" || rep.TouchID.Code != k.code() {
		t.Fatalf("offer from the app: %+v", rep)
	}
	b.waitFor(t, "POST /v1/touchid")
	// Offered is not allowed: nothing approves with it.
	if list := a.trusted(); list != nil && list.Local != nil {
		t.Error("an offered key is on the list before any passkey allowed it")
	}
}

func TestTheAgentTakesTheBrokersWordOnTouchIDOnlyWithAPasskeySignatureItChecks(t *testing.T) {
	a, b, _ := testAgent(t)
	phone := softkey.New(testRP)
	if err := SaveTrust(a.c.Home, trustFor(phone)); err != nil {
		t.Fatal(err)
	}
	k := newTouchKey(t)
	if err := saveTouchID(a.c.Home, k.state(nil)); err != nil {
		t.Fatal(err)
	}
	intent := k.intent("mac")
	for what, proof := range map[string]*wire.Proof{
		"a stranger's passkey": signed(softkey.New(testRP), intent),
		"for another agent":    signed(phone, k.intent("other")),
		"no signature":         nil,
	} {
		b.answers["GET /v1/touchid"] = wire.TouchIDView{PublicKey: k.pub, BoxKey: k.boxPub(), Allowed: true, Proof: proof}
		a.syncTouchID()
		if list := a.trusted(); list.Local != nil {
			t.Errorf("%s: Touch ID is on the list", what)
		}
	}
	b.answers["GET /v1/touchid"] = wire.TouchIDView{PublicKey: k.pub, BoxKey: k.boxPub(), Allowed: true, Proof: signed(phone, intent)}
	a.syncTouchID()
	if list := a.trusted(); list.Local == nil || string(list.Local.PublicKey) != string(k.pub) {
		t.Fatal("a passkey on the list allowed the key, and it is not on the list")
	}
	if st := a.touchIDStatus(); st == nil || st.State != "allowed" {
		t.Errorf("status %+v", st)
	}

	// The passkey leaves the Mac's list: what it allowed goes with it.
	if err := SaveTrust(a.c.Home, trustFor(softkey.New(testRP))); err != nil {
		t.Fatal(err)
	}
	if list := a.trusted(); list.Local != nil {
		t.Error("Touch ID stays allowed after the passkey that allowed it left the list")
	}
}

func TestTheBrokerCannotGetTouchIDToSignAnythingButTheWaitingRequest(t *testing.T) {
	a, b, fp := testAgent(t)
	phone := softkey.New(testRP)
	if err := SaveTrust(a.c.Home, trustFor(phone)); err != nil {
		t.Fatal(err)
	}
	k := newTouchKey(t)
	if err := saveTouchID(a.c.Home, k.state(signed(phone, k.intent("mac")))); err != nil {
		t.Fatal(err)
	}
	priv, _ := sealbox.NewKey()
	p := &pendingUnlock{id: "0123456789ab", key: "fleet", priv: priv, done: make(chan struct{}), who: &anchor{}, asked: Asked{
		Agent: "mac", Key: "fleet", Recipient: priv.PublicKey().Bytes(), Request: "0123456789ab", Reason: "deploy",
		Servers: []string{"web1"}, User: "root", Granted: time.Hour, Created: time.Now(),
	}}
	a.pend[p.id] = p
	facts := askedFacts(&p.asked)
	facts.Fingerprint = fp
	right := wire.ApproveIntent("approve", p.id, wire.RequestHash(facts), time.Hour, nil)
	longer := wire.ApproveIntent("approve", p.id, wire.RequestHash(facts), 8*time.Hour, nil)
	call := "POST /v1/requests/" + p.id + "/touchid/challenge"

	b.answers[call] = wire.TouchIDChallenge{Intent: longer, Nonce: randomBytes(32)}
	if rep := a.touchIDChallenge(p.id, ""); rep.Prompt != nil || !strings.Contains(rep.Error, "something other than this request") {
		t.Errorf("a text for longer than asked: %+v", rep)
	}
	b.answers[call] = wire.TouchIDChallenge{Intent: right, Nonce: randomBytes(32), Ephemeral: randomBytes(65)}
	if rep := a.touchIDChallenge(p.id, ""); rep.Prompt != nil {
		t.Errorf("an ephemeral key that is no point on the curve: %+v", rep)
	}
	eph, _ := ecdh.P256().GenerateKey(rand.Reader)
	b.answers[call] = wire.TouchIDChallenge{Intent: right, Nonce: randomBytes(32), Ephemeral: eph.PublicKey().Bytes()}
	rep := a.touchIDChallenge(p.id, "")
	if rep.Prompt == nil || rep.Prompt.Intent != right || string(rep.Prompt.Blob) != "wrapped" || rep.Prompt.Reason != "deploy" ||
		string(rep.Prompt.BoxBlob) != "wrapped box" || len(rep.Prompt.Ephemeral) != 65 {
		t.Fatalf("the waiting request: %+v", rep)
	}

	// A request withdrawn on the Mac gets no prompt.
	p.withdrawn = true
	if rep := a.touchIDChallenge(p.id, ""); rep.Prompt != nil {
		t.Error("a prompt for a withdrawn request")
	}
}

func TestKeysFromBeforeTheBoxKeyAreDroppedForTouchIDToBeSetUpAgain(t *testing.T) {
	a, b, _ := testAgent(t)
	k := newTouchKey(t)
	old := []byte(`{"public_key":"` + base64.StdEncoding.EncodeToString(k.pub) + `","blob":"d3JhcHBlZA=="}`)
	if err := os.WriteFile(touchIDPath(a.c.Home), old, 0o600); err != nil {
		t.Fatal(err)
	}
	a.syncTouchID()
	b.waitFor(t, "DELETE /v1/touchid")
	if _, err := os.Stat(touchIDPath(a.c.Home)); err == nil {
		t.Error("the old keys are still kept")
	}
	if a.touchIDStatus() != nil {
		t.Error("the app is told Touch ID is on")
	}
}

func TestNewHalvesOfAKeyKeptWithPasskeysGetACopyOnlyTheMacsTouchIDOpens(t *testing.T) {
	c := &Client{Cfg: Config{Agent: "mac"}}
	k := newTouchKey(t)
	holder, _ := sealbox.NewKey()
	holders := map[string]string{"code": base64.StdEncoding.EncodeToString(holder.PublicKey().Bytes())}
	signerBox, _ := sealbox.NewKey()
	half := randomBytes(32)

	body, err := c.halvesBody(&wire.KeyView{Name: "fleet", Kept: "passkeys", Holders: holders}, signerBox.PublicKey().Bytes(), "g1", half, k.local(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if body.TouchIDKey != base64.StdEncoding.EncodeToString(k.boxPub()) {
		t.Error("the copy does not say which key it is locked to")
	}
	box, _ := base64.StdEncoding.DecodeString(body.TouchID)
	got, err := sealbox.OpenP256Shared(k.shared(t, box), k.boxPub(), wire.TouchIDHalfInfo("mac", "fleet"), box)
	if err != nil || !bytes.Equal(got, half) {
		t.Fatalf("the Mac's chip does not open the copy: %v", err)
	}
	other := newTouchKey(t)
	if _, err := sealbox.OpenP256Shared(other.shared(t, box), k.boxPub(), wire.TouchIDHalfInfo("mac", "fleet"), box); err == nil {
		t.Error("another chip opens the copy")
	}

	// No copy where the signer keeps the half, or where no passkey allowed Touch ID.
	if body, _ := c.halvesBody(&wire.KeyView{Name: "fleet", Kept: "signer"}, signerBox.PublicKey().Bytes(), "g1", half, k.local(), nil, nil); body.TouchID != "" {
		t.Error("a Touch ID copy of a half the signer keeps")
	}
	if body, _ := c.halvesBody(&wire.KeyView{Name: "fleet", Kept: "passkeys", Holders: holders}, signerBox.PublicKey().Bytes(), "g1", half, nil, nil, nil); body.TouchID != "" {
		t.Error("a Touch ID copy with no Touch ID allowed")
	}
}

func TestATouchIDApprovalOpensTheCopyOnlyWithTheChipsAnswerUnderTheTouch(t *testing.T) {
	a, b, fp := testAgent(t)
	phone := softkey.New(testRP)
	if err := SaveTrust(a.c.Home, trustFor(phone)); err != nil {
		t.Fatal(err)
	}
	k := newTouchKey(t)
	if err := saveTouchID(a.c.Home, k.state(signed(phone, k.intent("mac")))); err != nil {
		t.Fatal(err)
	}
	asTheApp(t, true)
	priv, _ := sealbox.NewKey()
	created := time.Now()
	newPending := func() *pendingUnlock {
		p := &pendingUnlock{id: "0123456789ab", key: "fleet", priv: priv, done: make(chan struct{}), who: &anchor{}, asked: Asked{
			Agent: "mac", Key: "fleet", Recipient: priv.PublicKey().Bytes(), Request: "0123456789ab",
			Servers: []string{"web1"}, User: "root", Granted: time.Hour, Created: created,
		}}
		a.mu.Lock()
		a.pend[p.id] = p
		a.mu.Unlock()
		return p
	}
	p := newPending()
	facts := askedFacts(&p.asked)
	facts.Fingerprint = fp
	intent := wire.ApproveIntent("approve", p.id, wire.RequestHash(facts), time.Hour, nil)
	copy, _ := sealbox.SealP256(k.boxPub(), wire.TouchIDHalfInfo("mac", "fleet"), randomBytes(32))
	proof := k.sign(intent)
	view := &wire.RequestView{ID: p.id, Status: "approved", Grant: &wire.GrantView{
		ID: p.id, Key: "fleet", Left: 3600, Approver: TouchIDApprover, Sealed: base64.StdEncoding.EncodeToString(copy), Proof: proof,
	}}

	// Without the chip's answer the copy stays shut.
	if err := a.accept(view, p, []byte("wrapped")); err == nil || !strings.Contains(err.Error(), "was not made for this request") {
		t.Fatalf("a Touch ID copy opened with no answer from the chip: %v", err)
	}

	// The app passes the chip's answer with the signature. The copy then opens, and the agent
	// goes on to try the password on the chip (which, in this test, has no key).
	p = newPending()
	rep := a.control(&AgentRequest{Op: "touchid.approve", ID: p.id, Intent: proof.Intent, Nonce: proof.Nonce,
		Signature: proof.Local.Signature, Shared: k.shared(t, copy)}, fromThisProcess(t, a))
	b.waitFor(t, "POST /v1/requests/"+p.id+"/touchid")
	if rep.Error != "" {
		t.Fatalf("approve: %+v", rep)
	}
	err := a.accept(view, p, []byte("wrapped"))
	if err == nil || !strings.Contains(err.Error(), "does not accept the password") {
		t.Fatalf("the copy did not open with the chip's answer: %v", err)
	}
	if p.touchShared != nil {
		t.Error("the chip's answer is kept after use")
	}
}

func TestOnlyTheAppSaysWhetherThePersonIsAtTheMacAndTheBrokerIsTold(t *testing.T) {
	a, b, _ := testAgent(t)
	asTheApp(t, true)
	if rep := a.control(&AgentRequest{Op: "presence", Here: true}, fromThisProcess(t, a)); rep.Error != "" {
		t.Fatalf("presence: %+v", rep)
	}
	var told wire.Presence
	if err := json.Unmarshal(b.waitFor(t, "POST /v1/presence"), &told); err != nil || !told.Here {
		t.Fatalf("the broker was told %+v (%v)", told, err)
	}
}

func TestTheCommandsAndTheAppAreToldWhetherTouchIDCanApproveAKey(t *testing.T) {
	for _, c := range []struct {
		on   bool
		key  wire.KeyView
		want string
	}{
		{false, wire.KeyView{Kept: "signer", TouchID: true}, ""},
		{true, wire.KeyView{Kept: "signer", TouchID: true}, "ready"},
		{true, wire.KeyView{Kept: "passkeys", TouchID: true}, "ready"},
		{true, wire.KeyView{Kept: "passkeys"}, "next"},
		{true, wire.KeyView{Kept: "signer"}, ""}, // a broker that does not say
	} {
		if got := touchIDFor(c.on, &c.key); got != c.want {
			t.Errorf("on %v, %+v: %q, want %q", c.on, c.key, got, c.want)
		}
	}
}

func TestTheAppHearsOfANewRequestAtOnceWithoutAskingTheBroker(t *testing.T) {
	a, b, _ := testAgent(t)
	first := a.watch(-1, time.Minute)
	if len(first.Waiting) != 0 {
		t.Fatalf("nothing waits yet: %+v", first)
	}
	got := make(chan AgentReply, 1)
	go func() { got <- a.watch(first.Gen, time.Minute) }()
	time.Sleep(50 * time.Millisecond)
	a.mu.Lock()
	a.pend["0123456789ab"] = &pendingUnlock{id: "0123456789ab", key: "fleet", done: make(chan struct{})}
	a.pendChangedLocked()
	a.mu.Unlock()
	select {
	case rep := <-got:
		if len(rep.Waiting) != 1 || rep.Waiting[0] != (AgentWaiting{ID: "0123456789ab", Key: "fleet"}) || rep.Gen == first.Gen {
			t.Fatalf("watch: %+v", rep)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the watch did not answer when a request started waiting")
	}
	if len(b.calls) != 0 {
		t.Errorf("the watch asked the broker: %v", b.calls)
	}
}

func TestTheTouchIDTestChecksASignatureThatIsNoApproval(t *testing.T) {
	a, b, _ := testAgent(t)
	if rep := a.touchIDTest(nil, nil); rep.Error == "" {
		t.Fatal("a test with Touch ID not allowed")
	}
	phone := softkey.New(testRP)
	if err := SaveTrust(a.c.Home, trustFor(phone)); err != nil {
		t.Fatal(err)
	}
	k := newTouchKey(t)
	if err := saveTouchID(a.c.Home, k.state(signed(phone, k.intent("mac")))); err != nil {
		t.Fatal(err)
	}
	rep := a.touchIDTest(nil, nil)
	if rep.Status != "prompt" || rep.Prompt == nil || len(rep.Prompt.Nonce) != 32 {
		t.Fatalf("the test's text: %+v", rep)
	}
	// What is signed is no intent: nothing that reads approvals can take it for one.
	if strings.HasPrefix(rep.Prompt.Intent, "secondkey-intent-v1") || rep.Prompt.Intent != wire.TouchIDTestIntent("mac") {
		t.Fatalf("intent %q", rep.Prompt.Intent)
	}
	sign := func(nonce []byte, intent string) []byte {
		digest := sha256.Sum256(wire.Challenge(nonce, intent))
		sig, _ := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
		return sig
	}
	if rep := a.touchIDTest(rep.Prompt.Nonce, sign(rep.Prompt.Nonce, rep.Prompt.Intent)); rep.Status != "ok" {
		t.Fatalf("a right signature: %+v", rep)
	}
	// Once only, and only for the text this agent handed out.
	if again := a.touchIDTest(rep.Prompt.Nonce, sign(rep.Prompt.Nonce, rep.Prompt.Intent)); again.Error == "" {
		t.Error("the same test passed twice")
	}
	rep = a.touchIDTest(nil, nil)
	other := newTouchKey(t)
	digest := sha256.Sum256(wire.Challenge(rep.Prompt.Nonce, rep.Prompt.Intent))
	bad, _ := ecdsa.SignASN1(rand.Reader, other.priv, digest[:])
	if rep := a.touchIDTest(rep.Prompt.Nonce, bad); rep.Error == "" {
		t.Error("another key's signature passed")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.calls {
		if strings.Contains(c, "touchid") {
			t.Errorf("the test went to the broker: %s", c)
		}
	}
}

func TestTouchIDUnlocksForAShorterTimeThanAskedButTheAgentRefusesALongerOneWhateverTheBrokerPassed(t *testing.T) {
	u := newUnlock() // a request for 30 minutes
	k := newTouchKey(t)
	air := newTouchKey(t)
	u.list.Local = k.local()
	u.list.Macs = []wire.TrustedMac{air.mac("air", u.phone)}
	hash := wire.RequestHash(u.facts())
	for who, key := range map[string]*touchKey{"this Mac's Touch ID": k, "another Mac's Touch ID": air} {
		got, err := u.check(key.sign(wire.ApproveIntent("approve", u.asked.Request, hash, 15*time.Minute, nil)))
		if err != nil || got.For != 15*time.Minute {
			t.Errorf("%s, for 15 minutes of 30: %+v %v", who, got, err)
		}
		_, err = u.check(key.sign(wire.ApproveIntent("approve", u.asked.Request, hash, time.Hour, nil)))
		wantRefused(t, who+", for longer than asked", err, wire.RefusedMore)
	}
}

func TestATouchIDPromptForAShorterTimeAsksTheBrokerForThatTimesTextAndChecksIt(t *testing.T) {
	a, b, fp := testAgent(t)
	phone := softkey.New(testRP)
	if err := SaveTrust(a.c.Home, trustFor(phone)); err != nil {
		t.Fatal(err)
	}
	k := newTouchKey(t)
	if err := saveTouchID(a.c.Home, k.state(signed(phone, k.intent("mac")))); err != nil {
		t.Fatal(err)
	}
	priv, _ := sealbox.NewKey()
	p := &pendingUnlock{id: "0123456789ab", key: "fleet", priv: priv, done: make(chan struct{}), who: &anchor{}, asked: Asked{
		Agent: "mac", Key: "fleet", Recipient: priv.PublicKey().Bytes(), Request: "0123456789ab", Reason: "deploy",
		Servers: []string{"web1"}, User: "root", Granted: time.Hour, Created: time.Now(),
	}}
	a.pend[p.id] = p
	facts := askedFacts(&p.asked)
	facts.Fingerprint = fp
	full := wire.ApproveIntent("approve", p.id, wire.RequestHash(facts), time.Hour, nil)
	half := wire.ApproveIntent("approve", p.id, wire.RequestHash(facts), 30*time.Minute, nil)
	call := "POST /v1/requests/" + p.id + "/touchid/challenge"

	// The time asked: no time is sent, and the app is told what it may offer.
	b.answers[call] = wire.TouchIDChallenge{Intent: full, Nonce: randomBytes(32)}
	rep := a.touchIDChallenge(p.id, "")
	if rep.Prompt == nil || rep.Prompt.Duration != "1h0m0s" || strings.Join(rep.Prompt.Times, " ") != "1h0m0s 30m0s 15m0s" {
		t.Fatalf("the prompt for the time asked: %+v", rep)
	}
	if body := b.waitFor(t, call); len(body) != 0 {
		t.Errorf("a challenge for the time asked sent %s", body)
	}

	// A shorter time: the broker is asked for it, and its text must be for exactly that time.
	b.answers[call] = wire.TouchIDChallenge{Intent: half, Nonce: randomBytes(32)}
	rep = a.touchIDChallenge(p.id, "30m0s")
	if rep.Prompt == nil || rep.Prompt.Intent != half || rep.Prompt.Duration != "30m0s" {
		t.Fatalf("the prompt for 30 minutes: %+v", rep)
	}
	var sent wire.TouchIDFor
	if err := json.Unmarshal(b.waitFor(t, call), &sent); err != nil || sent.Seconds != 1800 {
		t.Errorf("the broker was asked for %+v (%v)", sent, err)
	}
	for what, intent := range map[string]string{
		"the text for the time asked":  full,
		"a text for another time":      wire.ApproveIntent("approve", p.id, wire.RequestHash(facts), 15*time.Minute, nil),
		"a text for longer than asked": wire.ApproveIntent("approve", p.id, wire.RequestHash(facts), 2*time.Hour, nil),
	} {
		b.answers[call] = wire.TouchIDChallenge{Intent: intent, Nonce: randomBytes(32)}
		if rep := a.touchIDChallenge(p.id, "30m0s"); rep.Prompt != nil || rep.Error == "" {
			t.Errorf("%s, for a prompt of 30 minutes: %+v", what, rep)
		}
	}

	// A longer time, or one not on offer, is not even asked for.
	b.answers[call] = wire.TouchIDChallenge{Intent: wire.ApproveIntent("approve", p.id, wire.RequestHash(facts), 2*time.Hour, nil), Nonce: randomBytes(32)}
	for _, want := range []string{"2h", "45m", "1m", "-30m", "soon"} {
		if rep := a.touchIDChallenge(p.id, want); rep.Prompt != nil || !strings.Contains(rep.Error, "never longer") {
			t.Errorf("a prompt for %s: %+v", want, rep)
		}
	}
}
