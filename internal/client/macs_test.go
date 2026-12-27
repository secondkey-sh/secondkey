package client

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/passkey/softkey"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// mac is another Mac's Touch ID keys as they stand on this Mac's list, allowed by phone.
func (k *touchKey) mac(name string, phone *softkey.Key) wire.TrustedMac {
	return wire.TrustedMac{Agent: name, PublicKey: k.pub, BoxKey: k.boxPub(), Code: k.code(), Proof: signed(phone, k.intent(name))}
}

func TestAnotherMacsTouchIDUnlocksOnlyFromTheListAndWhileAPasskeyOnTheListAllowsIt(t *testing.T) {
	u := newUnlock()
	air := newTouchKey(t)
	intent := wire.ApproveIntent("approve", u.asked.Request, wire.RequestHash(u.facts()), u.asked.Granted, nil)

	// Not on this Mac's list: whatever the broker says, it unlocks nothing here.
	_, err := u.check(air.sign(intent))
	wantRefused(t, "a Mac that is not on the list", err, wire.RefusedUnknown)

	u.list.Macs = []wire.TrustedMac{air.mac("air", u.phone)}
	got, err := u.check(air.sign(intent))
	if err != nil {
		t.Fatalf("an approval by Touch ID on a Mac on the list: %v", err)
	}
	if got.Approver != "Touch ID on air" || got.Code != air.code() || got.For != u.asked.Granted || got.Mac == nil {
		t.Errorf("approved as %+v", got)
	}
	// This Mac's own Touch ID beside it changes nothing.
	u.list.Local = newTouchKey(t).local()
	if _, err := u.check(air.sign(intent)); err != nil {
		t.Errorf("with a Touch ID key of this Mac's own as well: %v", err)
	}
	u.list.Local = nil

	_, err = u.check(newTouchKey(t).sign(intent))
	wantRefused(t, "another Mac's key", err, wire.RefusedUnknown)
	bad := air.sign(intent)
	bad.Local.Signature[len(bad.Local.Signature)-1] ^= 1
	_, err = u.check(bad)
	wantRefused(t, "a broken signature", err, wire.RefusedSignature)

	// As with this Mac's own Touch ID: a request as asked, nothing narrowed or started elsewhere.
	only := wire.ApproveIntent("approve", u.asked.Request, wire.RequestHash(u.facts()), u.asked.Granted, []string{"web1"})
	_, err = u.check(air.sign(only))
	wantRefused(t, "a narrowed approval", err, wire.RefusedOther)
	_, err = u.check(air.sign(wire.OpenKeyIntent(u.opened())))
	wantRefused(t, "an unlock started from the broker's side", err, wire.RefusedOther)
	other := *u.facts()
	other.Reason = "something else"
	_, err = u.check(air.sign(wire.ApproveIntent("approve", other.ID, wire.RequestHash(&other), other.Duration, nil)))
	wantRefused(t, "an approval of a request described otherwise", err, wire.RefusedOther)

	// The entry counts only while a passkey on the list allowed those very keys for that Mac.
	for what, m := range map[string]wire.TrustedMac{
		"allowed by a passkey that is not on the list": air.mac("air", softkey.New(testRP)),
		"allowed under another Mac's name":             {Agent: "air", PublicKey: air.pub, BoxKey: air.boxPub(), Proof: signed(u.phone, air.intent("mini"))},
		"with no signature of a passkey":               {Agent: "air", PublicKey: air.pub, BoxKey: air.boxPub()},
		"with another box key than was allowed":        {Agent: "air", PublicKey: air.pub, BoxKey: newTouchKey(t).boxPub(), Proof: signed(u.phone, air.intent("air"))},
	} {
		u.list.Macs = []wire.TrustedMac{m}
		_, err := u.check(air.sign(intent))
		wantRefused(t, what, err, wire.RefusedUnknown)
		if len(usableMacs(u.list)) != 0 {
			t.Errorf("%s: a copy of a half would be made for it", what)
		}
	}
}

func TestNewHalvesOfAKeyKeptWithPasskeysGetACopyForEachOtherMacOnTheList(t *testing.T) {
	c := &Client{Cfg: Config{Agent: "mac"}}
	signerBox, _ := sealbox.NewKey()
	phone := softkey.New(testRP)
	holder, _ := sealbox.NewKey()
	holders := map[string]string{"aaaa-bbbb-cccc": base64.StdEncoding.EncodeToString(holder.PublicKey().Bytes())}
	air := newTouchKey(t)
	half := randomBytes(32)
	macs := []wire.TrustedMac{air.mac("air", phone)}

	body, err := c.halvesBody(&wire.KeyView{Name: "fleet", Kept: "passkeys", Holders: holders}, signerBox.PublicKey().Bytes(), "g1", half, nil, macs, nil)
	if err != nil {
		t.Fatal(err)
	}
	box, _ := base64.StdEncoding.DecodeString(body.Macs["air"])
	if body.MacKeys["air"] != base64.StdEncoding.EncodeToString(air.boxPub()) || len(box) == 0 {
		t.Fatalf("no copy for the other Mac: %+v", body)
	}
	got, err := sealbox.OpenP256Shared(air.shared(t, box), air.boxPub(), wire.TouchIDHalfInfo("mac", "fleet"), box)
	if err != nil || !bytes.Equal(got, half) {
		t.Fatalf("the other Mac's chip does not open its copy: %v", err)
	}
	if _, err := sealbox.OpenP256Shared(newTouchKey(t).shared(t, box), air.boxPub(), wire.TouchIDHalfInfo("mac", "fleet"), box); err == nil {
		t.Error("another chip opens the copy")
	}
	// A half the signer keeps needs no copy.
	if body, _ := c.halvesBody(&wire.KeyView{Name: "fleet", Kept: "signer"}, signerBox.PublicKey().Bytes(), "g1", half, nil, macs, nil); len(body.Macs) != 0 {
		t.Error("a copy for another Mac of a half the signer keeps")
	}
}

func TestAnApprovalFromAnotherMacOpensItsCopyOnlyWithItsChipsAnswerLockedToThisRequest(t *testing.T) {
	a, _, fp := testAgent(t)
	phone := softkey.New(testRP)
	air := newTouchKey(t)
	list := trustFor(phone)
	list.Macs = []wire.TrustedMac{air.mac("air", phone)}
	if err := SaveTrust(a.c.Home, list); err != nil {
		t.Fatal(err)
	}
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
	copy, _ := sealbox.SealP256(air.boxPub(), wire.TouchIDHalfInfo("mac", "fleet"), randomBytes(32))
	view := func(answer []byte) *wire.RequestView {
		return &wire.RequestView{ID: p.id, Status: "approved", Grant: &wire.GrantView{
			ID: p.id, Key: "fleet", Left: 3600, Approver: "Touch ID on air", Sealed: base64.StdEncoding.EncodeToString(copy),
			Answer: base64.StdEncoding.EncodeToString(answer), Proof: air.sign(intent),
		}}
	}
	// The form of now: the key made of the chip's answer for this Mac's key.
	viewKey := func(answer []byte) *wire.RequestView {
		v := view(nil)
		v.Grant.AnswerKey = base64.StdEncoding.EncodeToString(answer)
		return v
	}
	seal := func(to []byte, info string, shared []byte) []byte {
		out, err := sealbox.Seal(to, info, shared)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	shared := air.shared(t, copy)
	info := wire.MacAnswerInfo("mac", "fleet", p.id)
	stranger, _ := sealbox.NewKey()
	for what, answer := range map[string][]byte{
		"no answer":                              nil,
		"an answer locked to another key":        seal(stranger.PublicKey().Bytes(), info, shared),
		"an answer made for another request":     seal(priv.PublicKey().Bytes(), wire.MacAnswerInfo("mac", "fleet", "ba9876543210"), shared),
		"an answer for another key's copy":       seal(priv.PublicKey().Bytes(), wire.MacAnswerInfo("mac", "other", p.id), shared),
		"the answer of another chip":             seal(priv.PublicKey().Bytes(), info, newTouchKey(t).shared(t, copy)),
		"an answer that is not a chip's at all":  seal(priv.PublicKey().Bytes(), info, []byte("short")),
		"an answer that is not sealed to anyone": shared,
	} {
		p = newPending()
		if err := a.accept(view(answer), p, []byte("wrapped")); err == nil || !strings.Contains(err.Error(), "was not made for this request") {
			t.Errorf("%s: %v", what, err)
		}
	}

	// With the answer of that Mac's chip, locked to this request's one-time key, the copy opens,
	// and the agent goes on to try the password on the chip (which, in this test, has no key).
	p = newPending()
	err := a.accept(view(seal(priv.PublicKey().Bytes(), info, shared)), p, []byte("wrapped"))
	if err == nil || !strings.Contains(err.Error(), "does not accept the password") {
		t.Fatalf("the copy did not open with the answer of an older Mac: %v", err)
	}

	// So it does with the key for this copy, which a Mac of now sends, and only in its own field
	// and for its own purpose: neither form is ever read as the other.
	eph, _ := sealbox.P256Ephemeral(copy)
	key, _ := sealbox.P256BoxKey(shared, eph, air.boxPub(), wire.TouchIDHalfInfo("mac", "fleet"))
	elsewhere, _ := sealbox.P256BoxKey(shared, eph, air.boxPub(), wire.TouchIDHalfInfo("mac", "other"))
	to, keyInfo := priv.PublicKey().Bytes(), wire.AnswerKeyInfo("mac", "fleet", p.id)
	p = newPending()
	if err := a.accept(viewKey(seal(to, keyInfo, key)), p, []byte("wrapped")); err == nil || !strings.Contains(err.Error(), "does not accept the password") {
		t.Fatalf("the copy did not open with the other Mac's key for it: %v", err)
	}
	for what, v := range map[string]*wire.RequestView{
		"the key in the old field":                view(seal(to, keyInfo, key)),
		"the key, sealed as the old form":         view(seal(to, info, key)),
		"the bare answer in the new field":        viewKey(seal(to, info, shared)),
		"the bare answer, sealed as the new form": viewKey(seal(to, keyInfo, shared)),
		"the key made for another SSH key's copy": viewKey(seal(to, keyInfo, elsewhere)),
		"the key, locked for another request":     viewKey(seal(to, wire.AnswerKeyInfo("mac", "fleet", "ba9876543210"), key)),
		"the key, locked to another one-time key": viewKey(seal(stranger.PublicKey().Bytes(), keyInfo, key)),
		"a key that is not one":                   viewKey(seal(to, keyInfo, []byte("short"))),
	} {
		p = newPending()
		if err := a.accept(v, p, []byte("wrapped")); err == nil || !strings.Contains(err.Error(), "was not made for this request") {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestTheApprovingMacSignsOnlyATextForTheRequestItShowsAndLocksItsAnswerToThatRequest(t *testing.T) {
	a, b, _ := testAgent(t) // this agent is the Mac that approves; the request is the Mac mini's
	k := newTouchKey(t)
	if err := saveTouchID(a.c.Home, k.state(nil)); err != nil {
		t.Fatal(err)
	}
	asTheApp(t, true)
	asker, _ := sealbox.NewKey()
	created := time.Now().Truncate(time.Second)
	req := wire.RequestView{
		ID: "0123456789ab", Status: "pending", Agent: "mini", Hosts: []string{"web1", "web2"}, User: "root", Mode: "key",
		Duration: "1h0m0s", Reason: "deploy", Created: created, Key: "fleet", Fingerprint: "SHA256:abc", Scope: "app", Program: "Terminal",
	}
	shown := wire.ApprovalView{Request: req, Recipient: asker.PublicKey().Bytes(), Ready: true}
	mine := shown
	mine.Request.ID, mine.Request.Agent = "aaaaaaaaaaaa", "mac"
	odd := shown
	odd.Request.ID, odd.Request.Agent = "bbbbbbbbbbbb", "not a name"
	later := shown
	later.Request.ID, later.Ready, later.Why = "cccccccccccc", false, "needs the phone once"
	a.setOthers(a.allLinks()[0], []wire.ApprovalView{shown, mine, odd, later})

	// The app hears of it through the call it keeps open, and sees which Mac it is from.
	w := a.watch(-1, 0)
	if len(w.Waiting) != 2 || w.Waiting[0].ID != req.ID || w.Waiting[0].Mac != "mini" || !w.Waiting[0].Ready || w.Waiting[1].Ready {
		t.Fatalf("the app is told of %+v", w.Waiting)
	}
	if rep := a.control(&AgentRequest{Op: "touchid.prompt", ID: later.Request.ID}, fromThisProcess(t, a)); rep.Prompt != nil || rep.Error != "needs the phone once" {
		t.Errorf("a request this Mac cannot approve yet: %+v", rep)
	}

	facts, _ := otherFacts(&shown)
	right := wire.ApproveIntent("approve", req.ID, wire.RequestHash(facts), time.Hour, nil)
	changed := *facts
	changed.Hosts = []string{"web1", "web2", "db1"}
	call := "POST /v1/approvals/" + req.ID + "/touchid/challenge"
	prompt := func() AgentReply {
		return a.control(&AgentRequest{Op: "touchid.prompt", ID: req.ID}, fromThisProcess(t, a))
	}
	for what, intent := range map[string]string{
		"a text for more servers than shown": wire.ApproveIntent("approve", req.ID, wire.RequestHash(&changed), time.Hour, nil),
		"a text for longer than shown":       wire.ApproveIntent("approve", req.ID, wire.RequestHash(facts), 8*time.Hour, nil),
		"a text that allows a Touch ID key":  k.intent("mini"),
	} {
		b.answers[call] = wire.TouchIDChallenge{Intent: intent, Nonce: randomBytes(32)}
		if rep := prompt(); rep.Prompt != nil || !strings.Contains(rep.Error, "something other than the request it showed") {
			t.Errorf("%s: %+v", what, rep)
		}
	}
	copy, _ := sealbox.SealP256(k.boxPub(), wire.TouchIDHalfInfo("mini", "fleet"), randomBytes(32))
	eph, _ := sealbox.P256Ephemeral(copy)
	b.answers[call] = wire.TouchIDChallenge{Intent: right, Nonce: randomBytes(32), Ephemeral: eph}
	rep := prompt()
	if rep.Prompt == nil || rep.Prompt.Mac != "mini" || rep.Prompt.Intent != right || string(rep.Prompt.Blob) != "wrapped" ||
		rep.Prompt.Reason != "deploy" || !strings.Contains(rep.Prompt.For, "mini") || len(rep.Prompt.Servers) != 2 {
		t.Fatalf("the prompt: %+v", rep)
	}

	// The signature goes to the broker with the chip's answer locked to the asking Mac's
	// one-time key: the broker cannot read it, the Mac that asked can.
	proof := k.sign(right)
	shared := k.shared(t, copy)
	rep = a.control(&AgentRequest{Op: "touchid.approve", ID: req.ID, Intent: proof.Intent, Nonce: proof.Nonce,
		Signature: proof.Local.Signature, Shared: shared}, fromThisProcess(t, a))
	if rep.Error != "" {
		t.Fatalf("approve: %+v", rep)
	}
	var sent wire.MacApproval
	if err := json.Unmarshal(b.waitFor(t, "POST /v1/approvals/"+req.ID+"/touchid"), &sent); err != nil {
		t.Fatal(err)
	}
	if sent.Proof.Local == nil || !bytes.Equal(sent.Proof.Local.PublicKey, k.pub) || bytes.Contains(sent.AnswerKey, shared) || len(sent.Answer) != 0 {
		t.Fatalf("sent %+v", sent)
	}
	got, err := sealbox.Open(asker, wire.AnswerKeyInfo("mini", "fleet", req.ID), sent.AnswerKey)
	if err != nil || bytes.Equal(got, shared) {
		t.Fatalf("the Mac that asked cannot open what came, or is sent the chip's bare answer: %v", err)
	}
	if _, err := sealbox.OpenP256Key(got, wire.TouchIDHalfInfo("mini", "fleet"), copy); err != nil {
		t.Fatalf("what came does not open this Mac's copy: %v", err)
	}
	// A signature that is not by this Mac's key is not passed on.
	forged := newTouchKey(t).sign(right)
	if rep := a.control(&AgentRequest{Op: "touchid.approve", ID: req.ID, Intent: forged.Intent, Nonce: forged.Nonce, Signature: forged.Local.Signature}, fromThisProcess(t, a)); rep.Error == "" {
		t.Error("passed on a signature by another key")
	}
	// Only the installed app may ask.
	asTheApp(t, false)
	if rep := prompt(); rep.Prompt != nil {
		t.Error("another program got the prompt")
	}
}

// otherAsked is a request of the Mac mini's that waits for this Mac's Touch ID, and the half of a
// prompt and an approval that a test needs.
func otherAsked(t *testing.T, change func(*wire.RequestView)) (a *KeyAgent, b *fakeBroker, k *touchKey, asker *ecdh.PrivateKey, req wire.RequestView, prompt func(ephemeral []byte) AgentReply, approve func(shared []byte) AgentReply) {
	t.Helper()
	a, b, _ = testAgent(t)
	k = newTouchKey(t)
	if err := saveTouchID(a.c.Home, k.state(nil)); err != nil {
		t.Fatal(err)
	}
	asTheApp(t, true)
	asker, _ = sealbox.NewKey()
	req = wire.RequestView{
		ID: "0123456789ab", Status: "pending", Agent: "mini", Hosts: []string{"web1"}, User: "root", Mode: "key",
		Duration: "1h0m0s", Created: time.Now().Truncate(time.Second), Key: "fleet", Fingerprint: "SHA256:abc", Scope: "app", Program: "Terminal",
	}
	if change != nil {
		change(&req)
	}
	shown := wire.ApprovalView{Request: req, Recipient: asker.PublicKey().Bytes(), Ready: true}
	a.setOthers(a.allLinks()[0], []wire.ApprovalView{shown})
	facts, _ := otherFacts(&shown)
	intent := wire.ApproveIntent("approve", req.ID, wire.RequestHash(facts), time.Hour, nil)
	prompt = func(ephemeral []byte) AgentReply {
		b.answers["POST /v1/approvals/"+req.ID+"/touchid/challenge"] = wire.TouchIDChallenge{Intent: intent, Nonce: randomBytes(32), Ephemeral: ephemeral}
		return a.control(&AgentRequest{Op: "touchid.prompt", ID: req.ID}, fromThisProcess(t, a))
	}
	approve = func(shared []byte) AgentReply {
		proof := k.sign(intent)
		return a.control(&AgentRequest{Op: "touchid.approve", ID: req.ID, Intent: proof.Intent, Nonce: proof.Nonce,
			Signature: proof.Local.Signature, Shared: shared}, fromThisProcess(t, a))
	}
	return
}

func TestWhatAnApprovingMacSendsOpensNoCopyOfAnotherKeyThanTheOneShown(t *testing.T) {
	// The broker shows a request for fleet with a one-time key of its own, and names the
	// ephemeral key of the copy it holds of crown.
	_, b, k, asker, req, prompt, approve := otherAsked(t, nil)
	crown, _ := sealbox.SealP256(k.boxPub(), wire.TouchIDHalfInfo("mini", "crown"), randomBytes(32))
	eph, _ := sealbox.P256Ephemeral(crown)
	if rep := prompt(eph); rep.Prompt == nil {
		t.Fatalf("prompt: %+v", rep)
	}
	shared := k.shared(t, crown)
	if rep := approve(shared); rep.Error != "" {
		t.Fatalf("approve: %+v", rep)
	}
	body := b.waitFor(t, "POST /v1/approvals/"+req.ID+"/touchid")
	var sent wire.MacApproval
	if err := json.Unmarshal(body, &sent); err != nil {
		t.Fatal(err)
	}
	if len(sent.Answer) != 0 {
		t.Fatal("the chip's bare answer left this Mac")
	}
	got, err := sealbox.Open(asker, wire.AnswerKeyInfo("mini", "fleet", req.ID), sent.AnswerKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, info := range []string{wire.TouchIDHalfInfo("mini", "crown"), wire.TouchIDHalfInfo("mini", "fleet")} {
		if _, err := sealbox.OpenP256Key(got, info, crown); err == nil {
			t.Fatal("a touch for fleet opened the copy of crown")
		}
		if _, err := sealbox.OpenP256Shared(got, k.boxPub(), info, crown); err == nil {
			t.Fatal("a touch for fleet gave the chip's answer for crown")
		}
	}
}

func TestAnApprovalForAMacOnAnOlderVersionSaysToUpdateItAndSendsNothingWeaker(t *testing.T) {
	_, b, k, _, req, prompt, approve := otherAsked(t, nil)
	copy, _ := sealbox.SealP256(k.boxPub(), wire.TouchIDHalfInfo("mini", "fleet"), randomBytes(32))
	eph, _ := sealbox.P256Ephemeral(copy)
	if rep := prompt(eph); rep.Prompt == nil {
		t.Fatalf("prompt: %+v", rep)
	}
	call := "POST /v1/approvals/" + req.ID + "/touchid"
	b.answers[call] = &APIError{Status: 400, Msg: `bad request body: json: unknown field "answer_key"`}
	rep := approve(k.shared(t, copy))
	if !strings.Contains(rep.Error, "Update SecondKey there") || !strings.Contains(rep.Error, "mini") {
		t.Fatalf("an older broker's refusal reads %q", rep.Error)
	}
	n := 0
	for _, c := range b.calls {
		if c == call {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("the approval was sent %d times, want once and nothing after it", n)
	}
}

func TestTheWindowSaysAnyProgramWhenAnotherMacsUnlockIsForAnyProgram(t *testing.T) {
	for what, c := range map[string]struct {
		scope, program string
		any            bool
		says           string
	}{
		"any program":                              {"any", "", true, "any program on the Mac mini"},
		"no scope, as from before scopes":          {"", "", true, "any program on the Mac mini"},
		"a program named that the hash leaves out": {"", "Terminal", true, "any program on the Mac mini"},
		"a program and what it starts":             {"session", "claude (process 7)", false, "claude (process 7) on the Mac mini"},
		"an app":                                   {"app", "Terminal", false, "the app Terminal on the Mac mini"},
	} {
		a, _, _, _, _, prompt, _ := otherAsked(t, func(r *wire.RequestView) { r.Scope, r.Program = c.scope, c.program })
		rep := prompt(nil)
		if rep.Prompt == nil || rep.Prompt.For != c.says || rep.Prompt.AnyProgram != c.any || (c.any && rep.Prompt.Program != "") {
			t.Errorf("%s: the window is told %+v", what, rep.Prompt)
		}
		// The row on that Mac's page in the app says the same.
		a.mu.Lock()
		rows := a.othersLocked()
		a.mu.Unlock()
		if len(rows) != 1 || rows[0].AnyProgram != c.any || (c.any && rows[0].Program != "") {
			t.Errorf("%s: the row says %+v", what, rows)
		}
	}
}

func TestAMacWithItsOwnBrokerApprovesAtAnotherThroughALinkUnderItsNameThere(t *testing.T) {
	a, own, _ := testAgent(t) // this Mac, with its own broker, where it is "mac"
	a.c.Cfg.Broker = strings.TrimRight(a.c.Cfg.Broker, "/")
	// The other broker, where this Mac is "air" and the Mac that asks is also called "mac".
	far := &fakeBroker{bodies: map[string][]byte{}, seen: make(chan string, 64), answers: map[string]any{}}
	srv := httptest.NewServer(far)
	t.Cleanup(srv.Close)
	a.c.Cfg.ApproveFor = []ApproveFor{{Broker: srv.URL + "/", Agent: "air"}, {Broker: a.c.Cfg.Broker, Agent: "again"}}
	if err := a.makeLinks(); err != nil {
		t.Fatal(err)
	}
	if len(a.links) != 2 || !a.links[1].remote || a.links[1].c.Cfg.Agent != "air" {
		t.Fatalf("links: %+v", a.links)
	}
	for _, bad := range []ApproveFor{{Broker: "mac-mini:9443", Agent: "air"}, {Broker: "https://x.example/path", Agent: "air"}, {Broker: srv.URL, Agent: "not a name"}} {
		a.c.Cfg.ApproveFor = []ApproveFor{bad}
		if err := a.makeLinks(); err == nil {
			t.Errorf("took %+v from config.toml", bad)
		}
	}
	a.c.Cfg.ApproveFor = []ApproveFor{{Broker: srv.URL, Agent: "air"}}
	if err := a.makeLinks(); err != nil {
		t.Fatal(err)
	}
	l := a.links[1]
	l.name = "mac-mini"

	// Its Touch ID keys are offered to the other broker too, and it learns when a passkey
	// there allowed them.
	k := newTouchKey(t)
	if err := saveTouchID(a.c.Home, k.state(nil)); err != nil {
		t.Fatal(err)
	}
	asTheApp(t, true)
	far.answers["GET /v1/touchid"] = wire.TouchIDView{PublicKey: newTouchKey(t).pub}
	a.syncLinks()
	var offer wire.TouchIDOffer
	if err := json.Unmarshal(far.waitFor(t, "POST /v1/touchid"), &offer); err != nil || !bytes.Equal(offer.PublicKey, k.pub) || !bytes.Equal(offer.BoxKey, k.boxPub()) {
		t.Fatalf("offered %+v (%v)", offer, err)
	}
	if st := a.touchIDStatus(); st == nil || len(st.Links) != 1 || st.Links[0].Allowed || st.Links[0].Name != "mac-mini" || st.Links[0].Agent != "air" {
		t.Fatalf("before a passkey allowed it: %+v", st)
	}
	// Whether the person is here is said to the other broker only once it could matter there.
	a.control(&AgentRequest{Op: "presence", Here: true}, fromThisProcess(t, a))
	own.waitFor(t, "POST /v1/presence")
	if far.asked("POST /v1/presence") {
		t.Error("the other broker was told the person is here before a passkey there allowed this Mac")
	}
	far.answers["GET /v1/touchid"] = wire.TouchIDView{PublicKey: k.pub, BoxKey: k.boxPub(), Allowed: true}
	a.syncLinks()
	if st := a.touchIDStatus(); !st.Links[0].Allowed {
		t.Fatalf("after a passkey allowed it: %+v", st)
	}
	a.control(&AgentRequest{Op: "presence", Here: true}, fromThisProcess(t, a))
	var told wire.Presence
	if err := json.Unmarshal(far.waitFor(t, "POST /v1/presence"), &told); err != nil || !told.Here {
		t.Fatalf("the other broker was told %+v (%v)", told, err)
	}

	// A request of the other broker's Mac, which is called "mac" there as this one is here.
	asker, _ := sealbox.NewKey()
	shown := wire.ApprovalView{Ready: true, Recipient: asker.PublicKey().Bytes(), Request: wire.RequestView{
		ID: "0123456789ab", Status: "pending", Agent: "mac", Hosts: []string{"web1"}, User: "root", Mode: "key",
		Duration: "30m0s", Created: time.Now().Truncate(time.Second), Key: "fleet", Fingerprint: "SHA256:abc",
	}}
	a.setOthers(l, []wire.ApprovalView{shown})
	if w := a.watch(-1, 0); len(w.Waiting) != 1 || w.Waiting[0].Mac != "mac-mini" {
		t.Fatalf("the app is told of %+v", w.Waiting)
	}
	facts, _ := otherFacts(&shown)
	right := wire.ApproveIntent("approve", shown.Request.ID, wire.RequestHash(facts), 30*time.Minute, nil)
	far.answers["POST /v1/approvals/0123456789ab/touchid/challenge"] = wire.TouchIDChallenge{Intent: right, Nonce: randomBytes(32)}
	rep := a.control(&AgentRequest{Op: "touchid.prompt", ID: shown.Request.ID}, fromThisProcess(t, a))
	if rep.Prompt == nil || rep.Prompt.Mac != "mac-mini" {
		t.Fatalf("the prompt: %+v", rep)
	}
	proof := k.sign(right)
	rep = a.control(&AgentRequest{Op: "touchid.approve", ID: shown.Request.ID, Intent: proof.Intent, Nonce: proof.Nonce, Signature: proof.Local.Signature}, fromThisProcess(t, a))
	if rep.Error != "" {
		t.Fatalf("approve: %+v", rep)
	}
	far.waitFor(t, "POST /v1/approvals/0123456789ab/touchid")
	// Nothing of it went to this Mac's own broker.
	if own.asked("POST /v1/approvals/0123456789ab/touchid") || own.asked("POST /v1/approvals/0123456789ab/touchid/challenge") {
		t.Error("the approval went to this Mac's own broker")
	}

	// Turning Touch ID off tells the other broker too.
	a.control(&AgentRequest{Op: "touchid.remove"}, fromThisProcess(t, a))
	far.waitFor(t, "DELETE /v1/touchid")
}

func TestTheOtherMacsKeysAreShownAsItsBrokerToldThemWithEveryNameCheckedAndNeverUnlockedPastTheirTime(t *testing.T) {
	a, _, _ := testAgent(t) // this Mac, with its own broker, where it is "mac"
	a.c.Cfg.Broker = strings.TrimRight(a.c.Cfg.Broker, "/")
	a.c.Cfg.ApproveFor = []ApproveFor{{Broker: "https://mac-mini.example.net:9443", Agent: "air"}}
	if err := a.makeLinks(); err != nil {
		t.Fatal(err)
	}
	l := a.links[1]
	macs := func() []AgentMac {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.macsLocked(false, "")
	}

	// Before its broker answers: the Mac is listed, with no key and not reached.
	if m := macs(); len(m) != 1 || m[0].Name != "mac-mini" || m[0].Agent != "air" || !m[0].Remote || m[0].Reached || m[0].Allowed || len(m[0].Keys) != 0 {
		t.Fatalf("before the other broker answered: %+v", m)
	}

	gen := a.watch(-1, 0).Gen
	good := wire.MacKey{Agent: "mini", Name: "fleet", Hosts: []string{"web1", "web2"}, Users: []string{"root"}, Ready: true, Online: true}
	open := wire.MacKey{Agent: "mini", Name: "github", Hosts: []string{"github"}, Users: []string{"git"}, Ready: true,
		Unlocked: true, Left: 600, By: "Touch ID on air", Programs: []string{"T3 Code"}, Limited: nil}
	bad := []wire.MacKey{
		{Agent: "mini", Name: "../etc", Hosts: []string{"web1"}},
		{Agent: "not a name", Name: "k1", Hosts: []string{"web1"}},
		{Agent: "mini", Name: "k2", Hosts: []string{"web 1"}},
		{Agent: "mini", Name: "k3", Hosts: []string{"web1"}, Users: []string{"ro ot"}},
		{Agent: "mini", Name: "k4", Hosts: []string{"web1"}, Unlocked: true, Left: 60, Programs: []string{"two\nlines"}},
		{Agent: "mini", Name: "k5", Hosts: []string{"web1"}, Unlocked: true, Left: 60, Limited: []string{"web9"}},
		{Agent: "air", Name: "k6", Hosts: []string{"web1"}}, // this Mac itself, as that broker knows it
	}
	a.setMacKeys(l, append([]wire.MacKey{good, open}, bad...), true)
	if a.watch(-1, 0).Gen == gen {
		t.Error("the app's watch did not hear that the other Mac's keys changed")
	}
	m := macs()
	if len(m) != 1 || !m[0].Reached || len(m[0].Keys) != 2 {
		t.Fatalf("the other Mac is shown as %+v", m)
	}
	fleet, github := m[0].Keys[0], m[0].Keys[1]
	if fleet.Name != "fleet" || fleet.Unlocked || len(fleet.Servers) != 2 || !fleet.Ready || !fleet.Online {
		t.Errorf("a locked key is shown as %+v", fleet)
	}
	if !github.Unlocked || github.Left <= 0 || github.Left > 600 || !github.ByHere || len(github.Programs) != 1 {
		t.Errorf("an unlocked key is shown as %+v", github)
	}

	// The same state told again changes nothing for the app; a lock does.
	gen = a.watch(-1, 0).Gen
	open.Left = 590
	a.setMacKeys(l, []wire.MacKey{good, open}, true)
	if a.watch(-1, 0).Gen != gen {
		t.Error("the seconds left alone woke the app's watch")
	}

	// Its time over by this Mac's own clock, the key is shown locked, though the broker has
	// not said so: it may be out of reach.
	a.mu.Lock()
	l.keysAt -= 601 * time.Second
	a.mu.Unlock()
	if k := macs()[0].Keys[1]; k.Unlocked || k.Left != 0 || len(k.Programs) != 0 {
		t.Errorf("a key past its time is shown as %+v", k)
	}

	// A broker that stops answering: the app is told so.
	a.setMacKeys(l, nil, false)
	if m := macs(); m[0].Reached || len(m[0].Keys) != 0 {
		t.Errorf("after the broker stopped answering: %+v", m)
	}
}

func TestTheApprovingMacOffersAShorterTimeOnlyOverTheBrokersTextForItAndPassesOnNoLongerOne(t *testing.T) {
	a, b, _ := testAgent(t) // this agent is the Mac that approves; the request is the Mac mini's
	k := newTouchKey(t)
	if err := saveTouchID(a.c.Home, k.state(nil)); err != nil {
		t.Fatal(err)
	}
	asTheApp(t, true)
	asker, _ := sealbox.NewKey()
	req := wire.RequestView{
		ID: "0123456789ab", Status: "pending", Agent: "mini", Hosts: []string{"web1"}, User: "root", Mode: "key",
		Duration: "1h0m0s", Reason: "deploy", Created: time.Now().Truncate(time.Second), Key: "fleet", Fingerprint: "SHA256:abc",
	}
	shown := wire.ApprovalView{Request: req, Recipient: asker.PublicKey().Bytes(), Ready: true}
	a.setOthers(a.allLinks()[0], []wire.ApprovalView{shown})
	facts, _ := otherFacts(&shown)
	half := wire.ApproveIntent("approve", req.ID, wire.RequestHash(facts), 30*time.Minute, nil)
	longer := wire.ApproveIntent("approve", req.ID, wire.RequestHash(facts), 2*time.Hour, nil)
	call := "POST /v1/approvals/" + req.ID + "/touchid/challenge"
	prompt := func(d string) AgentReply {
		return a.control(&AgentRequest{Op: "touchid.prompt", ID: req.ID, Duration: d}, fromThisProcess(t, a))
	}

	b.answers[call] = wire.TouchIDChallenge{Intent: half, Nonce: randomBytes(32)}
	rep := prompt("30m0s")
	if rep.Prompt == nil || rep.Prompt.Intent != half || rep.Prompt.Duration != "30m0s" || len(rep.Prompt.Times) != 3 {
		t.Fatalf("the prompt for 30 minutes: %+v", rep)
	}
	var sent wire.TouchIDFor
	if err := json.Unmarshal(b.waitFor(t, call), &sent); err != nil || sent.Seconds != 1800 {
		t.Errorf("the broker was asked for %+v (%v)", sent, err)
	}
	if rep := prompt("2h0m0s"); rep.Prompt != nil || !strings.Contains(rep.Error, "never longer") {
		t.Errorf("a prompt for longer than asked: %+v", rep)
	}
	b.answers[call] = wire.TouchIDChallenge{Intent: longer, Nonce: randomBytes(32)}
	if rep := prompt(""); rep.Prompt != nil {
		t.Errorf("a text for longer than shown: %+v", rep)
	}

	// A signature over a text for longer than the request is not passed on, even by this Mac's key.
	approve := func(intent string) AgentReply {
		proof := k.sign(intent)
		return a.control(&AgentRequest{Op: "touchid.approve", ID: req.ID, Intent: proof.Intent, Nonce: proof.Nonce, Signature: proof.Local.Signature}, fromThisProcess(t, a))
	}
	if rep := approve(longer); rep.Error == "" {
		t.Error("passed on a signature over a text for longer than asked")
	}
	if b.asked("POST /v1/approvals/" + req.ID + "/touchid") {
		t.Error("the broker was sent it")
	}
	if rep := approve(half); rep.Error != "" {
		t.Fatalf("approve for 30 minutes: %+v", rep)
	}
	a.mu.Lock()
	got := slices.Clone(a.approved)
	a.mu.Unlock()
	if len(got) == 0 || got[0].Seconds != 1800 {
		t.Errorf("this Mac lists what it approved as %+v", got)
	}
}

func TestTheApprovingMacOffersOnlyTheShorterTimesTheOtherMacsBrokerSaysItTakes(t *testing.T) {
	a, b, _ := testAgent(t)
	k := newTouchKey(t)
	if err := saveTouchID(a.c.Home, k.state(nil)); err != nil {
		t.Fatal(err)
	}
	asTheApp(t, true)
	asker, _ := sealbox.NewKey()
	req := wire.RequestView{
		ID: "0123456789ab", Status: "pending", Agent: "mini", Hosts: []string{"web1"}, User: "root", Mode: "key",
		Duration: "168h0m0s", Reason: "deploy", Created: time.Now().Truncate(time.Second), Key: "fleet", Fingerprint: "SHA256:abc",
	}
	shown := wire.ApprovalView{Request: req, Recipient: asker.PublicKey().Bytes(), Ready: true}
	l := a.allLinks()[0]
	a.setOthers(l, []wire.ApprovalView{shown})
	facts, _ := otherFacts(&shown)
	call := "POST /v1/approvals/" + req.ID + "/touchid/challenge"
	prompt := func(d string, signed time.Duration) AgentReply {
		b.answers[call] = wire.TouchIDChallenge{Intent: wire.ApproveIntent("approve", req.ID, wire.RequestHash(facts), signed, nil), Nonce: randomBytes(32)}
		return a.control(&AgentRequest{Op: "touchid.prompt", ID: req.ID, Duration: d}, fromThisProcess(t, a))
	}

	// A broker from before it said its steps would refuse half a day and a day: they are not
	// offered, and not asked for.
	rep := prompt("", 168*time.Hour)
	if rep.Prompt == nil || !slices.Equal(rep.Prompt.Times, []string{"168h0m0s", "8h0m0s", "4h0m0s", "2h0m0s"}) {
		t.Fatalf("the times for a Mac whose broker says none: %+v", rep)
	}
	b.waitFor(t, call)
	asked := func() (n int) {
		b.mu.Lock()
		defer b.mu.Unlock()
		for _, c := range b.calls {
			if c == call {
				n++
			}
		}
		return n
	}
	before := asked()
	if rep := prompt("24h0m0s", 24*time.Hour); rep.Prompt != nil || !strings.Contains(rep.Error, "shorter times offered") {
		t.Errorf("a prompt for a day, which that broker would refuse: %+v", rep)
	}
	if asked() != before {
		t.Error("the broker was asked for it")
	}

	// One that says them is offered what its own pages offer.
	a.setSteps(l, wire.ShorterSteps())
	rep = prompt("", 168*time.Hour)
	if rep.Prompt == nil || !slices.Equal(rep.Prompt.Times, []string{"168h0m0s", "24h0m0s", "12h0m0s", "8h0m0s"}) {
		t.Fatalf("the times for a Mac whose broker says its steps: %+v", rep)
	}
	if rep := prompt("24h0m0s", 24*time.Hour); rep.Prompt == nil || rep.Prompt.Duration != "24h0m0s" {
		t.Errorf("a prompt for a day: %+v", rep)
	}
	// A list too long to be one counts as none.
	a.setSteps(l, make([]int64, 33))
	if rep := prompt("", 168*time.Hour); rep.Prompt == nil || len(rep.Prompt.Times) != 4 || rep.Prompt.Times[1] != "8h0m0s" {
		t.Errorf("after a list of 33 steps: %+v", rep)
	}
}

func TestAnotherMacsNameIsShownBesideTheNameItWasPairedAsOnlyWhenItIsFitToShow(t *testing.T) {
	a, _, _ := testAgent(t)
	a.c.Cfg.Broker = strings.TrimRight(a.c.Cfg.Broker, "/")
	a.c.Cfg.ApproveFor = []ApproveFor{{Broker: "https://mac-mini.example.net:9443", Agent: "air"}}
	if err := a.makeLinks(); err != nil {
		t.Fatal(err)
	}
	l := a.links[1]
	macs := func() []AgentMac {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.macsLocked(false, "")
	}
	gen := a.watch(-1, 0).Gen
	a.setMacNames(l, map[string]string{
		"mini":      "Office Mac",
		"air":       "this Mac itself, as that broker knows it",
		"not agent": "Bad",
		"mini2":     "two\nlines",
	})
	if a.watch(-1, 0).Gen == gen {
		t.Error("the app's watch did not hear the new name")
	}
	if m := macs(); len(m) != 1 || m[0].Name != "mac-mini" || m[0].Display != "Office Mac" {
		t.Fatalf("the other Mac is shown as %+v", m)
	}
	// Two names from one broker: which is the Mac there is not known, so none is shown.
	a.setMacNames(l, map[string]string{"mini": "Office Mac", "mini3": "Studio"})
	if m := macs(); m[0].Display != "" {
		t.Errorf("with two names the Mac is shown as %q", m[0].Display)
	}
}
