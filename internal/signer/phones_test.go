package signer

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/channel"
	"github.com/secondkey-sh/secondkey/internal/mailbox"
	"github.com/secondkey-sh/secondkey/internal/phone/softphone"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"

	"golang.org/x/crypto/ssh"
)

// carry is the front end and whatever else is between a phone and the signer: it hands the
// frame over and brings the answer back, and can read neither.
func (f *fixture) carry(frame []byte) ([]byte, error) {
	status, body := f.core.HandlePhone(context.Background(), frame)
	if status != 200 {
		return nil, fmt.Errorf("%d: %v", status, body)
	}
	return body.(wire.PhoneFrame).Frame, nil
}

// newPhone asks for a pairing code at the console and gives it to a software phone, which has
// not sent its keys yet.
func (f *fixture) newPhone(name string) (*softphone.Phone, *wire.PhonePairing) {
	f.t.Helper()
	code, err := f.core.PhonePair(name, "")
	if err != nil {
		f.t.Fatalf("pairing code: %v", err)
	}
	pair, err := softphone.ParseLink(code.Link())
	if err != nil {
		f.t.Fatalf("the pairing code does not read back: %v\n%s", err, code.Link())
	}
	p, err := softphone.New(pair)
	if err != nil {
		f.t.Fatal(err)
	}
	p.Send, p.Now = f.carry, func() time.Time { return f.clock }
	return p, pair
}

// pairPhone is a phone that scanned a pairing code. No passkey has allowed it yet.
func (f *fixture) pairPhone(name string) *softphone.Phone {
	f.t.Helper()
	p, pair := f.newPhone(name)
	if _, err := p.Enrol(pair.Token); err != nil {
		f.t.Fatalf("pair: %v", err)
	}
	return p
}

// allowPhone allows a paired phone's keys with ivan's passkey.
func (f *fixture) allowPhone(p *softphone.Phone) {
	f.t.Helper()
	if status := f.act(wire.UIRequest{Action: "allow_phone", ID: p.Name, Code: p.Code()}); status != 200 {
		f.t.Fatalf("allow: %d", status)
	}
}

// waiting is the one request a phone is told of.
func waiting(t *testing.T, p *softphone.Phone) *wire.PhoneWaiting {
	t.Helper()
	list, err := p.List("", 0)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list.Requests) != 1 {
		t.Fatalf("the phone is told of %d requests, want 1: %+v", len(list.Requests), list)
	}
	return &list.Requests[0]
}

func wantStatus(t *testing.T, what string, err error, want int) {
	t.Helper()
	if got := softphone.StatusOf(err); got != want {
		t.Errorf("%s: %d (%v), want %d", what, got, err, want)
	}
}

func TestFaceIDOnAPhoneApprovesOnlyOnceAPasskeyAllowedItsKeys(t *testing.T) {
	f := setup(t)
	secret := f.readyKey("fleet")
	p := f.pairPhone("iphone")
	_, v, priv := f.unlock("fleet")
	r := f.core.st.Requests[v.ID]

	// Paired, with a code that root compared at the Mac, it is still told nothing and approves
	// nothing.
	if st, err := p.Status(); err != nil || st.Allowed || st.FullCode != p.Code() {
		t.Fatalf("status before a passkey allowed it: %+v %v", st, err)
	}
	if list, err := p.List("", 0); err != nil || len(list.Requests) != 0 {
		t.Fatalf("a phone no passkey allowed is told of %+v (%v)", list, err)
	}
	facts := wire.PhoneRequestOf(requestFacts(r))
	_, err := p.Challenge(&facts, 0, false)
	wantStatus(t, "a challenge before a passkey allowed it", err, 403)

	f.allowPhone(p)
	proof := f.core.st.Phones["iphone"].Proof
	f.checkPasskeyProof(proof)
	if name, hash, err := wire.ParsePhoneIntent(proof.Intent); err != nil || name != "iphone" || !bytes.Equal(hash, wire.TouchIDHash(p.PublicKey(), p.BoxKey())) {
		t.Fatalf("the passkey signed %q (%v), which does not name the phone and both its keys", proof.Intent, err)
	}
	if st, _ := p.Status(); !st.Allowed {
		t.Fatal("the phone is not told a passkey allowed it")
	}

	// Now it is told of the request: the facts the hash covers, and they make that hash.
	w := waiting(t, p)
	if !w.Ready || w.Request.ID != v.ID || !bytes.Equal(wire.RequestHash(w.Request.Facts()), requestHash(r)) {
		t.Fatalf("the phone is shown %+v, which is not what the request's hash covers", w)
	}
	if !bytes.Equal(w.Request.Recipient, priv.PublicKey().Bytes()) {
		t.Fatal("the phone is not told the one-time key the half goes to")
	}
	if err := p.Approve(&w.Request, 0); err != nil {
		t.Fatalf("approve: %v", err)
	}
	g := f.core.st.Grants[v.ID]
	if g == nil || g.Approver != "Face ID on iphone" || g.Proof == nil || g.Proof.Local == nil || !bytes.Equal(g.Proof.Local.PublicKey, p.PublicKey()) {
		t.Fatalf("the grant is %+v", g)
	}
	if g.End.Sub(g.Start) != r.Duration {
		t.Errorf("approved for %s, asked %s", g.End.Sub(g.Start), r.Duration)
	}
	// The half goes to the request's one-time key and to nothing else.
	got := f.releasedTo(v.ID, func(box []byte) ([]byte, error) {
		return sealbox.Open(priv, wire.UnlockInfo(priv.PublicKey().Bytes(), "fleet"), box)
	})
	if !bytes.Equal(got, secret) {
		t.Fatal("the Mac that asked did not get the key's half")
	}
	log := readFile(t, filepath.Join(f.dir, "audit.log"))
	if !strings.Contains(log, `"phone":"iphone"`) || !strings.Contains(log, `"face_id":"`+p.Code()+`"`) || !strings.Contains(log, `"event":"phone_allowed"`) {
		t.Error("the audit log does not say which phone's Face ID approved, or that a passkey allowed it")
	}
	if list, _ := p.List("", 0); len(list.Requests) != 0 {
		t.Error("an approved request still waits for the phone")
	}
	_, err = p.Challenge(&w.Request, 0, false)
	wantStatus(t, "a challenge for a request already approved", err, 409)

	// Removed on the Passkeys page, it sees and approves nothing, and its calls are refused.
	_, v2, _ := f.unlock("fleet")
	if status := f.act(wire.UIRequest{Action: "remove_phone", ID: "iphone", Code: p.Code()}); status != 200 {
		t.Fatalf("remove: %d", status)
	}
	facts = wire.PhoneRequestOf(requestFacts(f.core.st.Requests[v2.ID]))
	_, err = p.Challenge(&facts, 0, false)
	wantStatus(t, "a challenge after removal", err, 401)
	_, err = p.List("", 0)
	wantStatus(t, "the list after removal", err, 401)
	if !f.logged("phone_removed") {
		t.Error("the removal is not in the audit log")
	}
}

func TestNoPhoneIsPairedWhereNoPasskeyIsEnrolled(t *testing.T) {
	f := setup(t)
	// A broker before its first passkey: nothing could ever allow the phone.
	f.core.mu.Lock()
	enrolled := f.core.st.Approvers
	f.core.st.Approvers = map[string][]*Passkey{"ivan": nil}
	f.core.mu.Unlock()
	if _, err := f.core.PhonePair("iphone", ""); err == nil || !strings.Contains(err.Error(), "Enrol a passkey first") {
		t.Fatalf("a pairing code with no passkey enrolled: %v", err)
	}
	if len(f.core.Phones()) != 0 {
		t.Error("the refused pairing left a phone behind")
	}
	f.core.mu.Lock()
	f.core.st.Approvers = enrolled
	f.core.mu.Unlock()
	if _, err := f.core.PhonePair("iphone", ""); err != nil {
		t.Fatalf("with a passkey enrolled: %v", err)
	}
}

func TestAPairingCodeWorksOnceForTenMinutesAndOnlyFromTheConsole(t *testing.T) {
	f := setup(t)
	p, pair := f.newPhone("iphone")

	// A guess at the token pairs nothing.
	_, err := p.Enrol(bytes.Repeat([]byte{7}, len(pair.Token)))
	wantStatus(t, "a guessed token", err, 403)
	// Nor does the code under another name.
	thief, _ := softphone.New(&wire.PhonePairing{Name: "other-phone", URL: pair.URL, Key: pair.Key})
	thief.Send, thief.Now = f.carry, p.Now
	_, err = thief.Enrol(pair.Token)
	wantStatus(t, "the token under another name", err, 403)

	if st, err := p.Enrol(pair.Token); err != nil || st.Allowed || st.FullCode != p.Code() {
		t.Fatalf("pair: %+v %v", st, err)
	}
	if !f.logged("phone_code_issued") || !f.logged("phone_added") {
		t.Error("the pairing is not in the audit log")
	}
	// Used once, the token is gone: another phone cannot take the name with it.
	second, _ := softphone.New(pair)
	second.Send, second.Now = f.carry, p.Now
	_, err = second.Enrol(pair.Token)
	wantStatus(t, "a token used a second time", err, 403)
	if _, err := f.core.PhonePair("iphone", ""); err == nil {
		t.Error("a second pairing code for a name that is paired")
	}

	// A code nobody scanned in ten minutes is no code.
	late, latePair := f.newPhone("ipad")
	f.clock = f.clock.Add(pairingTTL + time.Second)
	_, err = late.Enrol(latePair.Token)
	wantStatus(t, "a token older than ten minutes", err, 403)
	if len(f.core.st.Phones) != 1 {
		t.Fatalf("phones: %+v", f.core.st.Phones)
	}

	// No call of an agent or of the pages makes a pairing code.
	for _, op := range []string{"phone.pair", "pair_phone", "add_phone"} {
		if status := f.act(wire.UIRequest{Action: op, ID: "x"}); status == 200 {
			t.Errorf("the pages can %s", op)
		}
	}
	if status := f.call("POST", "/v1/phones", map[string]string{"name": "x"}, nil); status == 200 {
		t.Error("an agent can pair a phone")
	}
}

func TestACallThePhoneDidNotSignIsRefusedAndAFrameIsTakenOnce(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	f.unlock("fleet")

	// A frame sent twice is answered once: what carries it cannot replay it.
	frame, open, err := p.Frame("list", wire.PhoneListAsk{})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{200, 401} {
		answer, err := f.carry(frame)
		if err != nil {
			t.Fatal(err)
		}
		if reply, err := open(answer); err != nil || reply.Status != want {
			t.Fatalf("frame sent time %d: %+v %v, want %d", i+1, reply, err, want)
		}
	}

	// Another phone's device key cannot call as this one, even paired and allowed itself.
	q := f.pairPhone("ipad")
	f.allowPhone(q)
	q.Name = "iphone"
	_, err = q.List("", 0)
	wantStatus(t, "a call signed by another phone's device key", err, 401)
	q.Name = "ipad"

	// A phone whose clock is far off is told so, and nothing else.
	p.Now = func() time.Time { return f.clock.Add(5 * time.Minute) }
	_, err = p.List("", 0)
	wantStatus(t, "a call from five minutes ahead", err, 401)
	p.Now = func() time.Time { return f.clock }

	// A frame for another signer, or no frame at all, is not opened; the answer is in the
	// clear and says nothing.
	wrong, _ := sealbox.NewKey()
	p.SignerKey = wrong.PublicKey().Bytes()
	bad, _, _ := p.Frame("list", nil)
	for _, frame := range [][]byte{bad, []byte("hello"), nil, bytes.Repeat([]byte{1}, channel.MaxFrame+1)} {
		if status, _ := f.core.HandlePhone(context.Background(), frame); status != 400 {
			t.Errorf("a frame not sealed to this signer: %d, want 400", status)
		}
	}

	// An answer that does not open with the call's own one-time key is not the signer's.
	p.SignerKey = f.core.phoneBox.PublicKey().Bytes()
	p.Send = func(frame []byte) ([]byte, error) {
		other, _, _ := q.Frame("list", nil)
		return f.carry(other)
	}
	if _, err := p.List("", 0); err == nil || softphone.StatusOf(err) != 0 {
		t.Errorf("the phone took an answer to another call as its own: %v", err)
	}
}

func TestAFaceIDSignatureIsTriedOnceAndOnlyForTheRequestAndActionItNames(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	f.readyKey("crown")
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	_, v, _ := f.unlock("fleet")
	w := waiting(t, p)

	approve := func(d *wire.PhoneDecision) error { return p.Call("approve", d, nil) }
	decision := func(deny bool) *wire.PhoneDecision {
		t.Helper()
		ch, err := p.Challenge(&w.Request, 0, deny)
		if err != nil {
			t.Fatalf("challenge: %v", err)
		}
		d, err := p.Decision(&w.Request, ch)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}

	// Signed by a key no passkey allowed: refused, and the nonce is spent with it.
	stranger, _ := softphone.New(&wire.PhonePairing{Name: "iphone"})
	ch, err := p.Challenge(&w.Request, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	forged, _ := stranger.Decision(&w.Request, ch)
	wantStatus(t, "an approval by a key no passkey allowed", approve(forged), 403)
	good, _ := p.Decision(&w.Request, ch)
	wantStatus(t, "a nonce used a second time", approve(good), 409)

	// A signature to deny approves nothing, and one to approve denies nothing.
	wantStatus(t, "a denial sent as an approval", approve(decision(true)), 409)
	wantStatus(t, "an approval sent as a denial", p.Call("deny", decision(false), nil), 409)

	// A new prompt replaces the one before: the first signature decides nothing.
	first := decision(false)
	second := decision(false)
	wantStatus(t, "the signature of a prompt that was replaced", approve(first), 409)
	// And that try spent the second nonce too.
	wantStatus(t, "a nonce after a failed try", approve(second), 409)

	// A signature for one request does not approve another.
	_, v2, _ := f.unlock("crown")
	d := decision(false)
	d.ID = v2.ID
	wantStatus(t, "a signature for another request", approve(d), 409)

	// A prompt nobody answered in two minutes is over.
	late := decision(false)
	f.clock = f.clock.Add(2*time.Minute + time.Second)
	wantStatus(t, "a signature two minutes late", approve(late), 409)

	if g := f.core.st.Grants[v.ID]; g != nil {
		t.Fatalf("something approved the request: %+v", g)
	}
	if err := approve(decision(false)); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if f.core.st.Grants[v.ID] == nil || f.core.st.Grants[v2.ID] != nil {
		t.Fatal("the approval did not go to the request it names, and only to it")
	}
}

func TestAPhoneApprovesForTheTimeAskedOrAShorterOneNeverLonger(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	_, v, _ := f.unlock("fleet")
	w := waiting(t, p)
	asked := time.Duration(w.Request.Seconds) * time.Second

	for _, seconds := range []int64{w.Request.Seconds + 60, w.Request.Seconds * 2, -60, 7} {
		err := p.Call("challenge", wire.PhoneChallengeAsk{ID: v.ID, Seconds: seconds}, nil)
		wantStatus(t, fmt.Sprintf("a challenge for %d seconds of %d asked", seconds, w.Request.Seconds), err, 400)
	}
	times := wire.ShorterTimes(asked)
	if len(times) < 2 {
		t.Fatalf("no shorter time than %s to test with", asked)
	}
	shorter := times[len(times)-1]
	if err := p.Approve(&w.Request, int64(shorter/time.Second)); err != nil {
		t.Fatalf("approve for %s: %v", shorter, err)
	}
	g := f.core.st.Grants[v.ID]
	if g == nil || g.End.Sub(g.Start) != shorter {
		t.Fatalf("approved for %s, the grant is %+v", shorter, g)
	}
	in, err := wire.ParseIntent(g.Proof.Intent)
	if err != nil || in.Duration != shorter {
		t.Fatalf("the signed text is for %v (%v), want %s", in, err, shorter)
	}
}

func TestAPhoneApprovesForFewerServersOnlyOfThoseAskedAndTheUnlockIsForThoseOnly(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	_, v, _ := f.unlock("fleet")
	w := waiting(t, p)
	if !slices.Equal(w.Request.Hosts, []string{"vm1", "vm2"}) {
		t.Fatalf("the request is for %v, want vm1 and vm2", w.Request.Hosts)
	}
	asked := requestHash(f.core.st.Requests[v.ID])

	// Only servers the request names, and a denial is for the whole of it. The signer refuses
	// what the phone's own check would, for an app that did not make it.
	for what, ask := range map[string]wire.PhoneChallengeAsk{
		"a server that was not asked":          {ID: v.ID, Hosts: []string{"pve1"}},
		"one asked and one not":                {ID: v.ID, Hosts: []string{"vm1", "pve1"}},
		"a name that is no server":             {ID: v.ID, Hosts: []string{"vm1\nonly\nvm2"}},
		"a denial of some of its servers":      {ID: v.ID, Hosts: []string{"vm1"}, Deny: true},
		"fewer servers for a time not offered": {ID: v.ID, Hosts: []string{"vm1"}, Seconds: 7},
	} {
		wantStatus(t, "a challenge for "+what, p.Call("challenge", ask, nil), 400)
	}
	if _, err := p.ChallengeFor(&w.Request, 0, []string{"pve1"}, false); !errors.Is(err, softphone.ErrNotServersAsked) {
		t.Errorf("the phone asked to approve a server that was not asked: %v", err)
	}

	// All of them, named one by one, is all: the text has no "only" in it.
	var ch wire.TouchIDChallenge
	err := p.Call("challenge", wire.PhoneChallengeAsk{ID: v.ID, Hosts: []string{"vm2", "vm1", "vm2"}}, &ch)
	if err != nil || ch.Intent != wire.ApproveIntent("approve", v.ID, asked, f.core.st.Requests[v.ID].Duration, nil) {
		t.Fatalf("every server asked, named: %q %v", ch.Intent, err)
	}

	if err := p.ApproveFor(&w.Request, 0, []string{"vm2"}); err != nil {
		t.Fatalf("approve on vm2 only: %v", err)
	}
	g := f.core.st.Grants[v.ID]
	if g == nil || !slices.Equal(g.Hosts, []string{"vm2"}) || g.Approver != "Face ID on iphone" {
		t.Fatalf("the grant is %+v, want vm2 only", g)
	}
	// What the Mac that asked reads: the request as it made it, and vm2 only, in the signed text.
	in, err := wire.ParseIntent(g.Proof.Intent)
	if err != nil || !in.Only || !slices.Equal(in.Hosts, []string{"vm2"}) || !bytes.Equal(in.Hash, asked) {
		t.Fatalf("Face ID signed %q (%v)", g.Proof.Intent, err)
	}
	var logged []string
	for _, e := range f.events() {
		if e.Event == "approved" && e.Data["request"] == v.ID {
			logged = append(logged, fmt.Sprint(e.Data["hosts"]))
		}
	}
	if !slices.Equal(logged, []string{"[vm2]"}) {
		t.Errorf("the audit log says the approval was for %v, want [vm2]", logged)
	}
}

func TestAFaceIDSignatureForAllServersDoesNotCountForFewerAndTheReverse(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	_, v, _ := f.unlock("fleet")
	w := waiting(t, p)
	r := f.core.st.Requests[v.ID]
	all := wire.ApproveIntent("approve", v.ID, requestHash(r), r.Duration, nil)
	one := wire.ApproveIntent("approve", v.ID, requestHash(r), r.Duration, []string{"vm1"})

	// signedOver is Face ID's signature over text, under the nonce of a challenge for hosts.
	signedOver := func(hosts []string, text string) *wire.PhoneDecision {
		t.Helper()
		ch, err := p.ChallengeFor(&w.Request, 0, hosts, false)
		if err != nil {
			t.Fatalf("challenge for %v: %v", hosts, err)
		}
		proof, err := p.Sign(&wire.TouchIDChallenge{Nonce: ch.Nonce, Intent: text})
		if err != nil {
			t.Fatal(err)
		}
		return &wire.PhoneDecision{ID: v.ID, Proof: *proof}
	}
	approve := func(d *wire.PhoneDecision) error { return p.Call("approve", d, nil) }
	wantStatus(t, "a signature for all servers, asked for one", approve(signedOver([]string{"vm1"}, all)), 409)
	wantStatus(t, "a signature for one server, asked for all", approve(signedOver(nil, one)), 409)
	wantStatus(t, "a signature for one server, asked for the other", approve(signedOver([]string{"vm2"}, one)), 409)

	// A new prompt for other servers replaces the one before.
	first, err := p.ChallengeFor(&w.Request, 0, []string{"vm1"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.ChallengeFor(&w.Request, 0, nil, false); err != nil {
		t.Fatal(err)
	}
	d, _ := p.Decision(&w.Request, first)
	wantStatus(t, "the signature for one server after a prompt for all", approve(d), 409)
	if f.core.st.Grants[v.ID] != nil || !slices.Equal(r.Hosts, []string{"vm1", "vm2"}) {
		t.Fatalf("something approved the request, or changed its servers: %+v", r)
	}
}

func TestAPhoneDecidesOnlyWaitingUnlocksOfKeysAndAsksForNothing(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	p := f.pairPhone("iphone")
	f.allowPhone(p)

	// A request for a certificate is not shown, and Face ID decides nothing about it.
	_, cert := f.request("session", "root", "", "vm1")
	if list, _ := p.List("", 0); len(list.Requests) != 0 {
		t.Fatalf("a phone is told of a certificate request: %+v", list)
	}
	for _, deny := range []bool{false, true} {
		err := p.Call("challenge", wire.PhoneChallengeAsk{ID: cert.ID, Deny: deny}, nil)
		wantStatus(t, "a challenge for a certificate request", err, 404)
	}
	// A key nobody confirmed is not shown either.
	f.makeKey("crown", false)
	if status, _, _ := f.unlock("crown"); status == 200 {
		if list, _ := p.List("", 0); len(list.Requests) != 0 {
			t.Fatalf("a phone is told of an unlock of a key nobody confirmed: %+v", list)
		}
	}
	// There is no call that starts an unlock, confirms a key, allows a phone or reads anything
	// but the list, the keys and the Activity (phonekeys_test.go).
	for _, op := range []string{"request", "unlock", "confirm_key", "allow_phone", "pair", "grants", "approve_all", "act.begin", "hosts", "passkeys"} {
		wantStatus(t, "the call "+op, p.Call(op, map[string]string{"id": "fleet", "key": "fleet"}, nil), 404)
	}

	// It denies with Face ID, over the text a passkey signs to deny.
	_, v, _ := f.unlock("fleet")
	w := waiting(t, p)
	if err := p.Deny(&w.Request); err != nil {
		t.Fatalf("deny: %v", err)
	}
	if r := f.core.st.Requests[v.ID]; r.Status != StatusDenied || f.core.st.Grants[v.ID] != nil {
		t.Fatalf("the request is %+v", r)
	}
	var denied bool
	for _, e := range f.events() {
		if e.Event == "denied" && strings.Contains(fmt.Sprint(e.Data), "Face ID on iphone") {
			denied = true
		}
	}
	if !denied {
		t.Error("the audit log does not say Face ID on the phone denied it")
	}
}

func TestThePhoneSignsNothingButTheRequestItShows(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	_, v, _ := f.unlock("fleet")
	w := waiting(t, p)

	// A signer (or whoever sits where it sits) that shows one thing and asks for a signature
	// over another gets none: the phone writes the text itself and compares.
	for what, change := range map[string]func(*wire.PhoneRequest){
		"other servers":   func(r *wire.PhoneRequest) { r.Hosts = []string{"vm1"} },
		"another user":    func(r *wire.PhoneRequest) { r.User = "nobody" },
		"another reason":  func(r *wire.PhoneRequest) { r.Reason = "a kinder reason" },
		"another program": func(r *wire.PhoneRequest) { r.Program, r.Scope = "Terminal", "app" },
		"another Mac":     func(r *wire.PhoneRequest) { r.Agent = "other" },
		"another key":     func(r *wire.PhoneRequest) { r.Fingerprint = "SHA256:other" },
		"a longer time":   func(r *wire.PhoneRequest) { r.Seconds *= 2 },
		"another one-time key": func(r *wire.PhoneRequest) {
			k, _ := sealbox.NewKey()
			r.Recipient = k.PublicKey().Bytes()
		},
	} {
		shown := w.Request
		change(&shown)
		if _, err := p.Challenge(&shown, 0, false); err == nil || softphone.StatusOf(err) != 0 {
			t.Errorf("shown %s than the request has, the phone still took the text to sign: %v", what, err)
		}
	}
	if f.core.st.Grants[v.ID] != nil {
		t.Fatal("approved")
	}
}

// phoneCopy adds to a change of halves the copy the asking Mac's agent locks to a phone's box
// key, and keeps the half it holds in *got.
func phoneCopy(t *testing.T, box []byte, phone, key string, got *[]byte) func(*wire.KeyHalves, []byte) {
	return func(h *wire.KeyHalves, half []byte) {
		sealed, err := sealbox.SealP256(box, wire.TouchIDHalfInfo("ops-agent", key), half)
		if err != nil {
			t.Fatal(err)
		}
		h.Phones = map[string]string{phone: b64.EncodeToString(sealed)}
		h.PhoneKeys = map[string]string{phone: b64.EncodeToString(box)}
		*got = bytes.Clone(half)
	}
}

func TestAPhoneApprovesAKeyKeptWithPasskeysOnlyWithItsOwnCopyAndItsAnswerIsPassedOnUnopened(t *testing.T) {
	f := setup(t)
	k := f.createSplit("fleet")
	if status, _ := f.pageAct(f.key, f.token, wire.UIRequest{Action: "seal_key", ID: "fleet"}); status != 200 {
		t.Fatalf("hand over: %d", status)
	}
	p := f.pairPhone("iphone")
	f.allowPhone(p)

	// No copy yet: the request is shown as not ready, and a passkey approves this one.
	_, v, _ := f.unlock("fleet")
	if w := waiting(t, p); w.Ready || w.Why == "" {
		t.Fatalf("a key with no copy for the phone is shown as %+v", w)
	}
	err := p.Call("challenge", wire.PhoneChallengeAsk{ID: v.ID}, nil)
	wantStatus(t, "a challenge with no copy", err, 409)
	// It can still deny it: a denial opens nothing.
	if err := p.Call("challenge", wire.PhoneChallengeAsk{ID: v.ID, Deny: true}, nil); err != nil {
		t.Errorf("a denial of a request it has no copy for: %v", err)
	}
	f.call("DELETE", "/v1/requests/"+v.ID, nil, nil)
	id, _, _ := f.unlockAndGet(k, f.key, f.token)

	// A copy locked to a key other than the one a passkey allowed for the phone is not kept.
	stranger, _ := softphone.New(&wire.PhonePairing{Name: "iphone"})
	var half []byte
	if status := f.resplitWith(k, id, phoneCopy(t, stranger.BoxKey(), "iphone", "fleet", &half)); status != 200 {
		t.Fatalf("halves with a stranger's copy: %d", status)
	}
	if len(f.core.st.Keys["fleet"].PhoneCopies) != 0 {
		t.Fatal("kept a copy locked to a key no passkey allowed")
	}
	if status := f.resplitWith(k, id, phoneCopy(t, p.BoxKey(), "iphone", "fleet", &half)); status != 200 {
		t.Fatalf("halves with the phone's copy: %d", status)
	}
	if len(f.core.st.Keys["fleet"].PhoneCopies["iphone"]) == 0 || !strings.Contains(readFile(t, filepath.Join(f.dir, "audit.log")), `"phones":["iphone"]`) {
		t.Fatal("the phone's copy was not taken, or not logged")
	}
	if f.stateHas(half) {
		t.Fatal("the signer's state holds the half in the clear")
	}
	f.call("DELETE", "/v1/requests/"+id, nil, nil)

	// It approves: the challenge names the copy's one-time key, and the approval must bring
	// the chip's answer, which the signer passes on as it came.
	_, v, priv := f.unlock("fleet")
	w := waiting(t, p)
	if !w.Ready {
		t.Fatalf("the request is shown as %+v", w)
	}
	ch, err := p.Challenge(&w.Request, 0, false)
	if err != nil || len(ch.Ephemeral) != sealbox.P256KeySize {
		t.Fatalf("challenge: %+v %v", ch, err)
	}
	proof, _ := p.Sign(ch)
	wantStatus(t, "an approval without the chip's answer", p.Call("approve", wire.PhoneDecision{ID: v.ID, Proof: *proof}, nil), 400)
	if err := p.Approve(&w.Request, 0); err != nil {
		t.Fatalf("approve: %v", err)
	}
	// The Mac that asked gets the copy and the answer, and with its one-time key and nothing
	// from the signer makes the half.
	var got wire.RequestView
	f.call("GET", "/v1/requests/"+v.ID, nil, &got)
	if got.Grant == nil || got.Grant.AnswerKey == "" || got.Grant.Answer != "" || got.Grant.Approver != "Face ID on iphone" {
		t.Fatalf("the asking Mac is given %+v", got.Grant)
	}
	sealed, _ := b64.DecodeString(got.Grant.AnswerKey)
	key, err := sealbox.Open(priv, wire.AnswerKeyInfo("ops-agent", "fleet", v.ID), sealed)
	if err != nil {
		t.Fatalf("the answer does not open with the request's one-time key: %v", err)
	}
	box, _ := b64.DecodeString(got.Grant.Sealed)
	made, err := sealbox.OpenP256Key(key, wire.TouchIDHalfInfo("ops-agent", "fleet"), box)
	if err != nil || !bytes.Equal(made, half) || !bytes.Equal(xor(made, k.half), k.password) {
		t.Fatalf("the copy and the answer do not make the password with the agent's half: %v", err)
	}
	if !strings.Contains(readFile(t, filepath.Join(f.dir, "audit.log")), `"copy":"phone"`) {
		t.Error("the audit log does not say the phone's copy was released")
	}
	// Somebody with another one-time key, who took the answer on its way, opens nothing.
	other, _ := ecdh.X25519().GenerateKey(bytes.NewReader(bytes.Repeat([]byte{9}, 64)))
	if _, err := sealbox.Open(other, wire.AnswerKeyInfo("ops-agent", "fleet", v.ID), sealed); err == nil {
		t.Fatal("the answer opens with a key that is not the request's")
	}

	// A phone that is removed leaves no copy behind.
	if err := p.Remove(); err != nil {
		t.Fatalf("the app unpairs itself: %v", err)
	}
	if ek := f.core.st.Keys["fleet"]; len(ek.PhoneCopies) != 0 || len(ek.PhoneKeys) != 0 || len(f.core.st.Phones) != 0 {
		t.Fatal("a copy outlived the phone it was locked to")
	}
}

func TestTheBrokerSaysWhichKeysAPhoneCannotApproveYetUntilItHoldsItsCopy(t *testing.T) {
	f := setup(t)
	k := f.createSplit("fleet")
	fleet := func() wire.KeyView {
		var list wire.KeyList
		f.call("GET", "/v1/keys", nil, &list)
		for _, v := range list.Keys {
			if v.Name == "fleet" {
				return v
			}
		}
		t.Fatal("the broker lists no key fleet")
		return wire.KeyView{}
	}
	waits := func() []string { return f.core.Phones()[0].Waits }

	// Kept only with passkeys before any phone came. A phone no passkey allowed approves
	// nothing, so nothing waits for it either.
	if status, _ := f.pageAct(f.key, f.token, wire.UIRequest{Action: "seal_key", ID: "fleet"}); status != 200 {
		t.Fatalf("hand over: %d", status)
	}
	p := f.pairPhone("iphone")
	if w := waits(); len(w) != 0 {
		t.Fatalf("a phone no passkey allowed waits for %v", w)
	}
	// Allowed: it has no copy, and both the console and the Mac hear it.
	f.allowPhone(p)
	if w, v := waits(), fleet(); !slices.Equal(w, []string{"fleet"}) || len(v.Phones) != 0 {
		t.Fatalf("with no copy: waits for %v, the Mac is told %v", w, v.Phones)
	}
	// A key whose half the signer keeps waits for nobody: the phone only has to sign.
	f.createSplit("crown")
	if w := waits(); !slices.Equal(w, []string{"fleet"}) {
		t.Fatalf("with another key's half at the signer: waits for %v", w)
	}
	// One unlock later the agent has locked a copy to it, and it waits for nothing.
	id, _, _ := f.unlockAndGet(k, f.key, f.token)
	var half []byte
	if status := f.resplitWith(k, id, phoneCopy(t, p.BoxKey(), "iphone", "fleet", &half)); status != 200 {
		t.Fatalf("halves with the phone's copy: %d", status)
	}
	if w, v := waits(), fleet(); len(w) != 0 || !slices.Equal(v.Phones, []string{p.Code()[:14], p.Code()}) {
		t.Fatalf("with its copy: waits for %v, the Mac is told %v, want the code %s", w, v.Phones, p.Code())
	}
}

func TestAPhoneAPasskeyAllowedGetsItsCopyWhenAKeysHalfIsHandedToThePasskeys(t *testing.T) {
	f := setup(t)
	k := f.createSplit("fleet")
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	f.pairPhone("ipad") // paired, and no passkey allowed it

	// The signer hands its half to the passkeys. It still holds the half then, so the phone a
	// passkey allowed gets a copy in the same step, and the other phone none.
	if status, _ := f.pageAct(f.key, f.token, wire.UIRequest{Action: "seal_key", ID: "fleet"}); status != 200 {
		t.Fatalf("hand over: %d", status)
	}
	ek := f.core.st.Keys["fleet"]
	if len(ek.PhoneCopies["iphone"]) == 0 || !bytes.Equal(ek.PhoneKeys["iphone"], p.BoxKey()) || len(ek.PhoneCopies) != 1 {
		t.Fatalf("copies after the handover: for %d phones, want only the allowed one", len(ek.PhoneCopies))
	}
	if !strings.Contains(readFile(t, filepath.Join(f.dir, "audit.log")), `"phones":["iphone"]`) {
		t.Error("the audit log does not say the phone got a copy at the handover")
	}
	if f.stateHas(xor(k.password, k.half)) {
		t.Fatal("the signer's state holds the half in the clear after the handover")
	}
	if w := f.core.Phones(); len(w) != 2 || len(w[1].Waits) != 0 {
		t.Fatalf("the phone still waits for %+v", w)
	}

	// So Face ID approves the key's very first unlock after the handover, with no passkey in
	// between, and the Mac makes the password from the copy, the chip's answer and its half.
	_, v, priv := f.unlock("fleet")
	w := waiting(t, p)
	if !w.Ready {
		t.Fatalf("the request is shown as %+v", w)
	}
	if err := p.Approve(&w.Request, 0); err != nil {
		t.Fatalf("approve: %v", err)
	}
	var got wire.RequestView
	f.call("GET", "/v1/requests/"+v.ID, nil, &got)
	if got.Grant == nil || got.Grant.AnswerKey == "" || got.Grant.Answer != "" {
		t.Fatalf("the asking Mac is given %+v", got.Grant)
	}
	sealed, _ := b64.DecodeString(got.Grant.AnswerKey)
	key, err := sealbox.Open(priv, wire.AnswerKeyInfo("ops-agent", "fleet", v.ID), sealed)
	if err != nil {
		t.Fatalf("the answer does not open with the request's one-time key: %v", err)
	}
	box, _ := b64.DecodeString(got.Grant.Sealed)
	made, err := sealbox.OpenP256Key(key, wire.TouchIDHalfInfo("ops-agent", "fleet"), box)
	if err != nil || !bytes.Equal(xor(made, k.half), k.password) {
		t.Fatalf("the signer's copy and the phone's answer do not make the password with the agent's half: %v", err)
	}
}

func TestAKeyConfirmedForThePasskeysOrReplacedThereGivesAllowedPhonesTheirCopyAtOnce(t *testing.T) {
	f := setup(t)
	p := f.pairPhone("iphone")
	f.allowPhone(p)

	// Confirmed straight to the passkeys.
	f.makeSplit("fleet")
	if status, _ := f.pageAct(f.key, f.token, wire.UIRequest{Action: "confirm_key", ID: "fleet", Keep: "passkeys"}); status != 200 {
		t.Fatalf("confirm for the passkeys: %d", status)
	}
	if ek := f.core.st.Keys["fleet"]; len(ek.Secret) != 0 || len(ek.PhoneCopies["iphone"]) == 0 {
		t.Fatal("a key confirmed for the passkeys has no copy for the allowed phone")
	}
	// Confirmed for the signer: the phone only has to sign, and there is nothing to copy.
	f.createSplit("crown")
	if ek := f.core.st.Keys["crown"]; len(ek.Secret) == 0 || len(ek.PhoneCopies) != 0 {
		t.Fatal("a copy for a phone of a half the signer keeps")
	}
	// A key that replaces one kept with passkeys stays with them, and the phone has a copy of
	// the new half before anybody approved anything.
	before := bytes.Clone(f.core.st.Keys["fleet"].PhoneCopies["iphone"])
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := ssh.NewPublicKey(&priv.PublicKey)
	box, _ := b64.DecodeString(f.core.BoxPublic())
	half := bytes.Repeat([]byte{7}, 32)
	sealed, _ := sealbox.Seal(box, wire.EnrolInfo("ops-agent", "fleet"), half)
	if status := f.call("POST", "/v1/keys", wire.KeyCreate{
		Name: "fleet", PublicKey: string(ssh.MarshalAuthorizedKey(pub)), Sealed: b64.EncodeToString(sealed), Split: true, Rotate: true,
	}, nil); status != 200 {
		t.Fatalf("rotate: %d", status)
	}
	ek := f.core.st.Keys["fleet"]
	if len(ek.Secret) != 0 || len(ek.PhoneCopies["iphone"]) == 0 || bytes.Equal(ek.PhoneCopies["iphone"], before) {
		t.Fatal("the key that replaced it has no new copy for the phone")
	}
	if f.stateHas(half) {
		t.Fatal("the signer's state holds the new half in the clear")
	}
}

func TestAPhoneIsOnTheListAMacIsGivenOnlyWithThePasskeysSignatureForItsKeys(t *testing.T) {
	f := setup(t)
	p := f.pairPhone("iphone")
	if list, err := f.core.ApproverExport(""); err != nil || len(list.Phones) != 0 {
		t.Fatalf("a phone no passkey allowed is offered to a Mac: %+v %v", list.Phones, err)
	}
	if view := f.passkeysView(); len(view.Phones) != 1 || view.Phones[0].Allowed || view.Phones[0].Code != p.Code() {
		t.Fatalf("the Passkeys page shows %+v", view.Phones)
	}
	// The page cannot have a passkey allow other keys than the ones it shows the code of.
	if status := f.act(wire.UIRequest{Action: "allow_phone", ID: "iphone", Code: "0000-0000"}); status == 200 {
		t.Fatal("allowed keys under a code that is not theirs")
	}
	f.allowPhone(p)
	list, err := f.core.ApproverExport("")
	if err != nil || len(list.Phones) != 1 {
		t.Fatalf("export: %+v %v", list.Phones, err)
	}
	got := list.Phones[0]
	if got.Name != "iphone" || got.Code != p.Code() || !bytes.Equal(got.PublicKey, p.PublicKey()) || !bytes.Equal(got.BoxKey, p.BoxKey()) {
		t.Fatalf("the Mac is given %+v", got)
	}
	f.checkPasskeyProof(got.Proof)
	if got.Proof.Intent != wire.PhoneIntent("iphone", p.PublicKey(), p.BoxKey(), f.clock) {
		t.Fatalf("the passkey signed %q", got.Proof.Intent)
	}
	// A Mac's Touch ID keys and a phone's are never taken for each other.
	if _, _, err := wire.ParseTouchIDIntent(got.Proof.Intent); err == nil {
		t.Fatal("the text that allows a phone reads as one that allows a Mac's Touch ID")
	}
	if status := f.act(wire.UIRequest{Action: "allow_phone", ID: "iphone", Code: p.Code()}); status != 409 {
		t.Errorf("allowing a second time: %d, want 409", status)
	}
	if view := f.passkeysView(); !view.Phones[0].Allowed || view.Phones[0].AllowedBy != "ivan" {
		t.Fatalf("the Passkeys page shows %+v", view.Phones)
	}

	// The console can take a phone away; it cannot allow one.
	if err := f.core.PhoneRemove("iphone"); err != nil {
		t.Fatal(err)
	}
	if list, _ := f.core.ApproverExport(""); len(list.Phones) != 0 {
		t.Fatal("a removed phone is still offered to a Mac")
	}
	var refused *softphone.Refused
	if _, err := p.Status(); !errors.As(err, &refused) || refused.Status != 401 {
		t.Errorf("a removed phone's call: %v", err)
	}
}

func TestAPhoneIsToldOfARequestOnlyOnceAPasskeyAllowedItAndItsAppAsked(t *testing.T) {
	f := setup(t)
	f.enrol("ivan", true)
	address := strings.Repeat("ab", 32)
	p := f.pairPhone("iphone")

	// The app may say where it is reached before a passkey allowed the phone; nobody is told.
	if err := p.Push(address, wire.PushProduction); err != nil {
		t.Fatalf("push: %v", err)
	}
	if c := f.core.FrontendConfig(); len(c.Wake) != 0 || c.Relay != "" {
		t.Fatalf("a phone no passkey allowed is to be woken: %+v", c.Wake)
	}
	f.allowPhone(p)
	c := f.core.FrontendConfig()
	if len(c.Wake) != 1 || c.Wake[0] != (wire.PhoneWake{Name: "iphone", Address: address, Env: wire.PushProduction}) || c.Relay != wire.DefaultRelay {
		t.Fatalf("the front end is told to wake %+v through %q", c.Wake, c.Relay)
	}
	if _, st := f.core.notifyStatus(); len(st.(wire.NotifyStatus).Apps) != 1 || st.(wire.NotifyStatus).Apps[0] != "iphone" {
		t.Errorf("the Mac's app is not told that the phone's app takes notifications: %+v", st)
	}
	if l := f.core.Phones(); len(l) != 1 || !l[0].Notifies {
		t.Errorf("the console does not say the phone is told: %+v", l)
	}

	// The log says that it is told, and has no use for where.
	log := readFile(t, filepath.Join(f.dir, "audit.log"))
	if !f.logged("phone_notifications") || strings.Contains(log, address) {
		t.Error("the audit log does not say the phone is told of requests, or it holds the phone's address")
	}

	// Only what Apple gives is taken, for one of Apple's two services.
	for _, bad := range []wire.PhonePush{
		{Address: "abcd", Env: wire.PushProduction},
		{Address: strings.Repeat("AB", 32), Env: wire.PushProduction},
		{Address: strings.Repeat("ab", 32) + "/../x", Env: wire.PushProduction},
		{Address: strings.Repeat("ab", 101), Env: wire.PushProduction},
		{Address: address, Env: "staging"},
		{Address: address},
	} {
		if err := p.Push(bad.Address, bad.Env); softphone.StatusOf(err) != 400 {
			t.Errorf("address %q for %q was taken: %v", bad.Address, bad.Env, err)
		}
	}

	// The relay's word that Apple no longer knows an address forgets that address and no other.
	if err := f.core.PhonePushGone("iphone", strings.Repeat("cd", 32)); err != nil {
		t.Fatal(err)
	}
	if len(f.core.FrontendConfig().Wake) != 1 {
		t.Fatal("another address being gone stopped this phone's notifications")
	}
	if err := f.core.PhonePushGone("iphone", address); err != nil {
		t.Fatal(err)
	}
	if len(f.core.FrontendConfig().Wake) != 0 {
		t.Fatal("an address Apple no longer knows is still to be woken")
	}

	// The person turns notifications off in the app, and then removes the phone.
	if err := p.Push(address, wire.PushSandbox); err != nil {
		t.Fatal(err)
	}
	if c := f.core.FrontendConfig(); len(c.Wake) != 1 || c.Wake[0].Env != wire.PushSandbox {
		t.Fatalf("the phone said its address again and is not woken: %+v", c.Wake)
	}
	if err := p.Push("", ""); err != nil {
		t.Fatal(err)
	}
	if len(f.core.FrontendConfig().Wake) != 0 {
		t.Fatal("a phone that turned notifications off is still to be woken")
	}
	if err := p.Push(address, wire.PushProduction); err != nil {
		t.Fatal(err)
	}
	if err := f.core.PhoneRemove("iphone"); err != nil {
		t.Fatal(err)
	}
	if len(f.core.FrontendConfig().Wake) != 0 {
		t.Fatal("a removed phone is still to be woken")
	}
}

func TestNoPhoneIsWokenWhereThePolicyTurnsTheRelayOff(t *testing.T) {
	f := setup(t)
	f.enrol("ivan", true)
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	if err := p.Push(strings.Repeat("ab", 32), wire.PushProduction); err != nil {
		t.Fatal(err)
	}
	f.core.pol.Broker.Relay = ""
	if c := f.core.FrontendConfig(); len(c.Wake) != 0 || c.Relay != "" {
		t.Fatalf("the relay is off and the front end is told to wake %+v through %q", c.Wake, c.Relay)
	}
	if _, st := f.core.notifyStatus(); len(st.(wire.NotifyStatus).Apps) != 0 {
		t.Error("the Mac's app is told the phone's app takes notifications, with the relay off")
	}
}

// The front end listens at the relay only while there is a phone to listen for, or a pairing
// code out that one may scan, and never where the policy says no.
func TestTheSignerHasItsFrontEndListenAtTheRelayOnlyForAPhoneAndOnlyWhereThePolicyAllows(t *testing.T) {
	f := setup(t)
	f.enrol("ivan", true)
	if pass := f.core.MailboxPass(); !pass.Off || pass.Pass != "" || len(f.core.st.Mailbox) != 0 {
		t.Fatalf("with no phone and no pairing code: %+v", pass)
	}
	if _, st := f.core.notifyStatus(); st.(wire.NotifyStatus).Reach != "" {
		t.Error("the Mac's app is told of a way for a phone that is not there")
	}

	// A pairing code names the second way, and the front end is to listen from then on.
	p, pair := f.newPhone("iphone")
	pass := f.core.MailboxPass()
	if pass.Off || pass.Relay != wire.DefaultRelay || pair.Relay != wire.DefaultRelay || pair.Mailbox != pass.Mailbox {
		t.Fatalf("the pairing code says %q %q, the front end is told %+v", pair.Relay, pair.Mailbox, pass)
	}
	if err := mailbox.Check(pass.Mailbox, pass.Pass, f.clock); err != nil {
		t.Fatalf("the relay would refuse the pass: %v", err)
	}
	if err := mailbox.Check(pass.Mailbox, pass.Pass, f.clock.Add(mailbox.PassFor+time.Second)); err == nil {
		t.Error("a pass lets its holder connect for longer than a few minutes")
	}
	// A code nobody used, once it is too old, is nothing to listen for.
	f.clock = f.clock.Add(pairingTTL + time.Second)
	if pass := f.core.MailboxPass(); !pass.Off {
		t.Fatal("the front end listens for a pairing code that is over")
	}

	p, pair = f.newPhone("iphone")
	if _, err := p.Enrol(pair.Token); err != nil {
		t.Fatal(err)
	}
	st, err := p.Status()
	if err != nil || st.Relay != wire.DefaultRelay || st.Mailbox != pass.Mailbox || p.Mailbox != pass.Mailbox {
		t.Fatalf("the phone is told %+v, %v", st, err)
	}
	// The mailbox is the same one after a restart: its key is kept.
	if again := f.core.MailboxPass(); again.Mailbox != pass.Mailbox {
		t.Errorf("the mailbox changed from %s to %s", pass.Mailbox, again.Mailbox)
	}

	// What the Mac's app shows: connected only on the front end's fresh word.
	reach := func() string { _, st := f.core.notifyStatus(); return st.(wire.NotifyStatus).Reach }
	if reach() != wire.ReachDown {
		t.Errorf("reach is %q before the front end said it is connected", reach())
	}
	f.core.MailboxSeen(true)
	if reach() != wire.ReachUp {
		t.Errorf("reach is %q", reach())
	}
	f.clock = f.clock.Add(mailboxSeenFor + time.Second)
	if reach() != wire.ReachDown {
		t.Errorf("reach is %q long after the front end's last word", reach())
	}
	f.core.MailboxSeen(true)
	f.core.MailboxSeen(false)
	if reach() != wire.ReachDown {
		t.Errorf("reach is %q after the front end said the connection is gone", reach())
	}

	// The policy's switch, and the relay's: no pass, and the phone is told of no second way.
	f.core.pol.Broker.Mailbox = "off"
	if pass := f.core.MailboxPass(); !pass.Off || pass.Pass != "" {
		t.Fatalf("a pass where the policy turns the mailbox off: %+v", pass)
	}
	if st, err := p.Status(); err != nil || st.Relay != "" || st.Mailbox != "" || p.Mailbox != "" {
		t.Errorf("the phone is told %+v with the mailbox off, %v", st, err)
	}
	if reach() != wire.ReachOff {
		t.Errorf("reach is %q with the mailbox off", reach())
	}
	if _, err := f.core.PhonePair("ipad", ""); err != nil {
		t.Fatal(err)
	} else if code, _ := f.core.PhonePair("ipad2", ""); code.Relay != "" || code.Mailbox != "" || strings.Contains(code.Link(), "mailbox") {
		t.Errorf("a pairing code names a mailbox that is off: %s", code.Link())
	}
	f.core.pol.Broker.Mailbox, f.core.pol.Broker.Relay = "on", ""
	if pass := f.core.MailboxPass(); !pass.Off {
		t.Fatal("a pass where the policy turns the relay off")
	}
	f.core.pol.Broker.Relay = wire.DefaultRelay

	// The last phone gone, there is nobody to listen for.
	for _, name := range []string{"ipad", "ipad2", "iphone"} {
		if err := f.core.PhoneRemove(name); err != nil {
			t.Fatal(err)
		}
	}
	if pass := f.core.MailboxPass(); !pass.Off {
		t.Fatal("the front end listens with no phone paired")
	}
}

// A pairing code from before there were mailboxes, or one whose second way is malformed, still
// pairs: the phone then knows the Mac's own address only.
func TestAPairingCodesSecondWayIsTakenOnlyWholeAndWellFormed(t *testing.T) {
	f := setup(t)
	f.enrol("ivan", true)
	code, err := f.core.PhonePair("iphone", "")
	if err != nil {
		t.Fatal(err)
	}
	link := code.Link()
	if pair, err := softphone.ParseLink(link); err != nil || pair.Relay != code.Relay || pair.Mailbox != code.Mailbox || pair.Mailbox == "" {
		t.Fatalf("the code reads back as %+v, %v", pair, err)
	}
	plain := link[:strings.Index(link, "&relay=")]
	for _, tail := range []string{
		"",
		"&relay=" + url.QueryEscape(code.Relay),
		"&mailbox=" + code.Mailbox,
		"&relay=" + url.QueryEscape("http://relay.example.com") + "&mailbox=" + code.Mailbox,
		"&relay=" + url.QueryEscape(code.Relay+"/v1/elsewhere") + "&mailbox=" + code.Mailbox,
		"&relay=" + url.QueryEscape(code.Relay) + "&mailbox=" + url.QueryEscape("../../v1/wake"),
		"&relay=" + url.QueryEscape(code.Relay) + "&mailbox=" + strings.ToUpper(code.Mailbox),
	} {
		pair, err := softphone.ParseLink(plain + tail)
		if err != nil || pair.Relay != "" || pair.Mailbox != "" {
			t.Errorf("%q: read as %q %q, %v", tail, pair.Relay, pair.Mailbox, err)
		}
	}
}

func TestOfNewKeysAPhoneIsToldOnlyHowManyWaitAndOnlyOnceAPasskeyAllowedIt(t *testing.T) {
	f := setup(t)
	f.createSplit("fleet")
	p := f.pairPhone("iphone")
	before, err := p.List("", 0)
	if err != nil {
		t.Fatal(err)
	}
	f.makeSplit("crown") // made, and no approver has confirmed it

	// A phone no passkey allowed is told of nothing, a new key included.
	if l, err := p.List("", 0); err != nil || l.KeysWaiting != 0 {
		t.Fatalf("a phone that is not allowed is told %+v, %v", l, err)
	}
	f.allowPhone(p)
	l, err := p.List("", 0)
	if err != nil || l.KeysWaiting != 1 || len(l.Requests) != 0 {
		t.Fatalf("the list is %+v, %v; want one key waiting and no request", l, err)
	}
	// The count is part of what names the list, so a phone that waits for a change hears of it.
	if l.Have == before.Have {
		t.Fatal("the list has the same name with a key waiting as without")
	}
	// Nothing of the key itself: the phone confirms none.
	raw, _ := json.Marshal(l)
	if strings.Contains(string(raw), "crown") {
		t.Fatalf("the phone is sent the key's name: %s", raw)
	}

	if status := f.act(wire.UIRequest{Action: "confirm_key", ID: "crown"}); status != 200 {
		t.Fatalf("confirm: %d", status)
	}
	if l, err := p.List("", 0); err != nil || l.KeysWaiting != 0 {
		t.Fatalf("after the key was confirmed the list is %+v, %v", l, err)
	}
}

func TestOfCertificateRequestsAPhoneIsToldOnlyHowManyWaitAndOnlyOnceAPasskeyAllowedIt(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	p := f.pairPhone("iphone")
	before, err := p.List("", 0)
	if err != nil {
		t.Fatal(err)
	}
	status, cert := f.request("command", "root", "systemctl restart payments", "vm1")
	if status != 202 || cert.Status != "pending" {
		t.Fatalf("a certificate request: %d %+v", status, cert)
	}

	// A phone no passkey allowed is told of nothing.
	if l, err := p.List("", 0); err != nil || l.SiteRequests != 0 {
		t.Fatalf("a phone that is not allowed is told %+v, %v", l, err)
	}
	f.allowPhone(p)
	l, err := p.List("", 0)
	if err != nil || l.SiteRequests != 1 || len(l.Requests) != 0 {
		t.Fatalf("the list is %+v, %v; want one request for the site and none to answer", l, err)
	}
	if l.Have == before.Have {
		t.Fatal("the list has the same name with a certificate request waiting as without")
	}
	// Nothing of the request: not its id, user, server or command.
	raw, _ := json.Marshal(l)
	for _, word := range []string{cert.ID, "root", "vm1", "systemctl", "payments"} {
		if strings.Contains(string(raw), word) {
			t.Fatalf("the phone is sent %q: %s", word, raw)
		}
	}
	if n := f.core.Waiting(); n.SiteRequests != 1 || n.Unlocks != 0 {
		t.Fatalf("the front end is told %+v", n)
	}

	// The agent gives it up: nothing waits any more.
	if status := f.call("DELETE", "/v1/requests/"+cert.ID, nil, nil); status != 200 {
		t.Fatalf("cancel: %d", status)
	}
	if l, err := p.List("", 0); err != nil || l.SiteRequests != 0 {
		t.Fatalf("after the request was given up the list is %+v, %v", l, err)
	}
	if n := f.core.Waiting(); n.SiteRequests != 0 {
		t.Fatalf("after the request was given up the front end is told %+v", n)
	}
}

func TestOfLoginsWithoutAnUnlockAPhoneIsToldOnlyHowManyStandUntilOneIsDismissed(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	var keys wire.KeyList
	f.call("GET", "/v1/keys", nil, &keys)
	fp := ""
	for _, k := range keys.Keys {
		if k.Name == "fleet" {
			fp = k.Fingerprint
		}
	}
	report := func(at time.Time) {
		t.Helper()
		in := wire.HostLogins{Host: "vm1", Entries: []wire.HostLogin{{Time: at, User: "root", From: "10.0.5.6", Fingerprint: fp}}}
		if status := f.call("POST", "/v1/keys/fleet/logins", in, nil); status != 200 {
			t.Fatalf("report: %d", status)
		}
	}
	report(f.clock.Add(-time.Hour)) // the first reading of the log: nothing before it is judged
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	before, err := p.List("", 0)
	if err != nil || before.Findings != 0 {
		t.Fatalf("before any login the list is %+v, %v", before, err)
	}

	f.clock = f.clock.Add(10 * time.Minute)
	report(f.clock) // the key was used, and nothing unlocked it
	l, err := p.List("", 0)
	if err != nil || l.Findings != 1 || len(l.Requests) != 0 {
		t.Fatalf("the list is %+v, %v; want one login without an unlock", l, err)
	}
	if l.Have == before.Have {
		t.Fatal("the list has the same name with a login without an unlock as without")
	}
	raw, _ := json.Marshal(l)
	for _, word := range []string{"fleet", "vm1", "root", "10.0.5.6", fp} {
		if strings.Contains(string(raw), word) {
			t.Fatalf("the phone is sent %q: %s", word, raw)
		}
	}
	// Telling the front end once does not take it off the list: only a dismissal does.
	if a := f.core.Alerts(); len(a) != 1 {
		t.Fatalf("alerts: %d", len(a))
	}
	if l, _ := p.List("", 0); l.Findings != 1 {
		t.Fatalf("once announced, the list is %+v", l)
	}
	if status := f.act(wire.UIRequest{Action: "dismiss_finding", ID: f.home().Findings[0].ID}); status != 200 {
		t.Fatalf("dismiss: %d", status)
	}
	if l, err := p.List("", 0); err != nil || l.Findings != 0 {
		t.Fatalf("after the login was dismissed the list is %+v, %v", l, err)
	}
	if n := f.core.Waiting(); n.Findings != 0 {
		t.Fatalf("after the login was dismissed the front end is told %+v", n)
	}
}

func TestTheFrontEndIsToldHowManyOfEachSortWaitAsNumbers(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	f.makeKey("crown", false) // made, not confirmed
	_, unlock, _ := f.unlock("fleet")
	f.request("session", "root", "", "vm1")
	n := f.core.Waiting()
	if n.Unlocks != 1 || n.SiteRequests != 1 || n.KeysWaiting != 1 || n.Findings != 0 {
		t.Fatalf("the front end is told %+v", n)
	}
	if n.Of(wire.WakeRequest) != 1 || n.Of(wire.WakeSite) != 1 || n.Of(wire.WakeKey) != 1 || n.Of(wire.WakeFinding) != 0 {
		t.Fatalf("by kind: %+v", n)
	}
	f.approve(unlock.ID, "")
	if status := f.act(wire.UIRequest{Action: "confirm_key", ID: "crown"}); status != 200 {
		t.Fatalf("confirm: %d", status)
	}
	if n := f.core.Waiting(); n.Unlocks != 0 || n.KeysWaiting != 0 || n.SiteRequests != 1 {
		t.Fatalf("after the unlock was approved and the key confirmed, the front end is told %+v", n)
	}
}
