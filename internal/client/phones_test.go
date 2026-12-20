package client

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/passkey/softkey"
	"github.com/secondkey-sh/secondkey/internal/phone/softphone"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

func newPhone(t *testing.T, name string) *softphone.Phone {
	t.Helper()
	p, err := softphone.New(&wire.PhonePairing{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// onList is a phone as it stands on this Mac's list, its keys allowed by passkey.
func onList(p *softphone.Phone, passkey *softkey.Key) wire.TrustedPhone {
	return p.Trusted(signed(passkey, wire.PhoneIntent(p.Name, p.PublicKey(), p.BoxKey(), time.Now())))
}

// faceID is the phone's signature over a text, as the signer hands it on.
func faceID(t *testing.T, p *softphone.Phone, intent string) *wire.Proof {
	t.Helper()
	proof, err := p.Sign(&wire.TouchIDChallenge{Nonce: randomBytes(32), Intent: intent})
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func TestFaceIDOnAPhoneUnlocksOnlyFromTheListAndWhileAPasskeyOnTheListAllowsIt(t *testing.T) {
	u := newUnlock()
	p := newPhone(t, "iphone")
	intent := wire.ApproveIntent("approve", u.asked.Request, wire.RequestHash(u.facts()), u.asked.Granted, nil)

	// Not on this Mac's list: whatever the broker says, it unlocks nothing here.
	_, err := u.check(faceID(t, p, intent))
	wantRefused(t, "a phone that is not on the list", err, wire.RefusedUnknown)
	var said *Refusal
	if errors.As(err, &said); said == nil || !strings.Contains(refusedText("/x", said), "Face ID on an iPhone") || !strings.Contains(refusedText("/x", said), "trust add") {
		t.Errorf("the person is not told it may be an iPhone this Mac does not accept, and what to run: %v", err)
	}

	u.list.Phones = []wire.TrustedPhone{onList(p, u.phone)}
	got, err := u.check(faceID(t, p, intent))
	if err != nil {
		t.Fatalf("an approval by Face ID on a phone on the list: %v", err)
	}
	if got.Approver != "Face ID on iphone" || got.Code != p.Code() || got.For != u.asked.Granted || got.Phone == nil || got.Mac != nil {
		t.Errorf("approved as %+v", got)
	}
	// For a shorter time than asked it unlocks for that time; never for a longer one.
	shorter := wire.ApproveIntent("approve", u.asked.Request, wire.RequestHash(u.facts()), 5*time.Minute, nil)
	if got, err := u.check(faceID(t, p, shorter)); err != nil || got.For != 5*time.Minute {
		t.Errorf("an approval for a shorter time: %+v %v", got, err)
	}
	longer := wire.ApproveIntent("approve", u.asked.Request, wire.RequestHash(u.facts()), u.asked.Granted+time.Minute, nil)
	_, err = u.check(faceID(t, p, longer))
	wantRefused(t, "an approval for longer than was asked", err, wire.RefusedMore)

	_, err = u.check(faceID(t, newPhone(t, "iphone"), intent))
	wantRefused(t, "another phone's key", err, wire.RefusedUnknown)
	bad := faceID(t, p, intent)
	bad.Local.Signature[len(bad.Local.Signature)-1] ^= 1
	_, err = u.check(bad)
	wantRefused(t, "a broken signature", err, wire.RefusedSignature)
	moved := faceID(t, p, intent)
	moved.Nonce = randomBytes(32)
	_, err = u.check(moved)
	wantRefused(t, "a signature under another nonce", err, wire.RefusedSignature)

	// What a passkey can do and a phone cannot: start an unlock. And a denial unlocks nothing.
	_, err = u.check(faceID(t, p, wire.OpenKeyIntent(u.opened())))
	wantRefused(t, "an unlock started from the broker's side", err, wire.RefusedOther)
	_, err = u.check(faceID(t, p, wire.ApproveIntent("deny", u.asked.Request, wire.RequestHash(u.facts()), u.asked.Granted, nil)))
	wantRefused(t, "a denial", err, wire.RefusedOther)
	// The request as this agent made it, not as anybody described it to the phone.
	for what, change := range map[string]func(*wire.RequestFacts){
		"another reason":       func(f *wire.RequestFacts) { f.Reason = "something else" },
		"other servers":        func(f *wire.RequestFacts) { f.Hosts = []string{"web1", "db1"} },
		"another user":         func(f *wire.RequestFacts) { f.User = "root" },
		"another key":          func(f *wire.RequestFacts) { f.Fingerprint = "SHA256:other" },
		"another one-time key": func(f *wire.RequestFacts) { f.Recipient = randomBytes(32) },
		"another request":      func(f *wire.RequestFacts) { f.ID = "ba9876543210" },
		"another Mac":          func(f *wire.RequestFacts) { f.Agent = "air" },
	} {
		other := *u.facts()
		change(&other)
		_, err = u.check(faceID(t, p, wire.ApproveIntent("approve", other.ID, wire.RequestHash(&other), other.Duration, nil)))
		wantRefused(t, "an approval of a request with "+what, err, wire.RefusedOther)
	}

	// The entry counts only while a passkey on the list allowed those very keys for that phone.
	allow := func(name string, q *softphone.Phone) *wire.Proof {
		return signed(u.phone, wire.PhoneIntent(name, q.PublicKey(), q.BoxKey(), time.Now()))
	}
	for what, entry := range map[string]wire.TrustedPhone{
		"allowed by a passkey that is not on the list": onList(p, softkey.New(testRP)),
		"allowed under another phone's name":           {Name: "iphone", PublicKey: p.PublicKey(), BoxKey: p.BoxKey(), Proof: allow("ipad", p)},
		"with no signature of a passkey":               {Name: "iphone", PublicKey: p.PublicKey(), BoxKey: p.BoxKey()},
		"with another box key than was allowed":        {Name: "iphone", PublicKey: p.PublicKey(), BoxKey: newPhone(t, "x").BoxKey(), Proof: allow("iphone", p)},
		"allowed as a Mac's Touch ID, not as a phone": {Name: "iphone", PublicKey: p.PublicKey(), BoxKey: p.BoxKey(),
			Proof: signed(u.phone, wire.TouchIDIntent("iphone", p.PublicKey(), p.BoxKey(), time.Now()))},
		"with Face ID's own signature in place of a passkey's": {Name: "iphone", PublicKey: p.PublicKey(), BoxKey: p.BoxKey(),
			Proof: faceID(t, p, wire.PhoneIntent("iphone", p.PublicKey(), p.BoxKey(), time.Now()))},
	} {
		u.list.Phones = []wire.TrustedPhone{entry}
		_, err := u.check(faceID(t, p, intent))
		wantRefused(t, what, err, wire.RefusedUnknown)
		if len(usablePhones(u.list)) != 0 {
			t.Errorf("%s: a copy of a half would be made for it", what)
		}
	}

	// The passkey that allowed it leaves the list: the phone goes with it.
	u.list.Phones = []wire.TrustedPhone{onList(p, u.phone)}
	u.list.Passkeys = trustFor(softkey.New(testRP)).Passkeys
	_, err = u.check(faceID(t, p, intent))
	wantRefused(t, "a phone whose passkey was taken off the list", err, wire.RefusedUnknown)
	if errors.As(err, &said); said == nil || !strings.Contains(refusedText("/x", said), "iPhone that this Mac no longer accepts") {
		t.Errorf("the person is not told the phone's passkey is off the list: %v", err)
	}
}

func TestAPhoneOnTheListIsReadFromItsFileWithItsCodeWorkedOutAgain(t *testing.T) {
	home := t.TempDir()
	passkey := softkey.New(testRP)
	p := newPhone(t, "iphone")
	list := trustFor(passkey)
	entry := onList(p, passkey)
	entry.Code = "0000-0000" // what the file says the code is does not count
	list.Phones = []wire.TrustedPhone{entry}
	if err := SaveTrust(home, list); err != nil {
		t.Fatal(err)
	}
	got, err := LoadTrust(home)
	if err != nil || len(got.Phones) != 1 || got.Phones[0].Code != p.Code() {
		t.Fatalf("read back %+v: %v", got, err)
	}
	if len(usablePhones(got)) != 1 {
		t.Fatal("a phone a passkey on the list allowed is not usable after a restart")
	}
	for what, change := range map[string]func(*wire.TrustedPhone){
		"a name that could be a path":     func(e *wire.TrustedPhone) { e.Name = "../x" },
		"an approval key that is not one": func(e *wire.TrustedPhone) { e.PublicKey = []byte("short") },
		"a box key that is not one":       func(e *wire.TrustedPhone) { e.BoxKey = bytes.Repeat([]byte{4}, 65) },
	} {
		bad := onList(p, passkey)
		change(&bad)
		list.Phones = []wire.TrustedPhone{bad}
		if err := SaveTrust(home, list); err == nil {
			if _, err := LoadTrust(home); err == nil {
				t.Errorf("a list with %s was read", what)
			}
		}
	}
}

func TestNewHalvesOfAKeyKeptWithPasskeysGetACopyForEachPhoneOnTheList(t *testing.T) {
	c := &Client{Cfg: Config{Agent: "mac"}}
	signerBox, _ := sealbox.NewKey()
	passkey := softkey.New(testRP)
	holder, _ := sealbox.NewKey()
	holders := map[string]string{"aaaa-bbbb-cccc": base64.StdEncoding.EncodeToString(holder.PublicKey().Bytes())}
	p := newPhone(t, "iphone")
	half := randomBytes(32)
	phones := []wire.TrustedPhone{onList(p, passkey)}

	body, err := c.halvesBody(&wire.KeyView{Name: "fleet", Kept: "passkeys", Holders: holders}, signerBox.PublicKey().Bytes(), "g1", half, nil, nil, phones)
	if err != nil {
		t.Fatal(err)
	}
	box, _ := base64.StdEncoding.DecodeString(body.Phones["iphone"])
	if body.PhoneKeys["iphone"] != base64.StdEncoding.EncodeToString(p.BoxKey()) || len(box) == 0 {
		t.Fatalf("no copy for the phone: %+v", body)
	}
	// Only that phone's chip opens it: its answer, as the Mac that asked would get it.
	priv, _ := sealbox.NewKey()
	req := &wire.PhoneRequest{ID: "0123456789ab", Agent: "mac", Key: "fleet", Recipient: priv.PublicKey().Bytes()}
	open := func(q *softphone.Phone) ([]byte, error) {
		eph, _ := sealbox.P256Ephemeral(box)
		answer, err := q.Answer(req, eph)
		if err != nil {
			t.Fatal(err)
		}
		key, err := sealbox.Open(priv, wire.AnswerKeyInfo("mac", "fleet", req.ID), answer)
		if err != nil {
			t.Fatal(err)
		}
		return sealbox.OpenP256Key(key, wire.TouchIDHalfInfo("mac", "fleet"), box)
	}
	if got, err := open(p); err != nil || !bytes.Equal(got, half) {
		t.Fatalf("the phone's chip does not open its copy: %v", err)
	}
	if _, err := open(newPhone(t, "iphone")); err == nil {
		t.Error("another phone's chip opens the copy")
	}
	// A half the signer keeps needs no copy.
	if body, _ := c.halvesBody(&wire.KeyView{Name: "fleet", Kept: "signer"}, signerBox.PublicKey().Bytes(), "g1", half, nil, nil, phones); len(body.Phones) != 0 {
		t.Error("a copy for a phone of a half the signer keeps")
	}
}

func TestAnApprovalFromAPhoneOpensItsCopyOnlyWithItsChipsAnswerLockedToThisRequest(t *testing.T) {
	a, _, fp := testAgent(t)
	passkey := softkey.New(testRP)
	phone := newPhone(t, "iphone")
	list := trustFor(passkey)
	list.Phones = []wire.TrustedPhone{onList(phone, passkey)}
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
	copy, _ := sealbox.SealP256(phone.BoxKey(), wire.TouchIDHalfInfo("mac", "fleet"), randomBytes(32))
	eph, _ := sealbox.P256Ephemeral(copy)
	view := func(answer []byte) *wire.RequestView {
		return &wire.RequestView{ID: p.id, Status: "approved", Grant: &wire.GrantView{
			ID: p.id, Key: "fleet", Left: 3600, Approver: "Face ID on iphone", Sealed: base64.StdEncoding.EncodeToString(copy),
			AnswerKey: base64.StdEncoding.EncodeToString(answer), Proof: faceID(t, phone, intent),
		}}
	}
	// answer is what the phone's app sends for the request as it was shown to it.
	answer := func(q *softphone.Phone, shown wire.PhoneRequest) []byte {
		out, err := q.Answer(&shown, eph)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	shown := wire.PhoneRequestOf(facts)
	stranger, _ := sealbox.NewKey()
	other := func(change func(*wire.PhoneRequest)) wire.PhoneRequest {
		r := shown
		change(&r)
		return r
	}
	for what, ans := range map[string][]byte{
		"no answer":                          nil,
		"an answer locked to another key":    answer(phone, other(func(r *wire.PhoneRequest) { r.Recipient = stranger.PublicKey().Bytes() })),
		"an answer made for another request": answer(phone, other(func(r *wire.PhoneRequest) { r.ID = "ba9876543210" })),
		"an answer for another key's copy":   answer(phone, other(func(r *wire.PhoneRequest) { r.Key = "other" })),
		"an answer for another Mac":          answer(phone, other(func(r *wire.PhoneRequest) { r.Agent = "air" })),
		"the answer of another phone's chip": answer(newPhone(t, "iphone"), shown),
	} {
		p = newPending()
		if err := a.accept(view(ans), p, []byte("wrapped")); err == nil || !strings.Contains(err.Error(), "was not made for this request") {
			t.Errorf("%s: %v", what, err)
		}
	}

	// With the answer of that phone's chip, locked to this request's one-time key, the copy
	// opens, and the agent goes on to try the password on the chip (which, in this test, has no
	// key).
	p = newPending()
	err := a.accept(view(answer(phone, shown)), p, []byte("wrapped"))
	if err == nil || !strings.Contains(err.Error(), "does not accept the password") {
		t.Fatalf("the copy did not open with the phone's answer: %v", err)
	}
	// An app from before sends its chip's bare answer in the field of before, and still unlocks.
	old, err := phone.OldAnswer(&shown, eph)
	if err != nil {
		t.Fatal(err)
	}
	before := view(nil)
	before.Grant.Answer = base64.StdEncoding.EncodeToString(old)
	p = newPending()
	if err := a.accept(before, p, []byte("wrapped")); err == nil || !strings.Contains(err.Error(), "does not accept the password") {
		t.Fatalf("an approval from an older app did not open the copy: %v", err)
	}

	// Taken off this Mac's list, the same approval and answer unlock nothing.
	if err := os.Remove(filepath.Join(a.c.Home, "approvers.json")); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrust(a.c.Home, trustFor(passkey)); err != nil {
		t.Fatal(err)
	}
	p = newPending()
	if err := a.accept(view(answer(phone, shown)), p, []byte("wrapped")); err == nil || strings.Contains(err.Error(), "does not accept the password") {
		t.Fatalf("a phone that is off the list still got as far as the chip: %v", err)
	}
}

func TestAPhoneOnTheListWaitsForAKeyKeptWithPasskeysUntilTheBrokerHoldsItsCopy(t *testing.T) {
	passkey := softkey.New(testRP)
	p := newPhone(t, "iphone")
	phones := []wire.TrustedPhone{onList(p, passkey)}
	for what, c := range map[string]struct {
		key  wire.KeyView
		want int
	}{
		"kept with passkeys, no copy":             {wire.KeyView{Kept: "passkeys", Status: "ready"}, 1},
		"kept with passkeys, another's copy":      {wire.KeyView{Kept: "passkeys", Status: "ready", Phones: []string{"aaaa-bbbb-cccc"}}, 1},
		"kept with passkeys, its copy":            {wire.KeyView{Kept: "passkeys", Status: "ready", Phones: []string{p.Code()}}, 0},
		"its copy, said by an older broker":       {wire.KeyView{Kept: "passkeys", Status: "ready", Phones: []string{p.Code()[:14]}}, 0},
		"the signer keeps the half":               {wire.KeyView{Kept: "signer", Status: "ready"}, 0},
		"not confirmed yet, so nothing unlocks":   {wire.KeyView{Kept: "passkeys", Status: "unconfirmed"}, 0},
		"a broker that does not say who keeps it": {wire.KeyView{Status: "ready"}, 0},
	} {
		if got := phonesNext(phones, &c.key); len(got) != c.want || (c.want == 1 && got[0] != "iphone") {
			t.Errorf("%s: the phones that wait are %v, want %d", what, got, c.want)
		}
	}
	if got := phonesNext(nil, &wire.KeyView{Kept: "passkeys", Status: "ready"}); len(got) != 0 {
		t.Errorf("with no phone on the list, %v wait", got)
	}
}

func TestAnUnlockedKeyGetsItsCopyForAPhoneThatComesOntoTheListWithNoNewApproval(t *testing.T) {
	a, b, fp := testAgent(t)
	passkey := softkey.New(testRP)
	holder, _ := sealbox.NewKey()
	signerBox, _ := sealbox.NewKey()
	b.keys = wire.KeyList{Box: base64.StdEncoding.EncodeToString(signerBox.PublicKey().Bytes()), Keys: []wire.KeyView{{
		Name: "fleet", Agent: "mac", Status: "ready", Fingerprint: fp, Kept: "passkeys", Split: true,
		Holders: map[string]string{"aaaa-bbbb-cccc": base64.StdEncoding.EncodeToString(holder.PublicKey().Bytes())},
	}}}
	b.grants = wire.GrantList{Grants: []wire.GrantView{{ID: "aaaaaaaaaaaa", Agent: "mac", Mode: "key", Key: "fleet", Approver: "ivan", Left: 3600}}}
	if err := SaveTrust(a.c.Home, trustFor(passkey)); err != nil {
		t.Fatal(err)
	}
	a.held["aaaaaaaaaaaa"] = &heldKey{name: "fleet", grant: "aaaaaaaaaaaa", secret: randomBytes(32), until: contNow() + time.Hour}

	// Nothing came onto the list: the halves stay as they are.
	a.sync()
	a.sync()
	time.Sleep(50 * time.Millisecond)
	if b.asked("POST /v1/keys/fleet/halves") {
		t.Fatal("new halves with nobody new on the list")
	}

	// A phone a passkey on the list allowed: the agent holds the password, so it locks a copy
	// to the phone now, and no approval is asked for.
	p := newPhone(t, "iphone")
	list := trustFor(passkey)
	list.Phones = []wire.TrustedPhone{onList(p, passkey)}
	if err := SaveTrust(a.c.Home, list); err != nil {
		t.Fatal(err)
	}
	a.sync()
	var sent wire.KeyHalves
	if err := json.Unmarshal(b.waitFor(t, "POST /v1/keys/fleet/halves"), &sent); err != nil {
		t.Fatal(err)
	}
	if sent.Phones["iphone"] == "" || sent.PhoneKeys["iphone"] != base64.StdEncoding.EncodeToString(p.BoxKey()) {
		t.Fatalf("the new halves carry no copy for the phone: %+v", sent)
	}
	if b.asked("POST /v1/requests") {
		t.Error("an approval was asked for")
	}
}

func TestFaceIDOnAPhoneMayNarrowAnUnlockToServersThatWereAskedFor(t *testing.T) {
	u := newUnlock()
	p := newPhone(t, "iphone")
	u.list.Phones = []wire.TrustedPhone{onList(p, u.phone)}

	// The servers come from the text Face ID signed, as they do from a passkey's.
	only := wire.ApproveIntent("approve", u.asked.Request, wire.RequestHash(u.facts()), 5*time.Minute, []string{"web2"})
	got, err := u.check(faceID(t, p, only))
	if err != nil {
		t.Fatalf("Face ID on a phone approving one of the two servers asked: %v", err)
	}
	if got.Phone == nil || !slices.Equal(got.Only, []string{"web2"}) || !slices.Equal(got.Servers, []string{"web2"}) || got.For != 5*time.Minute {
		t.Errorf("approved as %+v, want only web2 for five minutes", got)
	}
	// On all of them it is not narrowed at all.
	all := wire.ApproveIntent("approve", u.asked.Request, wire.RequestHash(u.facts()), u.asked.Granted, nil)
	if got, err := u.check(faceID(t, p, all)); err != nil || got.Only != nil || !slices.Equal(got.Servers, u.asked.Servers) {
		t.Errorf("on every server asked: %+v %v", got, err)
	}
}

func TestFaceIDOnAPhoneCannotNarrowToAServerThatWasNotAsked(t *testing.T) {
	u := newUnlock()
	p := newPhone(t, "iphone")
	u.list.Phones = []wire.TrustedPhone{onList(p, u.phone)}
	for what, only := range map[string][]string{
		"another server":                  {"db1"},
		"one asked and one not":           {"web1", "db1"},
		"a server whose name only begins": {"web"},
	} {
		intent := wire.ApproveIntent("approve", u.asked.Request, wire.RequestHash(u.facts()), u.asked.Granted, only)
		_, err := u.check(faceID(t, p, intent))
		wantRefused(t, "Face ID approving "+what, err, wire.RefusedMore)
	}
	// Nor can the broker say the request asked for more than this agent did: the hash is of
	// the request as this agent made it.
	more := *u.facts()
	more.Hosts = []string{"web1", "web2", "db1"}
	intent := wire.ApproveIntent("approve", more.ID, wire.RequestHash(&more), more.Duration, []string{"db1"})
	_, err := u.check(faceID(t, p, intent))
	wantRefused(t, "Face ID approving a server of a request this agent did not make", err, wire.RefusedOther)
}

func TestTouchIDStillApprovesOnlyOnTheServersAsked(t *testing.T) {
	u := newUnlock()
	only := wire.ApproveIntent("approve", u.asked.Request, wire.RequestHash(u.facts()), u.asked.Granted, []string{"web1"})
	all := wire.ApproveIntent("approve", u.asked.Request, wire.RequestHash(u.facts()), u.asked.Granted, nil)

	// This Mac's own Touch ID: its prompt shows no list of servers.
	here := newTouchKey(t)
	u.list.Local = here.local()
	if _, err := u.check(here.sign(all)); err != nil {
		t.Fatalf("this Mac's Touch ID on every server asked: %v", err)
	}
	_, err := u.check(here.sign(only))
	wantRefused(t, "this Mac's Touch ID for fewer servers", err, wire.RefusedOther)

	// Another Mac's Touch ID: the same.
	air := newTouchKey(t)
	u.list.Macs = []wire.TrustedMac{air.mac("air", u.phone)}
	if _, err := u.check(air.sign(all)); err != nil {
		t.Fatalf("another Mac's Touch ID on every server asked: %v", err)
	}
	_, err = u.check(air.sign(only))
	wantRefused(t, "another Mac's Touch ID for fewer servers", err, wire.RefusedOther)
}
