package signer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/passkey/softkey"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

var b64 = base64.StdEncoding

// splitKey is the local agent's side of a key: the chip's password, which only the agent ever
// holds whole, and the agent's half of it.
type splitKey struct {
	name     string
	password []byte
	half     []byte
}

func xor(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

// createSplit plays a current local agent making a key: a fresh password, split, and only the
// broker's half sent, sealed to the signer's box key. The approver confirms it.
func (f *fixture) createSplit(name string) *splitKey {
	f.t.Helper()
	k := f.makeSplit(name)
	if status := f.act(wire.UIRequest{Action: "confirm_key", ID: name}); status != 200 {
		f.t.Fatalf("confirm %s: %d", name, status)
	}
	return k
}

// makeSplit is createSplit without the confirmation.
func (f *fixture) makeSplit(name string) *splitKey {
	f.t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := ssh.NewPublicKey(&priv.PublicKey)
	k := &splitKey{name: name, password: make([]byte, 32), half: make([]byte, 32)}
	rand.Read(k.password)
	rand.Read(k.half)
	box, _ := b64.DecodeString(f.core.BoxPublic())
	sealed, _ := sealbox.Seal(box, wire.EnrolInfo("ops-agent", name), xor(k.password, k.half))
	if status := f.call("POST", "/v1/keys", wire.KeyCreate{
		Name: name, PublicKey: string(ssh.MarshalAuthorizedKey(pub)), Sealed: b64.EncodeToString(sealed), Split: true,
	}, nil); status != 200 {
		f.t.Fatalf("create %s: %d", name, status)
	}
	return k
}

// releasedTo opens the box an approved request carries with its one-time key.
func (f *fixture) releasedTo(id string, open func([]byte) ([]byte, error)) []byte {
	f.t.Helper()
	var got wire.RequestView
	f.call("GET", "/v1/requests/"+id, nil, &got)
	if got.Grant == nil || got.Grant.Sealed == "" {
		f.t.Fatalf("request %s released nothing: %+v", id, got)
	}
	box, _ := b64.DecodeString(got.Grant.Sealed)
	out, err := open(box)
	if err != nil {
		f.t.Fatalf("the agent could not open what was released: %v", err)
	}
	return out
}

// unlockAndGet asks, has the approver approve with key (the page's way when the half is kept
// with passkeys), and returns the grant id and what the agent received.
func (f *fixture) unlockAndGet(k *splitKey, key *softkey.Key, token string) (string, []byte, *softkey.Signed) {
	f.t.Helper()
	_, v, priv := f.unlock(k.name)
	status, signed := f.pageAct(key, token, wire.UIRequest{Action: "approve", ID: v.ID})
	if status != 200 {
		f.t.Fatalf("approve %s: %d", k.name, status)
	}
	got := f.releasedTo(v.ID, func(box []byte) ([]byte, error) {
		return sealbox.Open(priv, wire.UnlockInfo(priv.PublicKey().Bytes(), k.name), box)
	})
	return v.ID, got, signed
}

// pageAct does what the approval page does for one action (softkey.Page) and finishes it.
func (f *fixture) pageAct(key *softkey.Key, token string, in wire.UIRequest) (int, *softkey.Signed) {
	f.t.Helper()
	in.Token = token
	in = f.withCode(in)
	var ch wire.UIChallenge
	if status := f.ui("act.begin", in, &ch); status != 200 {
		return status, nil
	}
	signed, err := key.Page(ch, false)
	if err != nil {
		return 409, nil
	}
	return f.ui("act.finish", wire.UIRequest{Token: token, ChallengeID: ch.ChallengeID, Assertion: signed.Assertion, Box: signed.Box, Sealed: signed.Sealed}, nil), signed
}

// resplit plays the local agent picking new halves while unlocked under grant. tamper, if
// set, changes the body on its way, as a front end in the middle could.
func (f *fixture) resplit(k *splitKey, grant string, tamper func(*wire.KeyHalves)) int {
	f.t.Helper()
	var with func(*wire.KeyHalves, []byte)
	if tamper != nil {
		with = func(h *wire.KeyHalves, _ []byte) { tamper(h) }
	}
	return f.resplitWith(k, grant, with)
}

// resplitWith is resplit, with the broker's new half given to the change.
func (f *fixture) resplitWith(k *splitKey, grant string, tamper func(*wire.KeyHalves, []byte)) int {
	f.t.Helper()
	var list wire.KeyList
	f.call("GET", "/v1/keys", nil, &list)
	var view wire.KeyView
	for _, v := range list.Keys {
		if v.Name == k.name {
			view = v
		}
	}
	brokerHalf := make([]byte, 32)
	rand.Read(brokerHalf)
	body := wire.KeyHalves{Grant: grant, Fingerprint: view.Fingerprint}
	if view.Kept == "signer" {
		box, _ := b64.DecodeString(list.Box)
		sealed, _ := sealbox.Seal(box, wire.HalvesInfo("ops-agent", k.name), brokerHalf)
		body.Sealed = b64.EncodeToString(sealed)
	} else {
		body.Copies, body.Holders = map[string]string{}, map[string]string{}
		for code, pub := range view.Holders {
			p, _ := b64.DecodeString(pub)
			box, _ := sealbox.Seal(p, wire.HalfInfo(k.name), brokerHalf)
			body.Copies[code], body.Holders[code] = b64.EncodeToString(box), pub
		}
	}
	if tamper != nil {
		tamper(&body, brokerHalf)
	}
	status := f.call("POST", "/v1/keys/"+k.name+"/halves", body, nil)
	if status == 200 {
		k.half = xor(k.password, brokerHalf)
	}
	return status
}

// stateHas tells whether the signer's state file contains these bytes anywhere, in base64.
func (f *fixture) stateHas(secret []byte) bool {
	f.t.Helper()
	state, _ := os.ReadFile(filepath.Join(f.dir, "state.json"))
	return bytes.Contains(state, []byte(b64.EncodeToString(secret)))
}

func TestTheBrokerOnlyEverHoldsHalfOfAPassword(t *testing.T) {
	f := setup(t)
	k := f.createSplit("fleet")
	if f.stateHas(k.password) {
		t.Fatal("the signer stored the whole password of a new key")
	}
	if ek := f.core.st.Keys["fleet"]; !ek.Split || !bytes.Equal(ek.Secret, xor(k.password, k.half)) {
		t.Fatal("the signer does not hold the broker's half of a new key")
	}
	// The signer keeps its half: it releases it, and only with the agent's does it open.
	id, got, _ := f.unlockAndGet(k, f.key, f.token)
	if bytes.Equal(got, k.password) || !bytes.Equal(xor(got, k.half), k.password) {
		t.Fatal("what the broker released is not a half that needs the agent's")
	}
	// New halves, while unlocked. The old broker half is worth nothing afterwards.
	old := got
	if status := f.resplit(k, id, nil); status != 200 {
		t.Fatalf("new halves: %d", status)
	}
	if bytes.Equal(f.core.st.Keys["fleet"].Secret, old) || f.stateHas(k.password) {
		t.Fatal("the signer still holds the old half, or the whole password")
	}
	f.call("DELETE", "/v1/requests/"+id, nil, nil)
	// Not without a live grant, and not for a key that was replaced.
	if status := f.resplit(k, id, nil); status != 403 {
		t.Fatalf("new halves after the unlock ended: %d", status)
	}
	id, got, _ = f.unlockAndGet(k, f.key, f.token)
	if !bytes.Equal(xor(got, k.half), k.password) {
		t.Fatal("after new halves, the released half does not open with the agent's new half")
	}
	if status := f.resplit(k, id, func(h *wire.KeyHalves) { h.Fingerprint = "SHA256:another" }); status != 409 {
		t.Fatalf("new halves for another key's fingerprint: %d", status)
	}
	if status := f.resplit(k, "nosuchgrant", nil); status != 403 {
		t.Fatalf("new halves under no grant: %d", status)
	}
	if !strings.Contains(readFile(t, filepath.Join(f.dir, "audit.log")), "key_halves_changed") {
		t.Error("the change of halves is not in the audit log")
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestTheAgentLocksNewHalvesToEachPasskey(t *testing.T) {
	f := setup(t)
	k := f.createSplit("fleet")
	// Handing over: the passkey derives its key for this SSH key in the same ceremony.
	if status, _ := f.pageAct(f.key, f.token, wire.UIRequest{Action: "seal_key", ID: "fleet"}); status != 200 {
		t.Fatalf("hand over: %d", status)
	}
	ek := f.core.st.Keys["fleet"]
	if len(ek.Secret) != 0 || len(ek.Wrapped[f.key.Code()]) == 0 {
		t.Fatal("after handing over, the signer still holds its half or the passkey has no copy")
	}
	if f.stateHas(xor(k.password, k.half)) || f.stateHas(k.password) {
		t.Fatal("the state file holds a half or the password after handing over")
	}
	// The page opens a half, never the whole password, and locks it for the agent.
	id, got, signed := f.unlockAndGet(k, f.key, f.token)
	if bytes.Equal(signed.Opened, k.password) || !bytes.Equal(xor(got, k.half), k.password) {
		t.Fatal("the page handled the whole password, or the agent cannot make it")
	}
	// The agent locks new halves to every passkey that holds the key. A swapped passkey key on
	// the way would make a copy only the swapper can open: refused.
	other, _ := sealbox.NewKey()
	swap := func(h *wire.KeyHalves) {
		for code := range h.Holders {
			h.Holders[code] = b64.EncodeToString(other.PublicKey().Bytes())
		}
	}
	if status := f.resplit(k, id, swap); status != 409 {
		t.Fatalf("new halves locked to a swapped key: %d", status)
	}
	if status := f.resplit(k, id, func(h *wire.KeyHalves) { h.Copies = nil }); status != 409 {
		t.Fatalf("new halves with no copy: %d", status)
	}
	if status := f.resplit(k, id, nil); status != 200 {
		t.Fatalf("new halves: %d", status)
	}
	f.call("DELETE", "/v1/requests/"+id, nil, nil)
	id, got, signed = f.unlockAndGet(k, f.key, f.token)
	if bytes.Equal(signed.Opened, k.password) || !bytes.Equal(xor(got, k.half), k.password) {
		t.Fatal("after new halves the passkey's copy does not give the new half")
	}
	f.call("DELETE", "/v1/requests/"+id, nil, nil)

	// An unlock the approver starts is locked by the page to the agent's standing key, then
	// picked up. New halves under it are taken. One still waiting while the agent holds another
	// grant is locked with the old half: new halves end it, in the open.
	standing, _ := sealbox.NewKey()
	f.call("POST", "/v1/keys/fleet/recipient", map[string]string{"recipient": b64.EncodeToString(standing.PublicKey().Bytes())}, nil)
	if status, _ := f.pageAct(f.key, f.token, wire.UIRequest{Action: "open", Key: "fleet", Duration: "1h"}); status != 200 {
		t.Fatalf("unlock started by the approver: %d", status)
	}
	_, v, _ := f.unlock("fleet") // another recipient: not answered by the opened unlock
	f.pageAct(f.key, f.token, wire.UIRequest{Action: "approve", ID: v.ID})
	if status := f.resplit(k, v.ID, nil); status != 200 {
		t.Fatalf("new halves while a page-locked unlock waits: %d", status)
	}
	for _, g := range f.core.st.Grants {
		if g.Open && g.Key == "fleet" && f.core.liveLocked(g) {
			t.Fatal("the unlock locked with the old half is still live")
		}
	}
	f.call("DELETE", "/v1/requests/"+v.ID, nil, nil)
	if status, _ := f.pageAct(f.key, f.token, wire.UIRequest{Action: "open", Key: "fleet", Duration: "1h"}); status != 200 {
		t.Fatalf("unlock started by the approver: %d", status)
	}
	var picked wire.RequestView
	f.call("POST", "/v1/requests", wire.RequestCreate{Mode: "key", Key: "fleet", Recipient: b64.EncodeToString(standing.PublicKey().Bytes())}, &picked)
	if picked.Grant == nil {
		t.Fatal("the opened unlock was not picked up")
	}
	box, _ := b64.DecodeString(picked.Grant.Sealed)
	half, err := sealbox.Open(standing, wire.UnlockInfo(standing.PublicKey().Bytes(), "fleet"), box)
	if err != nil || !bytes.Equal(xor(half, k.half), k.password) {
		t.Fatalf("the opened unlock: %v", err)
	}
	if status := f.resplit(k, picked.ID, nil); status != 200 {
		t.Fatalf("new halves under the opened unlock: %d", status)
	}
}

func TestASecondPasskeyAsksForACopyAndGetsItAtTheNextUnlock(t *testing.T) {
	f := setup(t)
	k := f.createSplit("fleet")
	f.pageAct(f.key, f.token, wire.UIRequest{Action: "seal_key", ID: "fleet"})
	code, _ := f.core.ApproverCode("ivan")
	var out map[string]string
	f.actOut(wire.UIRequest{Action: "add_passkey", Code: code}, &out)
	var ch wire.UIChallenge
	f.ui("enrol.begin", wire.UIRequest{EnrolToken: out["enrol_token"]}, &ch)
	second := softkey.New(testRP)
	f.ui("enrol.finish", wire.UIRequest{EnrolToken: out["enrol_token"], ChallengeID: ch.ChallengeID, Attestation: second.Register(decodeChallenge(t, ch))}, nil)
	token2 := f.signin(second)

	if k := keyOn(f.homeAs(token2), "fleet"); !k.Hold {
		t.Fatalf("the second passkey is not offered a copy: %+v", k)
	}
	_, v, _ := f.unlock("fleet")
	if status, _ := f.pageAct(second, token2, wire.UIRequest{Action: "approve", ID: v.ID}); status != 409 {
		t.Fatalf("a passkey with no copy approved: %d", status)
	}
	if status := f.act(wire.UIRequest{Action: "remove_passkey", ID: f.key.Code()}); status != 409 {
		t.Fatalf("the only passkey holding a key could be removed: %d", status)
	}
	if status, _ := f.pageAct(second, token2, wire.UIRequest{Action: "hold_key", ID: "fleet"}); status != 200 {
		t.Fatalf("asking for a copy: %d", status)
	}
	if k := keyOn(f.homeAs(token2), "fleet"); k.Hold || !k.HoldSoon {
		t.Fatalf("after asking: %+v", k)
	}
	// The first passkey approves; the agent's new halves include a copy for the second.
	f.call("DELETE", "/v1/requests/"+v.ID, nil, nil)
	id, _, _ := f.unlockAndGet(k, f.key, f.token)
	if status := f.resplit(k, id, nil); status != 200 {
		t.Fatalf("new halves: %d", status)
	}
	if len(f.core.st.Keys["fleet"].Wrapped[second.Code()]) == 0 {
		t.Fatal("the second passkey got no copy")
	}
	f.call("DELETE", "/v1/requests/"+id, nil, nil)
	_, got, _ := f.unlockAndGet(k, second, token2)
	if !bytes.Equal(xor(got, k.half), k.password) {
		t.Fatal("the second passkey's copy does not give the half")
	}
}

func (f *fixture) homeAs(token string) wire.UIHome {
	f.t.Helper()
	var h wire.UIHome
	f.ui("home", wire.UIRequest{Token: token}, &h)
	return h
}

// Keys made before the split: an installed broker may have one the signer keeps whole and one
// handed to a passkey the first way. Both must still unlock, and become
// split at that unlock, with nothing changed on any server.
func TestKeysFromBeforeTheSplitConvertAtTheNextUnlock(t *testing.T) {
	t.Run("kept by the signer", func(t *testing.T) {
		f := setup(t)
		k := f.createSplit("fleet")
		ek := f.core.st.Keys["fleet"]
		ek.Secret, ek.Split, k.half = append([]byte(nil), k.password...), false, nil
		if keyOn(f.home(), "fleet").Split || keyOn(f.home(), "fleet").CanSeal {
			t.Fatal("a whole password is shown as split, or offered for handing over")
		}
		id, got, _ := f.unlockAndGet(k, f.key, f.token)
		if !bytes.Equal(got, k.password) {
			t.Fatal("the key from before the split did not unlock")
		}
		if status := f.resplit(k, id, nil); status != 200 {
			t.Fatalf("splitting: %d", status)
		}
		if ek := f.core.st.Keys["fleet"]; !ek.Split || bytes.Equal(ek.Secret, k.password) || f.stateHas(k.password) {
			t.Fatal("after its unlock the signer still holds the whole password")
		}
		f.call("DELETE", "/v1/requests/"+id, nil, nil)
		if _, got, _ := f.unlockAndGet(k, f.key, f.token); !bytes.Equal(xor(got, k.half), k.password) {
			t.Fatal("after splitting, the key does not unlock with the halves")
		}
	})
	t.Run("kept with a passkey the first way", func(t *testing.T) {
		f := setup(t)
		k := f.createSplit("crown")
		v1, _ := sealbox.KeyFromSecret(f.key.PRF([]byte(wire.PRFSaltV1)))
		box, _ := sealbox.Seal(v1.PublicKey().Bytes(), wire.WrapInfo("crown"), k.password)
		f.core.st.Approvers["ivan"][0].BoxKey = v1.PublicKey().Bytes()
		ek := f.core.st.Keys["crown"]
		ek.Secret, ek.Split, ek.Wrapped, k.half = nil, false, map[string][]byte{f.key.Code(): box}, nil

		if k := keyOn(f.home(), "crown"); !k.Sealed || k.Split || !k.Hold {
			t.Fatalf("a key handed over the first way, on the first page: %+v", k)
		}
		_, v, priv := f.unlock("crown")
		var ch wire.UIChallenge
		f.ui("act.begin", wire.UIRequest{Token: f.token, Action: "approve", ID: v.ID}, &ch)
		if ch.Unlock == nil || ch.Unlock.Salt != wire.PRFSaltV1 || ch.Unlock.Half || ch.Salt != wire.PRFSalt("crown") {
			t.Fatalf("the approval of a first-way copy: %+v %q", ch.Unlock, ch.Salt)
		}
		signed, err := f.key.Page(ch, false)
		if err != nil || f.ui("act.finish", wire.UIRequest{Token: f.token, ChallengeID: ch.ChallengeID, Assertion: signed.Assertion, Box: signed.Box, Sealed: signed.Sealed}, nil) != 200 {
			t.Fatalf("approve: %v", err)
		}
		got := f.releasedTo(v.ID, func(b []byte) ([]byte, error) {
			return sealbox.Open(priv, wire.UnlockInfo(priv.PublicKey().Bytes(), "crown"), b)
		})
		if !bytes.Equal(got, k.password) {
			t.Fatal("the key handed over the first way did not unlock")
		}
		if len(f.core.st.Approvers["ivan"][0].BoxKeys["crown"]) == 0 {
			t.Fatal("the passkey did not give its key for this SSH key in the same ceremony")
		}
		if status := f.resplit(k, v.ID, nil); status != 200 {
			t.Fatalf("splitting: %d", status)
		}
		if ek := f.core.st.Keys["crown"]; !ek.Split || len(ek.Wrapped) != 1 || bytes.Equal(ek.Wrapped[f.key.Code()], box) {
			t.Fatal("after its unlock the key still has its first-way copy")
		}
		f.call("DELETE", "/v1/requests/"+v.ID, nil, nil)
		_, got, signed = f.unlockAndGet(k, f.key, f.token)
		if bytes.Equal(signed.Opened, k.password) || !bytes.Equal(xor(got, k.half), k.password) {
			t.Fatal("after splitting, the page handles the whole password or the halves do not open")
		}
	})
}

func TestSignInDoesNotAskForThePasskeysSecret(t *testing.T) {
	f := setup(t)
	var ch wire.UIChallenge
	f.ui("signin.begin", wire.UIRequest{}, &ch)
	if ch.Salt != "" || ch.Unlock != nil {
		t.Fatalf("the sign-in asks the passkey for its secret: %+v", ch)
	}
	// Nor does an approval of a key the signer keeps.
	f.createSplit("fleet")
	_, v, _ := f.unlock("fleet")
	f.ui("act.begin", wire.UIRequest{Token: f.token, Action: "approve", ID: v.ID}, &ch)
	if ch.Salt != "" || ch.Unlock != nil {
		t.Fatalf("an approval that does not need it asks for the passkey's secret: %+v", ch)
	}
}

func TestThePageLocksOnlyToTheRecipientItSigns(t *testing.T) {
	f := setup(t)
	f.createSplit("fleet")
	f.pageAct(f.key, f.token, wire.UIRequest{Action: "seal_key", ID: "fleet"})
	_, v, priv := f.unlock("fleet")
	var ch wire.UIChallenge
	f.ui("act.begin", wire.UIRequest{Token: f.token, Action: "approve", ID: v.ID}, &ch)
	nonce, _ := b64.DecodeString(ch.Nonce)
	if base64.RawURLEncoding.EncodeToString(wire.Challenge(nonce, ch.Intent)) != ch.Challenge {
		t.Fatal("the challenge is not the hash of the intent it names")
	}
	if want := "\nunlock\nfleet\n" + b64.EncodeToString(priv.PublicKey().Bytes()); !strings.HasSuffix(ch.Intent, want) || ch.Unlock.Recipient != b64.EncodeToString(priv.PublicKey().Bytes()) {
		t.Fatalf("the intent does not end by naming the request's recipient: %q", ch.Intent)
	}
	// A front end that swaps the recipient: the page refuses before anything is signed.
	evil, _ := sealbox.NewKey()
	swapped := ch
	u := *ch.Unlock
	u.Recipient = b64.EncodeToString(evil.PublicKey().Bytes())
	swapped.Unlock = &u
	if _, err := f.key.Page(swapped, false); err == nil {
		t.Fatal("the page locked the password to a recipient the signature does not name")
	}
	// One that swaps the intent and the challenge too gets a signature the signer refuses.
	swapped.Intent = strings.Replace(ch.Intent, ch.Unlock.Recipient, u.Recipient, 1)
	swapped.Challenge = base64.RawURLEncoding.EncodeToString(wire.Challenge(nonce, swapped.Intent))
	signed, err := f.key.Page(swapped, false)
	if err != nil {
		t.Fatal(err)
	}
	if status := f.ui("act.finish", wire.UIRequest{Token: f.token, ChallengeID: ch.ChallengeID, Assertion: signed.Assertion, Sealed: signed.Sealed}, nil); status != 403 {
		t.Fatalf("an approval signed over a swapped recipient: %d", status)
	}
}

func TestAddingAPasskeyOnThePagesNeedsTheConsolesCode(t *testing.T) {
	f := setup(t)
	if status := f.act(wire.UIRequest{Action: "add_passkey"}); status != 403 {
		t.Fatalf("a passkey was added with a signature alone: %d", status)
	}
	code, err := f.core.ApproverCode("ivan")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if status := f.act(wire.UIRequest{Action: "add_passkey", Code: "AAAA-AAAA"}); status != 403 {
			t.Fatalf("a wrong code: %d", status)
		}
	}
	if status := f.act(wire.UIRequest{Action: "add_passkey", Code: code}); status != 403 {
		t.Fatalf("the code still worked after five wrong tries: %d", status)
	}
	code, _ = f.core.ApproverCode("ivan")
	var out map[string]string
	if status := f.actOut(wire.UIRequest{Action: "add_passkey", Code: strings.ToLower(code)}, &out); status != 200 || out["enrol_token"] == "" {
		t.Fatalf("with the console's code: %d %v", status, out)
	}
	if status := f.act(wire.UIRequest{Action: "add_passkey", Code: code}); status != 403 {
		t.Fatalf("the code worked twice: %d", status)
	}
	// The code alone, with no passkey signature, approves nothing.
	code, _ = f.core.ApproverCode("ivan")
	var ch wire.UIChallenge
	f.ui("act.begin", wire.UIRequest{Token: f.token, Action: "add_passkey", Code: code}, &ch)
	if status := f.ui("act.finish", wire.UIRequest{Token: f.token, ChallengeID: ch.ChallengeID}, nil); status == 200 {
		t.Fatal("a passkey was added with the code alone")
	}
	if !strings.Contains(readFile(t, filepath.Join(f.dir, "audit.log")), "passkey_code_issued") {
		t.Error("issuing a code is not in the audit log")
	}
}

func TestConfirmingANewKeyCanKeepItsHalfOnlyWithPasskeysInTheSameSignature(t *testing.T) {
	f := setup(t)
	k := f.makeSplit("fleet")
	if !keyOn(f.homeAs(f.token), "fleet").CanSeal {
		t.Fatal("a new split key is not offered to the passkeys")
	}
	// The choice is in what the passkey signs.
	var ch wire.UIChallenge
	f.ui("act.begin", f.withCode(wire.UIRequest{Token: f.token, Action: "confirm_key", ID: "fleet", Keep: "passkeys"}), &ch)
	if !strings.HasSuffix(ch.Intent, "\nkeep-with-passkeys") || ch.Salt == "" {
		t.Fatalf("the signed text does not name the choice, or the passkey is not asked for its key: %q", ch.Intent)
	}
	// A passkey that cannot derive a key confirms nothing, rather than leaving the half with
	// the broker against the choice signed.
	if status := f.act(wire.UIRequest{Action: "confirm_key", ID: "fleet", Keep: "passkeys"}); status != 409 {
		t.Fatalf("confirmed for passkeys with no derived key: %d", status)
	}
	if f.core.st.Keys["fleet"].Confirmed {
		t.Fatal("the key was confirmed anyway")
	}
	if status, _ := f.pageAct(f.key, f.token, wire.UIRequest{Action: "confirm_key", ID: "fleet", Keep: "passkeys"}); status != 200 {
		t.Fatalf("confirm for passkeys: %d", status)
	}
	ek := f.core.st.Keys["fleet"]
	if !ek.Confirmed || len(ek.Secret) != 0 || len(ek.Wrapped[f.key.Code()]) == 0 {
		t.Fatal("after confirming for passkeys, the signer still holds its half or the passkey has no copy")
	}
	if f.stateHas(xor(k.password, k.half)) {
		t.Fatal("the state file holds the broker's half")
	}
	if !strings.Contains(readFile(t, filepath.Join(f.dir, "audit.log")), `"kept":"passkeys"`) {
		t.Fatal("the audit log does not say the half went to the passkeys")
	}
	// It unlocks as any key kept with passkeys does.
	if _, got, _ := f.unlockAndGet(k, f.key, f.token); !bytes.Equal(xor(got, k.half), k.password) {
		t.Fatal("the agent cannot make the password")
	}
}

func TestConfirmingWithNoChoiceKeepsTheHalfWithTheBroker(t *testing.T) {
	f := setup(t)
	f.makeSplit("fleet")
	var ch wire.UIChallenge
	f.ui("act.begin", f.withCode(wire.UIRequest{Token: f.token, Action: "confirm_key", ID: "fleet"}), &ch)
	if !strings.HasSuffix(ch.Intent, "\nkeep-with-broker") || ch.Salt != "" {
		t.Fatalf("intent %q, salt %q", ch.Intent, ch.Salt)
	}
	if status := f.ui("act.begin", f.withCode(wire.UIRequest{Token: f.token, Action: "confirm_key", ID: "fleet", Keep: "nobody"}), nil); status != 400 {
		t.Fatalf("an unknown choice: %d", status)
	}
	if status := f.act(wire.UIRequest{Action: "confirm_key", ID: "fleet", Keep: "broker"}); status != 200 {
		t.Fatalf("confirm for the broker: %d", status)
	}
	if ek := f.core.st.Keys["fleet"]; !ek.Confirmed || len(ek.Secret) == 0 {
		t.Fatal("the broker does not hold its half")
	}
}
