package signer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"time"

	"github.com/secondkey-sh/secondkey/internal/channel"
	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/policy"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Face ID on an iPhone approving an unlock a Mac asked for (see wire/phone.go).
//
// A phone gets here in three steps, none of which the others can stand in for. Root at the
// console asks for a pairing code (PhonePair), and the phone that scanned it sends its keys
// with the code's one-time token. A passkey then allows those keys on the Passkeys page, over a
// text that names them. And the Mac that asks puts them on its own list, which the signer has
// no say in. Until a passkey allowed it a phone is told of no request, no key and no Activity.
//
// A phone's calls come as sealed frames (package channel), through a front end that can read
// none of them. Each is signed by the phone's device key and checked here. That key needs no
// face, so it proves only which phone is calling: an approval is the approval key's signature
// over the same text a passkey signs, with a nonce issued here for that request and taken back
// at first use.
//
// What a phone can do is no more than a passkey can: approve a waiting unlock on all the
// servers asked or fewer of them, for the time asked or a shorter one, and deny one, with Face
// ID; and lock a key with a tap, with no face, as the console takes access away with no passkey
// (phoneLock): a lock only ends access. It starts no unlock, approves no certificate, confirms
// no key and changes nothing else. It reads what the approval site shows of keys and Activity
// (phonekeys.go), by name, never an address, a host key or anything that unlocks. The calls it
// may make are the cases of phoneCall, and a test holds that list.

// Phone is one paired iPhone.
type Phone struct {
	DeviceKey []byte    `json:"device_key"`
	PublicKey []byte    `json:"public_key"`
	BoxKey    []byte    `json:"box_key"`
	Added     time.Time `json:"added"`
	// Allowed: a passkey allowed these keys, with this signature, which a Mac checks too. It
	// counts only while that passkey is enrolled: read it through phoneAllowedLocked.
	Allowed   bool        `json:"allowed,omitempty"`
	AllowedBy string      `json:"allowed_by,omitempty"`
	Proof     *wire.Proof `json:"proof,omitempty"`
	// PushAddress, PushEnv: where Apple delivers a notification to the app on this phone, as the
	// app said. The relay is given it when an unlock waits; it opens nothing.
	PushAddress string `json:"push_address,omitempty"`
	PushEnv     string `json:"push_env,omitempty"`
}

// pairing is a pairing code the console was given, until a phone uses it or its time is up.
type pairing struct {
	tokenHash [sha256.Size]byte
	expires   time.Time
}

const pairingTTL = 10 * time.Minute

func phoneNonceKey(id, phone string) string { return id + " " + phone }

func (p *Phone) code() string { return wire.TouchIDCode(p.PublicKey, p.BoxKey) }

// PhonePair makes a pairing code for a new phone called name. Console only: the code is shown
// in root's terminal, and the phone that scans it is still nothing until a passkey allows it.
// at, if set, is the address the phone is to use in place of the approval pages' own: a tunnel
// or another name that reaches the front end.
func (c *Core) PhonePair(name, at string) (wire.PhonePairing, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !wire.ValidName(name) || len(name) > 32 {
		return wire.PhonePairing{}, errors.New("a phone's name is up to 32 letters, digits, dots, dashes and underscores, such as ivans-iphone")
	}
	if at == "" {
		at = c.pol.Broker.PublicURL
	}
	u, err := url.Parse(at)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.RawQuery != "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return wire.PhonePairing{}, fmt.Errorf("%q is not an address a phone can reach this broker at: it looks like https://mac-mini.example.ts.net", at)
	}
	// A phone approves nothing until a passkey allows it, and stops when that passkey goes. With
	// no passkey here, pairing would leave the person at a screen that waits for ever.
	passkeys := 0
	for _, keys := range c.st.Approvers {
		passkeys += len(keys)
	}
	if passkeys == 0 {
		return wire.PhonePairing{}, errors.New("no passkey is enrolled here yet, and a phone approves only after a passkey allowed it. Enrol a passkey first (sudo secondkey admin approver add NAME), then pair the phone")
	}
	if c.st.Phones[name] != nil {
		return wire.PhonePairing{}, fmt.Errorf("a phone called %q is paired already. Remove it first (secondkey admin phone remove %s), or give this one another name", name, name)
	}
	if len(c.st.Phones) >= wire.MaxPhones {
		return wire.PhonePairing{}, fmt.Errorf("this broker takes at most %d phones; remove one first", wire.MaxPhones)
	}
	if c.phoneBox == nil {
		k, err := sealbox.NewKey()
		if err != nil {
			return wire.PhonePairing{}, err
		}
		c.st.PhoneBox, c.phoneBox = k.Bytes(), k
		if err := c.saveLocked(); err != nil {
			return wire.PhonePairing{}, err
		}
	}
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return wire.PhonePairing{}, err
	}
	if err := c.log.Append("phone_code_issued", map[string]any{"phone": name}); err != nil {
		return wire.PhonePairing{}, err
	}
	p := &pairing{tokenHash: sha256.Sum256(token), expires: c.now().Add(pairingTTL)}
	c.pairings[name] = p
	out := wire.PhonePairing{
		Name: name, URL: u.Scheme + "://" + u.Host, Key: c.phoneBox.PublicKey().Bytes(), Token: token, Expires: p.expires,
	}
	// The second way, for a phone that cannot reach that address. The code is out now, so the
	// front end starts to listen there within a few seconds.
	if box := c.mailboxLocked(); box != "" {
		out.Relay, out.Mailbox = c.pol.Broker.Relay, box
	}
	return out, nil
}

// Phones lists the paired phones, for the console.
func (c *Core) Phones() []wire.UIPhone {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.phonesLocked()
}

func (c *Core) phonesLocked() []wire.UIPhone {
	out := []wire.UIPhone{}
	for name, p := range c.st.Phones {
		out = append(out, wire.UIPhone{Name: name, Code: p.code(), Added: p.Added, Allowed: c.phoneAllowedLocked(p), AllowedBy: p.AllowedBy, Notifies: p.PushAddress != "", Waits: c.phoneWaitsLocked(name, p)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// phoneWaitsLocked is the keys an allowed phone cannot approve yet: confirmed keys whose half is
// kept only with passkeys, of which the phone holds no copy.
func (c *Core) phoneWaitsLocked(name string, p *Phone) []string {
	if !c.phoneAllowedLocked(p) {
		return nil
	}
	var out []string
	for key, ek := range c.st.Keys {
		if pk := c.pol.Key(key); !ek.Confirmed || pk == nil || pk.Agent != ek.Agent {
			continue
		}
		if _, ok := c.phoneCopyLocked(ek, name, p); !ok {
			out = append(out, key)
		}
	}
	sort.Strings(out)
	return out
}

// PhoneRemove takes a phone away from the console. Taking a way to approve away needs no
// passkey, as denying and revoking do not.
func (c *Core) PhoneRemove(name string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pairings[name] != nil {
		delete(c.pairings, name)
		if c.st.Phones[name] == nil {
			return nil
		}
	}
	return c.removePhoneLocked(name, map[string]any{"by": "console"})
}

func (c *Core) removePhoneLocked(name string, data map[string]any) error {
	p := c.st.Phones[name]
	if p == nil {
		return fmt.Errorf("no phone called %q is paired", name)
	}
	data["phone"], data["code"] = name, p.code()
	if err := c.log.Append("phone_removed", data); err != nil {
		return err
	}
	delete(c.st.Phones, name)
	c.dropPhoneLocked(name)
	c.broadcastLocked()
	return c.saveLocked()
}

// dropPhoneLocked forgets what a phone's keys could open or approve.
func (c *Core) dropPhoneLocked(name string) {
	for k := range c.phoneNonces {
		if len(k) > len(name) && k[len(k)-len(name)-1:] == " "+name {
			delete(c.phoneNonces, k)
		}
	}
	for _, ek := range c.st.Keys {
		delete(ek.PhoneCopies, name)
		delete(ek.PhoneKeys, name)
	}
}

// phoneAllowedLocked says whether a passkey that still counts allowed the phone's keys.
func (c *Core) phoneAllowedLocked(p *Phone) bool { return p.Allowed && c.proofStandsLocked(p.Proof) }

// allowedPhoneLocked is the phone, if a passkey allowed its keys.
func (c *Core) allowedPhoneLocked(name string) *Phone {
	if p := c.st.Phones[name]; p != nil && c.phoneAllowedLocked(p) {
		return p
	}
	return nil
}

// trustedPhonesLocked is the phones a passkey allowed, for a Mac's own list (ApproverExport).
func (c *Core) trustedPhonesLocked() []wire.TrustedPhone {
	var out []wire.TrustedPhone
	for name, p := range c.st.Phones {
		if !c.phoneAllowedLocked(p) {
			continue
		}
		out = append(out, wire.TrustedPhone{Name: name, PublicKey: p.PublicKey, BoxKey: p.BoxKey, Code: p.code(), Proof: p.Proof})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// HandlePhone answers one sealed frame of a phone with one sealed frame. The front end that
// carries both is not trusted and can read neither. A frame that does not open gets a plain
// refusal, which says nothing the sender did not know.
func (c *Core) HandlePhone(ctx context.Context, frame []byte) (int, any) {
	c.mu.Lock()
	key := c.phoneBox
	c.mu.Unlock()
	if key == nil {
		return 404, errBody("no phone has been paired with this broker")
	}
	req, err := channel.OpenRequest(key, frame)
	if err != nil {
		return 400, errBody("%v", err)
	}
	status, body := c.phoneCall(ctx, req)
	raw, err := json.Marshal(body)
	if err != nil {
		return 500, errBody("%v", err)
	}
	sealed, err := channel.SealReply(req, &channel.Reply{Status: status, Body: raw})
	if err != nil {
		return 500, errBody("%v", err)
	}
	return 200, wire.PhoneFrame{Frame: sealed}
}

// phoneCall checks whose call it is and answers it.
func (c *Core) phoneCall(ctx context.Context, req *channel.Request) (int, any) {
	if !wire.ValidName(req.Phone) {
		return 401, errBody("the call names no phone")
	}
	if d := c.now().Unix() - req.Time; d > 60 || d < -60 {
		return 401, errBody("this phone's clock is more than a minute from the Mac's; set the time automatically and try again")
	}
	if req.Op == "enrol" {
		return c.phoneEnrol(req)
	}
	c.mu.Lock()
	p := c.st.Phones[req.Phone]
	if p == nil {
		c.mu.Unlock()
		return 401, errBody("this phone is not paired with this Mac any more; pair it again at the Mac: sudo secondkey admin phone add NAME")
	}
	if err := channel.Verify(p.DeviceKey, req); err != nil {
		c.mu.Unlock()
		return 401, errBody("%v", err)
	}
	seen := "phone " + req.Phone + "/" + req.Nonce
	if _, replayed := c.nonces[seen]; replayed {
		c.mu.Unlock()
		return 401, errBody("replayed request")
	}
	c.nonces[seen] = req.Time
	c.mu.Unlock()
	switch req.Op {
	case "status":
		c.mu.Lock()
		defer c.mu.Unlock()
		if p = c.st.Phones[req.Phone]; p == nil {
			return 401, errBody("this phone is not paired with this Mac any more")
		}
		out := wire.PhoneStatus{Name: req.Phone, Code: passkey.ShortCode(p.code()), FullCode: p.code(), Allowed: c.phoneAllowedLocked(p)}
		if box := c.mailboxLocked(); box != "" {
			out.Relay, out.Mailbox = c.pol.Broker.Relay, box
		}
		return 200, out
	case "list":
		var in wire.PhoneListAsk
		if len(req.Body) > 0 {
			if err := decodeStrict(req.Body, &in); err != nil {
				return 400, errBody("bad request body: %v", err)
			}
		}
		return c.phoneList(ctx, req.Phone, in.Have, time.Duration(min(max(in.Wait, 0), 50))*time.Second)
	case "keys":
		var in wire.PhoneKeysAsk
		if len(req.Body) > 0 {
			if err := decodeStrict(req.Body, &in); err != nil {
				return 400, errBody("bad request body: %v", err)
			}
		}
		return c.phoneKeys(ctx, req.Phone, in.Have, time.Duration(min(max(in.Wait, 0), 50))*time.Second)
	case "activity":
		var in wire.PhoneActivityAsk
		if len(req.Body) > 0 {
			if err := decodeStrict(req.Body, &in); err != nil {
				return 400, errBody("bad request body: %v", err)
			}
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.phoneActivityLocked(req.Phone, &in)
	case "challenge":
		return c.phoneChallenge(req.Phone, req.Body)
	case "approve":
		return c.phoneApprove(req.Phone, req.Body)
	case "deny":
		return c.phoneDeny(req.Phone, req.Body)
	case "lock":
		return c.phoneLock(req)
	case "push":
		return c.phonePush(req.Phone, req.Body)
	case "remove":
		// The app unpaired itself. Like a Mac that turns Touch ID off, it needs no passkey.
		c.mu.Lock()
		defer c.mu.Unlock()
		if err := c.removePhoneLocked(req.Phone, map[string]any{"by": "phone"}); err != nil {
			return 500, errBody("%v", err)
		}
		return 200, struct{}{}
	}
	return 404, errBody("a phone cannot ask for that")
}

// phoneEnrol takes the keys of the phone that scanned a pairing code. The code's token works
// once; the call is signed by the device key it offers, and the approval key signs once too, so
// both are keys the app can use.
func (c *Core) phoneEnrol(req *channel.Request) (int, any) {
	var in wire.PhoneEnrol
	if err := decodeStrict(req.Body, &in); err != nil {
		return 400, errBody("bad request body: %v", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	pair := c.pairings[req.Phone]
	got := sha256.Sum256(in.Token)
	if pair == nil || c.now().After(pair.expires) || subtle.ConstantTimeCompare(got[:], pair.tokenHash[:]) != 1 {
		return 403, errBody("this pairing code is used up or older than ten minutes; ask for a new one at the Mac: sudo secondkey admin phone add NAME")
	}
	if _, err := wire.TouchIDKey(in.PublicKey); err != nil {
		return 400, errBody("the phone's approval key is not a P-256 key")
	}
	if _, err := wire.TouchIDKey(in.DeviceKey); err != nil {
		return 400, errBody("the phone's device key is not a P-256 key")
	}
	if wire.TouchIDBoxKey(in.BoxKey) != nil {
		return 400, errBody("the phone's box key is not a P-256 key")
	}
	if bytes.Equal(in.PublicKey, in.BoxKey) || bytes.Equal(in.PublicKey, in.DeviceKey) || bytes.Equal(in.BoxKey, in.DeviceKey) {
		return 400, errBody("the phone's three keys must be three different keys")
	}
	if err := channel.Verify(in.DeviceKey, req); err != nil {
		return 401, errBody("%v", err)
	}
	if err := wire.VerifyPhoneEnrol(req.Phone, in.PublicKey, in.BoxKey, in.DeviceKey, in.Signature); err != nil {
		return 401, errBody("%v", err)
	}
	if c.st.Phones[req.Phone] != nil || len(c.st.Phones) >= wire.MaxPhones {
		return 409, errBody("a phone of this name is paired already")
	}
	p := &Phone{DeviceKey: bytes.Clone(in.DeviceKey), PublicKey: bytes.Clone(in.PublicKey), BoxKey: bytes.Clone(in.BoxKey), Added: c.now()}
	if err := c.log.Append("phone_added", map[string]any{"phone": req.Phone, "code": p.code()}); err != nil {
		return 500, errBody("audit log: %v", err)
	}
	delete(c.pairings, req.Phone)
	if c.st.Phones == nil {
		c.st.Phones = map[string]*Phone{}
	}
	c.st.Phones[req.Phone] = p
	c.broadcastLocked()
	if err := c.saveLocked(); err != nil {
		return 500, errBody("%v", err)
	}
	out := wire.PhoneStatus{Name: req.Phone, Code: passkey.ShortCode(p.code()), FullCode: p.code()}
	if box := c.mailboxLocked(); box != "" {
		out.Relay, out.Mailbox = c.pol.Broker.Relay, box
	}
	return 200, out
}

// phonePush takes the address Apple delivers notifications to this phone at, or forgets it.
// A phone may say so before a passkey allowed it; it is told of nothing until one has.
func (c *Core) phonePush(name string, body []byte) (int, any) {
	var in wire.PhonePush
	if err := decodeStrict(body, &in); err != nil {
		return 400, errBody("bad request body: %v", err)
	}
	if in.Address == "" {
		in.Env = ""
	} else if !wire.ValidPushAddress(in.Address) || (in.Env != wire.PushProduction && in.Env != wire.PushSandbox) {
		return 400, errBody("that is not an address Apple delivers notifications to; update the SecondKey app")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.st.Phones[name]
	if p == nil {
		return 401, errBody("this phone is not paired with this Mac any more")
	}
	if p.PushAddress == in.Address && p.PushEnv == in.Env {
		return 200, struct{}{}
	}
	// The log says that the phone is told, or no longer; the address is of no use to a reader.
	if (p.PushAddress == "") != (in.Address == "") {
		if err := c.log.Append("phone_notifications", map[string]any{"phone": name, "on": in.Address != ""}); err != nil {
			return 500, errBody("audit log: %v", err)
		}
	}
	p.PushAddress, p.PushEnv = in.Address, in.Env
	c.broadcastLocked()
	if err := c.saveLocked(); err != nil {
		return 500, errBody("%v", err)
	}
	return 200, struct{}{}
}

// PhonePushGone forgets a phone's address after the relay said Apple no longer knows it: the
// app was deleted, or its notifications were reset. The front end's word, and not trusted: at
// worst a lie stops notifications to a phone, which the front end can do anyway by not sending
// them. The app says its address again the next time it is opened.
func (c *Core) PhonePushGone(name, address string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.st.Phones[name]
	if p == nil || p.PushAddress == "" || p.PushAddress != address {
		return nil
	}
	if err := c.log.Append("phone_notifications", map[string]any{"phone": name, "on": false, "why": "Apple no longer knows the address"}); err != nil {
		return err
	}
	p.PushAddress, p.PushEnv = "", ""
	c.broadcastLocked()
	return c.saveLocked()
}

// wakeLocked is the phones to tell of a waiting unlock: those a passkey allowed whose app asked
// to be told. None when the policy turns the relay off.
func (c *Core) wakeLocked() []wire.PhoneWake {
	if c.pol.Broker.Relay == "" {
		return nil
	}
	var out []wire.PhoneWake
	for name, p := range c.st.Phones {
		if c.phoneAllowedLocked(p) && p.PushAddress != "" {
			out = append(out, wire.PhoneWake{Name: name, Address: p.PushAddress, Env: p.PushEnv})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// phoneNotReady is shown by the app as it is, so it says where the passkey step works and how
// to do it for every key at once.
const phoneNotReady = "this key's password is kept only with passkeys, and this phone has no copy of it yet. Approve this one with your passkey, which needs the Mac's network. On the Mac, secondkey phone ready gives the phone its copy of every such key"

// phoneCopyLocked is the key's half as Face ID on the phone can open it, if it can: nil with ok
// for a half the signer keeps.
func (c *Core) phoneCopyLocked(ek *EnclaveKey, name string, p *Phone) (held []byte, ok bool) {
	if len(ek.Secret) > 0 {
		return nil, true
	}
	box := ek.PhoneCopies[name]
	if len(box) == 0 || !bytes.Equal(ek.PhoneKeys[name], p.BoxKey) {
		return nil, false
	}
	return box, true
}

// handPhonesLocked locks a key's half to the box key of every phone a passkey allowed, for the
// moment the signer hands that half over to the passkeys and drops its own copy. It holds the
// half then and knows those keys, so nobody learns anything by it; without it such a phone
// could not approve the key until its next unlock, which only a passkey could approve. Only a
// half is ever locked this way, never a whole password. The Mac's agent makes the copies from
// the key's first unlock on, for the phones on its own list, and a copy for a phone that is
// not on that list opens nothing there.
func (c *Core) handPhonesLocked(agent, key string, half []byte) (copies, keys map[string][]byte, names []string, err error) {
	for name, p := range c.st.Phones {
		if !c.phoneAllowedLocked(p) {
			continue
		}
		box, err := sealbox.SealP256(p.BoxKey, wire.TouchIDHalfInfo(agent, key), half)
		if err != nil {
			return nil, nil, nil, err
		}
		if copies == nil {
			copies, keys = map[string][]byte{}, map[string][]byte{}
		}
		copies[name], keys[name] = box, bytes.Clone(p.BoxKey)
		names = append(names, name)
	}
	sort.Strings(names)
	return copies, keys, names, nil
}

// phoneCopiesLocked reads the copies an agent made for phones at a change of halves, keeping
// each only if it is locked to the box key a passkey allowed for that phone, as the agent says
// it locked to.
func (c *Core) phoneCopiesLocked(in *wire.KeyHalves) (copies, keys map[string][]byte, names []string) {
	if len(in.Phones) > wire.MaxPhones {
		return nil, nil, nil
	}
	for name, b64 := range in.Phones {
		p := c.allowedPhoneLocked(name)
		if p == nil || in.PhoneKeys[name] != base64.StdEncoding.EncodeToString(p.BoxKey) {
			continue
		}
		box, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(box) < sealbox.P256KeySize+16 || len(box) > 512 {
			continue
		}
		if _, err := sealbox.P256Ephemeral(box); err != nil {
			continue
		}
		if copies == nil {
			copies, keys = map[string][]byte{}, map[string][]byte{}
		}
		copies[name], keys[name] = box, bytes.Clone(p.BoxKey)
		names = append(names, name)
	}
	sort.Strings(names)
	return copies, keys, names
}

// phoneWaitingLocked finds a waiting unlock a phone may decide. An approval also needs the
// key's half to be within the phone's reach (ready); a denial does not.
func (c *Core) phoneWaitingLocked(name, id string, ready bool) (*Req, *Phone, int, error) {
	p := c.allowedPhoneLocked(name)
	if p == nil {
		return nil, nil, 403, errors.New("no passkey has allowed Face ID on this phone yet; allow it on the Passkeys page")
	}
	r := c.st.Requests[id]
	if r == nil || r.Mode != policy.ModeKey || c.pol.Agent(r.Agent) == nil {
		return nil, nil, 404, errors.New("no such request")
	}
	if r.Status != StatusPending {
		return nil, nil, 409, errors.New("this request is no longer pending")
	}
	ek := c.st.Keys[r.Key]
	if ek == nil || !ek.Confirmed || ek.Agent != r.Agent {
		return nil, nil, 409, errors.New("this key is not confirmed yet")
	}
	if _, ok := c.phoneCopyLocked(ek, name, p); ready && !ok {
		return nil, nil, 409, errors.New(phoneNotReady)
	}
	return r, p, 0, nil
}

// phoneListLocked is the unlocks that wait, as a phone is told of them: the facts their hash
// covers and whether this phone can approve each now. And how many new keys, certificate
// requests and logins without an unlock wait, which are matters for the approval site: the
// phone answers none of them. (It reads the keys and the Activity with calls of their own.)
func (c *Core) phoneListLocked(name string) wire.PhoneList {
	out := wire.PhoneList{Requests: []wire.PhoneWaiting{}}
	p := c.allowedPhoneLocked(name)
	if p == nil {
		return out
	}
	out.Times = wire.ShorterSteps()
	for _, r := range c.st.Requests {
		if r.Status != StatusPending || r.Mode != policy.ModeKey || c.pol.Agent(r.Agent) == nil {
			continue
		}
		ek := c.st.Keys[r.Key]
		if ek == nil || !ek.Confirmed || ek.Agent != r.Agent {
			continue
		}
		w := wire.PhoneWaiting{Request: wire.PhoneRequestOf(requestFacts(r))}
		if _, w.Ready = c.phoneCopyLocked(ek, name, p); !w.Ready {
			w.Why = phoneNotReady
		}
		out.Requests = append(out.Requests, w)
	}
	sort.Slice(out.Requests, func(i, j int) bool {
		a, b := &out.Requests[i].Request, &out.Requests[j].Request
		if a.Created != b.Created {
			return a.Created < b.Created
		}
		return a.ID < b.ID
	})
	// What only the approval site answers, as numbers: the phone answers none of it.
	n := c.waitingLocked()
	out.KeysWaiting, out.SiteRequests, out.Findings = n.KeysWaiting, n.SiteRequests, n.Findings
	// The keys' name, so that one wait on the list hears that they changed too.
	out.KeysHave = c.phoneKeysLocked(name).Have
	h := sha256.New()
	for _, w := range out.Requests {
		fmt.Fprintf(h, "%s %t\n", w.Request.ID, w.Ready)
	}
	if out.KeysWaiting > 0 {
		fmt.Fprintf(h, "keys %d\n", out.KeysWaiting)
	}
	if out.SiteRequests > 0 {
		fmt.Fprintf(h, "site %d\n", out.SiteRequests)
	}
	if out.Findings > 0 {
		fmt.Fprintf(h, "findings %d\n", out.Findings)
	}
	fmt.Fprintf(h, "keys %s\n", out.KeysHave)
	out.Have = hex.EncodeToString(h.Sum(nil)[:8])
	return out
}

// Waiting is how many of each sort wait, for the front end to take a phone's notification back
// once the last of a sort is gone. Numbers only, as a phone is told them.
func (c *Core) Waiting() wire.Waiting {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.waitingLocked()
}

func (c *Core) waitingLocked() wire.Waiting {
	var n wire.Waiting
	for _, r := range c.st.Requests {
		if r.Status != StatusPending || c.pol.Agent(r.Agent) == nil {
			continue
		}
		if r.Mode == policy.ModeKey {
			n.Unlocks++
		} else {
			n.SiteRequests++
		}
	}
	for key, ek := range c.st.Keys {
		if pk := c.pol.Key(key); !ek.Confirmed && pk != nil && pk.Agent == ek.Agent {
			n.KeysWaiting++
		}
	}
	for _, f := range c.st.Findings {
		if f.Dismissed == "" {
			n.Findings++
		}
	}
	return n
}

// phoneList answers at once when the list is not the one the phone has, and otherwise when it
// changes or the wait is over.
func (c *Core) phoneList(ctx context.Context, name, have string, wait time.Duration) (int, any) {
	return 200, waitForChange(ctx, c, have, wait, func() (wire.PhoneList, string) {
		out := c.phoneListLocked(name)
		return out, out.Have
	})
}

// phoneChallenge issues the nonce for Face ID to approve one waiting unlock on all its servers
// or fewer of them, for the time asked or a shorter one, or to deny it. A new challenge for a
// request replaces the one this phone had before, so a face spent on the old text decides
// nothing. Fewer servers are written into the text as the approval pages write them, so the
// Mac that asked reads them from what Face ID signed, never from the broker.
func (c *Core) phoneChallenge(name string, body []byte) (int, any) {
	var in wire.PhoneChallengeAsk
	if err := decodeStrict(body, &in); err != nil {
		return 400, errBody("bad request body: %v", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	key := phoneNonceKey(in.ID, name)
	delete(c.phoneNonces, key)
	r, p, status, err := c.phoneWaitingLocked(name, in.ID, !in.Deny)
	if err != nil {
		return status, errBody("%v", err)
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return 500, errBody("%v", err)
	}
	n := &touchIDNonce{nonce: nonce, expires: c.now().Add(2 * time.Minute), dur: r.Duration, deny: in.Deny}
	if in.Deny {
		if len(in.Hosts) > 0 {
			return 400, errBody("a denial is for the whole request, not for some of its servers")
		}
		n.intent = wire.ApproveIntent("deny", r.ID, requestHash(r), r.Duration, nil)
	} else {
		if n.dur, err = shorterTime(r, in.Seconds); err != nil {
			return 400, errBody("%v", err)
		}
		if n.hosts, err = wire.FewerServers(r.Hosts, in.Hosts); err != nil {
			return 400, errBody("%v", err)
		}
		n.intent = wire.ApproveIntent("approve", r.ID, requestHash(r), n.dur, n.hosts)
		if held, _ := c.phoneCopyLocked(c.st.Keys[r.Key], name, p); held != nil {
			if n.ephemeral, err = sealbox.P256Ephemeral(held); err != nil {
				return 500, errBody("this phone's copy of key %q is damaged; approve with your passkey", r.Key)
			}
		}
	}
	c.phoneNonces[key] = n
	return 200, wire.TouchIDChallenge{Intent: n.intent, Nonce: n.nonce, Expires: n.expires, Ephemeral: n.ephemeral}
}

// phoneSignedLocked checks Face ID's signature for a decision against the challenge issued for
// it. The nonce is taken back whatever the outcome, so a signature is tried once.
func (c *Core) phoneSignedLocked(name string, in *wire.PhoneDecision, deny bool) (*Req, *Phone, *touchIDNonce, int, error) {
	key := phoneNonceKey(in.ID, name)
	n := c.phoneNonces[key]
	delete(c.phoneNonces, key)
	r, p, status, err := c.phoneWaitingLocked(name, in.ID, !deny)
	if err != nil {
		return nil, nil, nil, status, err
	}
	proof := &in.Proof
	if n == nil || n.deny != deny || c.now().After(n.expires) || !bytes.Equal(n.nonce, proof.Nonce) {
		return nil, nil, nil, 409, errors.New("the Face ID prompt has expired; open the request again")
	}
	action := "approve"
	if deny {
		action = "deny"
	}
	// The request cannot have changed since, but the signature counts only for this record.
	if proof.Intent != n.intent || n.dur > r.Duration || n.intent != wire.ApproveIntent(action, r.ID, requestHash(r), n.dur, n.hosts) {
		return nil, nil, nil, 409, errors.New("the request changed; open it again")
	}
	if proof.Local == nil || !bytes.Equal(proof.Local.PublicKey, p.PublicKey) {
		return nil, nil, nil, 403, errors.New("that is not the Face ID key a passkey allowed for this phone")
	}
	if err := wire.VerifyTouchID(p.PublicKey, proof.Nonce, proof.Intent, proof.Local.Signature); err != nil {
		return nil, nil, nil, 403, errors.New("the Face ID signature does not check")
	}
	return r, p, n, 0, nil
}

func phoneEvidence(name string, p *Phone, proof *wire.Proof) map[string]any {
	return map[string]any{
		"face_id": p.code(), "phone": name, "intent": proof.Intent,
		"nonce": hex.EncodeToString(proof.Nonce), "signature": proof.Local.Signature,
	}
}

// phoneApprove releases the half on Face ID's signature: the half the signer keeps, locked to
// the request's one-time key, or, for a key kept only with passkeys, the copy the Mac's agent
// locked to the phone's box key, with the phone's answer for it. The signer can open neither.
func (c *Core) phoneApprove(name string, body []byte) (int, any) {
	var in wire.PhoneDecision
	if err := decodeStrict(body, &in); err != nil {
		return 400, errBody("bad request body: %v", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	r, p, n, status, err := c.phoneSignedLocked(name, &in, false)
	if err != nil {
		return status, errBody("%v", err)
	}
	held, _ := c.phoneCopyLocked(c.st.Keys[r.Key], name, p)
	if held != nil && (len(n.ephemeral) == 0 || !bytes.Equal(held[:sealbox.P256KeySize], n.ephemeral)) {
		return 409, errBody("the key's halves changed; open the request again")
	}
	if !wellAnswered(held, in.AnswerKey, in.Answer) {
		return 400, errBody("the approval came without what opens this phone's copy of the key's half; update the SecondKey app")
	}
	if err := c.takesAnswerLocked(r.Agent, in.AnswerKey); err != nil {
		return 409, errBody("%v", err)
	}
	evidence := phoneEvidence(name, p, &in.Proof)
	if held != nil {
		// Released below as the unlock's box: the signer cannot open it, nor the answer.
		evidence["copy"] = "phone"
		r.sealed, r.answerKey, r.answer = bytes.Clone(held), bytes.Clone(in.AnswerKey), bytes.Clone(in.Answer)
	}
	kept := &wire.Proof{Intent: in.Proof.Intent, Nonce: in.Proof.Nonce, Local: &wire.LocalAssertion{PublicKey: p.PublicKey, Signature: in.Proof.Local.Signature}}
	if len(n.hosts) > 0 {
		// The narrower choice Face ID signed: the grant and the audit log name only these.
		r.only = slices.Clone(n.hosts)
	}
	if _, err := c.grantLocked(r, wire.PhoneApprover(name), n.dur, "", evidence, kept); err != nil {
		return 500, errBody("%v", err)
	}
	return 200, struct{}{}
}

// phoneDeny denies a waiting unlock on Face ID's signature over the text a passkey signs to
// deny it.
func (c *Core) phoneDeny(name string, body []byte) (int, any) {
	var in wire.PhoneDecision
	if err := decodeStrict(body, &in); err != nil {
		return 400, errBody("bad request body: %v", err)
	}
	if len(in.AnswerKey) > 0 || len(in.Answer) > 0 {
		return 400, errBody("a denial opens nothing")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	r, p, _, status, err := c.phoneSignedLocked(name, &in, true)
	if err != nil {
		return status, errBody("%v", err)
	}
	if err := c.denyLocked(r, wire.PhoneApprover(name), phoneEvidence(name, p, &in.Proof)); err != nil {
		return 500, errBody("%v", err)
	}
	return 200, struct{}{}
}

// phoneLock ends every live unlock of one key of one Mac, on the device key's signature alone:
// the opened one not taken up yet too, as locking a key from its card on the pages does, and
// no other key's. Taking access away needs no face, as at the console it needs no passkey; the
// owner chose that, knowing that whoever holds the unlocked phone can lock every key. That
// stops work and opens nothing.
//
// The call is the phone's word and the broker's, not the Mac's: the Mac's agent locks when the
// broker no longer lists the unlock, at its next sync. A carrier may drop the call, or hold it
// back for up to the minute the signer takes a call's time within; a late lock could end an
// unlock approved in that minute, which only takes access away.
//
// The audit log has the call as the phone signed it before any unlock ends, so a reader can
// check that this phone's device key asked for this lock (phone_lock), and each unlock ended
// names "a tap on" the phone, never Face ID or a passkey.
func (c *Core) phoneLock(req *channel.Request) (int, any) {
	var in wire.PhoneLock
	if err := decodeStrict(req.Body, &in); err != nil {
		return 400, errBody("bad request body: %v", err)
	}
	if !wire.ValidName(in.Agent) || !wire.ValidName(in.Key) {
		return 400, errBody("a key or a Mac is named by letters, digits, dots, dashes and underscores")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.allowedPhoneLocked(req.Phone)
	if p == nil {
		return 403, errBody("no passkey has allowed this phone yet; allow it on the Passkeys page")
	}
	if pk := c.pol.Key(in.Key); pk == nil || pk.Agent != in.Agent || c.pol.Agent(in.Agent) == nil {
		return 404, errBody("there is no key %s on %s", in.Key, in.Agent)
	}
	var ids []string
	for _, g := range c.st.Grants {
		if g.Mode == policy.ModeKey && g.Key == in.Key && g.Agent == in.Agent && g.Parent == "" && c.liveLocked(g) {
			ids = append(ids, g.ID)
		}
	}
	sort.Strings(ids)
	if ids == nil {
		ids = []string{}
	}
	if err := c.log.Append("phone_lock", map[string]any{
		"phone": req.Phone, "code": p.code(), "agent": in.Agent, "key": in.Key, "grants": ids, "face_id": false,
		"device": phoneCallEvidence(p, req),
	}); err != nil {
		return 500, errBody("audit log: %v", err)
	}
	for _, id := range ids {
		if err := c.endWithLocked(id, wire.PhoneLocker(req.Phone), map[string]any{"phone": req.Phone}); err != nil {
			return 500, errBody("%v", err)
		}
	}
	return 200, wire.PhoneLocked{Ended: len(ids)}
}

// phoneCallEvidence is a phone's call as its device key signed it: with these a reader of the
// audit log can work channel.Request.SigningBytes out again and check the signature against the
// device key. The reply key is a one-time key and opens nothing now.
func phoneCallEvidence(p *Phone, req *channel.Request) map[string]any {
	return map[string]any{
		"device_key": p.DeviceKey, "op": req.Op, "body": string(req.Body), "ts": req.Time, "nonce": req.Nonce,
		"reply": req.Reply, "signature": req.Signature,
	}
}

// phoneBeginLocked writes the intent of allowing or removing a phone. Both name its keys by
// their whole hash, so the page cannot swap one phone's keys for another's.
func (c *Core) phoneBeginLocked(in *wire.UIRequest, ch *challenge) (int, any) {
	p := c.st.Phones[in.ID]
	if p == nil || p.code() != in.Code {
		return 409, errBody("that phone's keys have changed; reload the page")
	}
	ch.agent, ch.touchID = in.ID, wire.TouchIDHash(p.PublicKey, p.BoxKey)
	switch in.Action {
	case "allow_phone":
		if c.phoneAllowedLocked(p) {
			return 409, errBody("Face ID is already allowed on that phone")
		}
		ch.issued = c.now()
		ch.intent = wire.PhoneIntent(in.ID, p.PublicKey, p.BoxKey, ch.issued)
	case "remove_phone":
		ch.intent = "secondkey-intent-v1\nremove-face-id\n" + in.ID + "\n" + hex.EncodeToString(ch.touchID)
	}
	return 0, nil
}

func (c *Core) phoneFinishLocked(ch *challenge, who string, evidence map[string]any, proof *wire.Proof) (int, any) {
	p := c.st.Phones[ch.agent]
	if p == nil || !bytes.Equal(wire.TouchIDHash(p.PublicKey, p.BoxKey), ch.touchID) {
		return 409, errBody("that phone's keys have changed; reload the page")
	}
	switch ch.action {
	case "allow_phone":
		if c.phoneAllowedLocked(p) {
			return 409, errBody("Face ID is already allowed on that phone")
		}
		if err := c.log.Append("phone_allowed", map[string]any{"phone": ch.agent, "code": p.code(), "approver": who, "passkey": evidence}); err != nil {
			return 500, errBody("%v", err)
		}
		p.Allowed, p.AllowedBy, p.Proof = true, who, proof
	case "remove_phone":
		if err := c.removePhoneLocked(ch.agent, map[string]any{"approver": who, "passkey": evidence}); err != nil {
			return 500, errBody("%v", err)
		}
		return 200, struct{}{}
	}
	c.broadcastLocked()
	if err := c.saveLocked(); err != nil {
		return 500, errBody("%v", err)
	}
	return 200, struct{}{}
}
