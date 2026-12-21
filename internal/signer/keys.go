package signer

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/policy"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Enclave keys.
//
// The agent machine holds a long-lived SSH key in its Secure Enclave. The chip uses it only
// with a password, and the password is split in two halves. The local agent keeps one beside
// the wrapped key. The broker keeps the other, either here (the signer keeps its half) or only
// as copies locked to passkeys. The broker's half leaves here only as a box encrypted to the
// one-time key of a request the approver signed, so the front end relays it without being able
// to read it, and it does nothing without the agent's half.
//
// The local agent picks new halves at every unlock, so a broker half that leaked stops being
// worth anything at the next one. Holding the halves is not holding access either way: they do
// nothing without the agent machine's chip.

const unlockSecretSize = 32

// EnclaveKey is what the signer keeps about one key.
type EnclaveKey struct {
	Name      string `json:"name"`
	Agent     string `json:"agent"`
	PublicKey string `json:"public_key"` // authorized_keys line, no comment
	// Secret is the broker's half in the clear, when the signer keeps it. Empty when it is kept
	// only as Wrapped copies: one per passkey, by the passkey's code, each locked to a key only
	// that passkey can derive for this SSH key. The signer cannot open those.
	//
	// Split says these hold a half. A key made before the split holds the whole password here
	// (and Wrapped copies are of the first version) until its next unlock, when the local agent
	// splits it.
	Secret  []byte            `json:"secret,omitempty"`
	Wrapped map[string][]byte `json:"wrapped,omitempty"`
	Split   bool              `json:"split,omitempty"`
	// TouchIDCopy: for a key kept with passkeys, one more copy of the half, locked to the box
	// key of the Mac's Touch ID (TouchIDKey), which the local agent made at the last change of
	// halves. The signer cannot open it either. Gone when the Mac's Touch ID keys change.
	TouchIDCopy []byte `json:"touch_id_copy,omitempty"`
	TouchIDKey  []byte `json:"touch_id_key,omitempty"`
	// MacCopies: the same for other Macs whose Touch ID this key's Mac accepts, by that Mac's
	// name, each locked to that Mac's box key (MacKeys).
	MacCopies map[string][]byte `json:"mac_copies,omitempty"`
	MacKeys   map[string][]byte `json:"mac_keys,omitempty"`
	// PhoneCopies: the same for the phones whose Face ID this key's Mac accepts, by the phone's
	// name, each locked to that phone's box key (PhoneKeys).
	PhoneCopies map[string][]byte `json:"phone_copies,omitempty"`
	PhoneKeys   map[string][]byte `json:"phone_keys,omitempty"`
	Created     time.Time         `json:"created"`
	Confirmed   bool              `json:"confirmed,omitempty"`
	ConfirmedBy string            `json:"confirmed_by,omitempty"`
	// LastUnlocked: when the broker last released its half for this key. For the pages, which
	// show the keys in use first.
	LastUnlocked time.Time `json:"last_unlocked,omitzero"`
}

// keptBy says who keeps the broker's half: the signer, or only the passkeys.
func keptBy(ek *EnclaveKey) string {
	if len(ek.Secret) > 0 {
		return "signer"
	}
	return "passkeys"
}

func fingerprint(line string) string {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(pub)
}

// keyUser is how a key grant names its users in the one user field grants have.
// keyUser is who a key logs in as, as an approval states and signs it: its users, or the users
// on each server where they differ.
func keyUser(k *policy.Key) string { return k.KeyUsers().String() }

// readyKeyLocked returns a key that may be unlocked: declared in the policy for this agent,
// created on the agent machine, and confirmed by an approver.
func (c *Core) readyKeyLocked(name, agent string) (*policy.Key, *EnclaveKey, error) {
	pk := c.pol.Key(name)
	if pk == nil || pk.Agent != agent {
		return nil, nil, fmt.Errorf("no key %q is declared for this agent", name)
	}
	ek := c.st.Keys[name]
	if ek == nil || ek.Agent != agent {
		return nil, nil, fmt.Errorf("key %q has not been created yet; run `secondkey key create %s` on the agent machine", name, name)
	}
	if !ek.Confirmed {
		return nil, nil, fmt.Errorf("key %q is waiting for an approver to confirm it", name)
	}
	return pk, ek, nil
}

func (c *Core) keyViewLocked(pk *policy.Key) wire.KeyView {
	users := pk.KeyUsers()
	v := wire.KeyView{
		Name: pk.Name, Agent: pk.Agent, Status: "missing", Users: users.Union(),
		MaxTTL: pk.Longest().String(), OpenOnly: pk.OpenOnly, UntilLocked: pk.UntilLocked, Hosts: []wire.HostAddr{},
	}
	if pk.Usual() > 0 {
		v.DefaultTTL = pk.Usual().String()
	}
	v.ByLabel = strings.Contains(pk.Hosts, "label:")
	for _, h := range c.st.Extra[pk.Name] {
		if base := c.base.Key(pk.Name); base == nil || !slices.Contains(base.HostNames, h.Name) {
			v.Added = append(v.Added, h.Name)
		}
	}
	for _, name := range pk.HostNames {
		ha := wire.HostAddr{Name: name}
		if h := c.pol.Host(name); h != nil {
			ha.Address, ha.Port = h.Address, h.Port
		}
		if users.PerServer() {
			ha.Users = users.For(name)
		}
		v.Hosts = append(v.Hosts, ha)
	}
	if ek := c.st.Keys[pk.Name]; ek != nil && ek.Agent == pk.Agent {
		v.Status, v.PublicKey, v.Fingerprint, v.Created = "unconfirmed", ek.PublicKey, fingerprint(ek.PublicKey), ek.Created
		if ek.Confirmed {
			v.Status = "ready"
			// Only a key an approver has confirmed: the line is what the agent machine puts on
			// the servers, and it must be the key whose code the approver compared.
			v.Authorized, _ = c.authorizedLocked(pk, ek.PublicKey)
		}
		v.Kept, v.Split = keptBy(ek), ek.Split
		if c.allowedTouchIDLocked(ek.Agent) != nil {
			_, v.TouchID = c.touchIDCopyLocked(ek)
		}
		if v.Kept == "passkeys" {
			v.Holders = map[string]string{}
			for code, pub := range c.holdersLocked(pk.Name) {
				v.Holders[code] = base64.StdEncoding.EncodeToString(pub)
			}
			for name, p := range c.st.Phones {
				if _, ok := c.phoneCopyLocked(ek, name, p); ok && c.phoneAllowedLocked(p) {
					// Both ways of writing the code: a Mac from before codes had five groups
					// looks for three.
					v.Phones = append(v.Phones, p.code(), passkey.ShortCode(p.code()))
				}
			}
			slices.Sort(v.Phones)
		}
	}
	return v
}

func (c *Core) keyViewsLocked(agent string) []wire.KeyView {
	out := []wire.KeyView{}
	for i := range c.pol.Keys {
		if agent == "" || c.pol.Keys[i].Agent == agent {
			out = append(out, c.keyViewLocked(&c.pol.Keys[i]))
		}
	}
	return out
}

func (c *Core) boxPublic() string {
	return base64.StdEncoding.EncodeToString(c.box.PublicKey().Bytes())
}

func (c *Core) listKeys(agent string) (int, any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return 200, wire.KeyList{Box: c.boxPublic(), Keys: c.keyViewsLocked(agent), Name: c.st.Names[agent]}
}

// createKey records a key the agent machine has just made, with the broker's half of its
// password. The key can do nothing until an approver confirms it with a passkey.
func (c *Core) createKey(agent string, body []byte) (int, any) {
	var in wire.KeyCreate
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return 400, errBody("bad request body: %v", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	pk := c.pol.Key(in.Name)
	if pk == nil || pk.Agent != agent {
		return 403, errBody("no key %q is declared for this agent in the policy file", in.Name)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(in.PublicKey))
	if err != nil || pub.Type() != ssh.KeyAlgoECDSA256 {
		return 400, errBody("public_key must be a plain ecdsa-sha2-nistp256 key")
	}
	box, err := base64.StdEncoding.DecodeString(in.Sealed)
	if err != nil {
		return 400, errBody("bad sealed secret")
	}
	secret, err := sealbox.Open(c.box, wire.EnrolInfo(agent, in.Name), box)
	if err != nil || len(secret) != unlockSecretSize {
		return 400, errBody("the unlock secret does not open with this signer's box key; check signer_box in the agent's config")
	}
	old := c.st.Keys[in.Name]
	if old != nil && old.Confirmed && !in.Rotate {
		return 409, errBody("key %q already exists; use `secondkey key rotate %s` to replace it", in.Name, in.Name)
	}
	ek := &EnclaveKey{
		Name: in.Name, Agent: agent, PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
		Secret: secret, Created: c.now(), Split: in.Split,
	}
	// A key that replaces one kept with passkeys stays with those passkeys: its half is locked
	// to them here and now, and the clear copy is dropped. A whole password, from a local agent
	// that does not split, stays with the signer until that agent is upgraded.
	var phones []string
	if old != nil && len(old.Secret) == 0 && in.Split {
		if wrapped, err := c.wrapForPasskeysLocked(in.Name, secret); err != nil {
			return 500, errBody("%v", err)
		} else if len(wrapped) > 0 {
			// The phones a passkey allowed get their copy now too, while the half is here.
			if ek.PhoneCopies, ek.PhoneKeys, phones, err = c.handPhonesLocked(agent, in.Name, secret); err != nil {
				return 500, errBody("%v", err)
			}
			ek.Wrapped, ek.Secret = wrapped, nil
		}
	}
	data := map[string]any{"key": ek.Name, "agent": agent, "fingerprint": fingerprint(ek.PublicKey), "public_key": ek.PublicKey, "split": ek.Split, "kept": keptBy(ek)}
	if len(phones) > 0 {
		data["phones"] = phones
	}
	event := "key_created"
	if old != nil {
		event, data["replaces"] = "key_rotated", fingerprint(old.PublicKey)
	}
	if err := c.log.Append(event, data); err != nil {
		return 500, errBody("audit log: %v", err)
	}
	if err := c.endKeyLocked(in.Name, "key replaced"); err != nil {
		return 500, errBody("%v", err)
	}
	c.st.Keys[in.Name] = ek
	c.broadcastLocked()
	if err := c.saveLocked(); err != nil {
		return 500, errBody("%v", err)
	}
	return 200, c.keyViewLocked(pk)
}

// endKeyLocked ends every live grant and cancels every pending request for a key.
func (c *Core) endKeyLocked(name, by string) error {
	for _, r := range c.st.Requests {
		if r.Key == name && (r.Status == StatusPending || r.Status == StatusApproved) {
			if err := c.endLocked(r.ID, by, nil); err != nil {
				return err
			}
		}
	}
	for _, g := range c.st.Grants {
		if g.Key == name && g.Open && g.live(c.now()) {
			if err := c.endLocked(g.ID, by, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *Core) deleteKey(agent, name string) (int, any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ek := c.st.Keys[name]
	if ek == nil || ek.Agent != agent {
		return 404, errBody("no such key")
	}
	if err := c.log.Append("key_deleted", map[string]any{"key": name, "agent": agent, "fingerprint": fingerprint(ek.PublicKey)}); err != nil {
		return 500, errBody("audit log: %v", err)
	}
	if err := c.endKeyLocked(name, "key deleted"); err != nil {
		return 500, errBody("%v", err)
	}
	delete(c.st.Keys, name)
	c.broadcastLocked()
	if err := c.saveLocked(); err != nil {
		return 500, errBody("%v", err)
	}
	return 200, struct{}{}
}

// keySigned records that the local agent says it signed a login. It is the agent machine's own
// account of itself: a hostile one stays silent, and the hosts' logs are the witness that counts.
func (c *Core) keySigned(agent, name string, body []byte) (int, any) {
	var in wire.KeySigned
	if err := json.Unmarshal(body, &in); err != nil {
		return 400, errBody("bad request body")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	g := c.st.Grants[in.Grant]
	if g == nil || g.Agent != agent || g.Key != name || g.Open {
		return 404, errBody("no such grant")
	}
	data := map[string]any{"grant": g.ID, "key": name, "agent": agent, "live": c.liveLocked(g)}
	// Host and user are the agent machine's claim; keep them only if they are plain names.
	if userRE.MatchString(in.Host) {
		data["host"] = in.Host
	}
	if userRE.MatchString(in.User) {
		data["user"] = in.User
	}
	if err := c.log.Append("key_signature", data); err != nil {
		return 500, errBody("audit log: %v", err)
	}
	g.Logins++
	if h, ok := data["host"].(string); ok {
		u, _ := data["user"].(string)
		c.st.LastLogin[h] = &LoginMark{Time: c.now(), Key: name, User: u}
	}
	c.broadcastLocked()
	_ = c.saveLocked()
	return 200, struct{}{}
}

// sealLocked releases the broker's half of a key's password for a grant: encrypted to the
// one-time key that the approved request carried, and recorded before it leaves.
func (c *Core) sealLocked(g *Grant) error {
	_, ek, err := c.readyKeyLocked(g.Key, g.Agent)
	if err != nil {
		return err
	}
	if fingerprint(ek.PublicKey) != g.Fingerprint {
		return fmt.Errorf("key %q was replaced after this request was made", g.Key)
	}
	box := g.Sealed // kept with passkeys: the approver's browser locked it for the agent already
	if p := c.st.Grants[g.Parent]; len(box) == 0 && p != nil && len(p.Sealed) > 0 {
		box = p.Sealed // under an unlock the approver started: locked then, to this same recipient
	}
	if len(box) == 0 {
		if len(ek.Secret) == 0 {
			return fmt.Errorf("the password of key %q is kept only with passkeys; the approval has to come from a device that holds one", g.Key)
		}
		if box, err = sealbox.Seal(g.Recipient, wire.UnlockInfo(g.Recipient, g.Key), ek.Secret); err != nil {
			return err
		}
	}
	if err := c.log.Append("secret_released", map[string]any{
		"grant": g.ID, "key": g.Key, "fingerprint": g.Fingerprint, "agent": g.Agent,
		"approver": g.Approver, "recipient": g.Recipient, "ends": g.End.UTC(),
	}); err != nil {
		return err
	}
	g.Sealed = box
	ek.LastUnlocked = c.now()
	c.openWindowLocked(g)
	return c.saveLocked()
}

// holdersLocked lists every approver passkey that can hold the broker's half of a key: code →
// the public key it derives for that key.
func (c *Core) holdersLocked(key string) map[string][]byte {
	out := map[string][]byte{}
	for _, a := range c.pol.Approvers {
		for _, p := range c.st.Approvers[a.Name] {
			if pub := p.BoxKeys[key]; len(pub) == sealbox.PublicKeySize {
				out[passkey.Fingerprint(&p.Credential)] = pub
			}
		}
	}
	return out
}

// wrapForPasskeysLocked locks the broker's half of a key to every passkey that can hold it.
func (c *Core) wrapForPasskeysLocked(name string, half []byte) (map[string][]byte, error) {
	out := map[string][]byte{}
	for code, pub := range c.holdersLocked(name) {
		box, err := sealbox.Seal(pub, wire.HalfInfo(name), half)
		if err != nil {
			return nil, err
		}
		out[code] = box
	}
	return out, nil
}

// unlockForLocked is what an approver's browser needs to release a half the signer cannot
// open: the copies locked to this approver's passkeys, and where it is to go.
func (c *Core) unlockForLocked(approver string, ek *EnclaveKey, recipient []byte) (*wire.UIUnlock, error) {
	u := &wire.UIUnlock{
		Key: ek.Name, Recipient: base64.StdEncoding.EncodeToString(recipient),
		Wrapped: map[string]string{}, Salt: wire.PRFSalt(ek.Name), Half: ek.Split,
	}
	if !ek.Split {
		u.Salt = wire.PRFSaltV1 // a whole password, locked the first way; split at this unlock
	}
	for _, p := range c.st.Approvers[approver] {
		if box := ek.Wrapped[passkey.Fingerprint(&p.Credential)]; len(box) > 0 {
			u.Wrapped[base64.StdEncoding.EncodeToString(p.ID)] = base64.StdEncoding.EncodeToString(box)
		}
	}
	if len(u.Wrapped) == 0 {
		return nil, fmt.Errorf("none of your passkeys holds the password of key %q. On the first page, \"Let this passkey hold a copy\" gives one a copy at the key's next unlock", ek.Name)
	}
	return u, nil
}

// keyHalves takes new halves from the local agent: chosen while the key is unlocked, so the
// agent held the whole password and could split it again. The broker's old half is worth
// nothing afterwards, wherever it went.
func (c *Core) keyHalves(agent, name string, body []byte) (int, any) {
	var in wire.KeyHalves
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return 400, errBody("bad request body: %v", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ek, err := c.readyKeyLocked(name, agent)
	if err != nil {
		return 404, errBody("%v", err)
	}
	if fingerprint(ek.PublicKey) != in.Fingerprint {
		return 409, errBody("key %q was replaced", name)
	}
	// Only under an unlock that an approver granted and that is still live.
	g := c.st.Grants[in.Grant]
	if g == nil || g.Agent != agent || g.Key != name || g.Open || !c.liveLocked(g) {
		return 403, errBody("new halves are taken only while the key is unlocked")
	}
	// An unlock the approver started from the page, other than the one this is under, holds a
	// box the browser locked with the old half. It could not open the key any more, so it ends
	// here, in the open, rather than fail later on the Mac. (The local agent picks such an
	// unlock up only when it holds no other, so this is one it declined or has not reached.)
	var stale []string
	for _, o := range c.st.Grants {
		if o.Key == name && o.Open && len(o.Sealed) > 0 && c.liveLocked(o) && o.ID != g.Parent {
			stale = append(stale, o.ID)
		}
	}
	data := map[string]any{"key": name, "agent": agent, "grant": g.ID, "fingerprint": in.Fingerprint, "was_split": ek.Split}
	if len(ek.Secret) > 0 {
		box, err := base64.StdEncoding.DecodeString(in.Sealed)
		if err != nil || len(in.Copies) > 0 {
			return 400, errBody("the signer keeps this key's half: send it sealed to the signer's box key")
		}
		half, err := sealbox.Open(c.box, wire.HalvesInfo(agent, name), box)
		if err != nil || len(half) != unlockSecretSize {
			return 400, errBody("the new half does not open with this signer's box key; check signer_box in the agent's config")
		}
		data["kept"] = "signer"
		if err := c.log.Append("key_halves_changed", data); err != nil {
			clear(half)
			return 500, errBody("audit log: %v", err)
		}
		clear(ek.Secret)
		ek.Secret = half
		ek.TouchIDCopy, ek.TouchIDKey = nil, nil
		ek.MacCopies, ek.MacKeys = nil, nil
		ek.PhoneCopies, ek.PhoneKeys = nil, nil
	} else {
		holders := c.holdersLocked(name)
		if len(in.Copies) == 0 || len(in.Copies) != len(holders) || len(in.Holders) != len(holders) {
			return 409, errBody("the passkeys that hold this key changed; the halves change at a later unlock")
		}
		copies := map[string][]byte{}
		for code, pub := range holders {
			box, err := base64.StdEncoding.DecodeString(in.Copies[code])
			if err != nil || len(box) < sealbox.PublicKeySize+16 || len(box) > 512 {
				return 409, errBody("the passkeys that hold this key changed; the halves change at a later unlock")
			}
			// The agent says which key it locked to; it must be the one recorded here, or
			// somebody on the way swapped it and the copy would open for them alone.
			if in.Holders[code] != base64.StdEncoding.EncodeToString(pub) {
				return 409, errBody("the passkey keys the agent was given are not the ones the signer holds; nothing changed")
			}
			copies[code] = box
		}
		codes := make([]string, 0, len(copies))
		for code := range copies {
			codes = append(codes, code)
		}
		slices.Sort(codes)
		data["kept"], data["passkeys"] = "passkeys", codes
		// The Touch ID copy is kept only if locked to the box key a passkey allowed, as the
		// agent says it locked to. Otherwise the key goes on without one: Touch ID cannot
		// approve it, the phone can.
		var touch []byte
		if t := c.allowedTouchIDLocked(agent); t != nil && in.TouchID != "" && in.TouchIDKey == base64.StdEncoding.EncodeToString(t.BoxKey) {
			box, err := base64.StdEncoding.DecodeString(in.TouchID)
			if err == nil && len(box) >= sealbox.P256KeySize+16 && len(box) <= 512 {
				if _, err := sealbox.P256Ephemeral(box); err == nil {
					touch = box
					data["touch_id"] = wire.TouchIDCode(t.PublicKey, t.BoxKey)
				}
			}
		}
		macCopies, macKeys, macNames := c.macCopiesLocked(agent, &in)
		if len(macNames) > 0 {
			data["macs"] = macNames
		}
		phoneCopies, phoneKeys, phoneNames := c.phoneCopiesLocked(&in)
		if len(phoneNames) > 0 {
			data["phones"] = phoneNames
		}
		if err := c.log.Append("key_halves_changed", data); err != nil {
			return 500, errBody("audit log: %v", err)
		}
		ek.Wrapped = copies
		ek.MacCopies, ek.MacKeys = macCopies, macKeys
		ek.PhoneCopies, ek.PhoneKeys = phoneCopies, phoneKeys
		ek.TouchIDCopy, ek.TouchIDKey = touch, nil
		if touch != nil {
			ek.TouchIDKey = bytes.Clone(c.allowedTouchIDLocked(agent).BoxKey)
		}
	}
	ek.Split = true
	for _, id := range stale {
		if err := c.endLocked(id, "the key's halves changed, and this unlock was locked with the old half", nil); err != nil {
			return 500, errBody("%v", err)
		}
	}
	c.broadcastLocked()
	if err := c.saveLocked(); err != nil {
		return 500, errBody("%v", err)
	}
	return 200, c.keyViewLocked(c.pol.Key(name))
}

// refusedBy is who ended a grant the local agent would not unlock under, as the log says it.
const refusedBy = "the agent machine, which refused the unlock"

// keyRefused records that the local agent would not unlock under a grant: it checked the
// approval for itself and did not accept it, or could not use what it was sent. The grant ends
// here, and with it the unlock the approver started above it, so the pages do not show a key as
// unlocked that is not. This only ever takes access away.
func (c *Core) keyRefused(agent, name string, body []byte) (int, any) {
	var in wire.KeyRefused
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return 400, errBody("bad request body: %v", err)
	}
	// Fixed codes only: the pages turn them into sentences, and no other text gets that far.
	if !slices.Contains(wire.RefusedReasons, in.Reason) {
		return 400, errBody("unknown reason for refusing an unlock")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	g := c.st.Grants[in.Grant]
	if g == nil || g.Agent != agent || g.Key != name || g.Mode != policy.ModeKey {
		return 404, errBody("no such grant")
	}
	if g.Refused != "" {
		return 200, struct{}{} // said before; one entry in the log is enough
	}
	if in.Reason == wire.RefusedNoProof && !c.liveLocked(g) {
		// The unlock had ended before the Mac fetched it, so the Mac was given no signature. There
		// is nothing to refuse, and the history must not say that the Mac did.
		return 200, struct{}{}
	}
	data := map[string]any{"grant": g.ID, "key": name, "agent": agent, "reason": in.Reason}
	parent := c.st.Grants[g.Parent]
	if parent != nil && !parent.Open {
		parent = nil
	}
	if parent != nil {
		data["under"] = parent.ID
	}
	if err := c.log.Append("unlock_refused", data); err != nil {
		return 500, errBody("audit log: %v", err)
	}
	g.Refused = in.Reason
	// Ending an opened grant ends what was taken under it as well.
	if err := c.endLocked(g.ID, refusedBy, nil); err != nil {
		return 500, errBody("%v", err)
	}
	if parent != nil {
		parent.Refused = in.Reason
		if err := c.endLocked(parent.ID, refusedBy, nil); err != nil {
			return 500, errBody("%v", err)
		}
	}
	return 200, struct{}{}
}

// keyRecipient records where a key's local agent wants the next password sent.
func (c *Core) keyRecipient(agent, name string, body []byte) (int, any) {
	var in struct {
		Recipient string `json:"recipient"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return 400, errBody("bad request body")
	}
	pub, err := base64.StdEncoding.DecodeString(in.Recipient)
	if err != nil || len(pub) != sealbox.PublicKeySize {
		return 400, errBody("recipient must be a one-time X25519 public key")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if pk := c.pol.Key(name); pk == nil || pk.Agent != agent {
		return 404, errBody("no such key")
	}
	c.st.Recipients[name] = pub
	if err := c.saveLocked(); err != nil {
		return 500, errBody("%v", err)
	}
	return 200, struct{}{}
}

// ---- console ----

// Keys lists every declared key.
func (c *Core) Keys() []wire.KeyView {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.keyViewsLocked("")
}

// BoxPublic is the public key agent machines encrypt unlock secrets to. It is pinned in their
// config so the front end cannot swap it for its own.
func (c *Core) BoxPublic() string { return c.boxPublic() }

// KeyAuthorized returns the authorized_keys line for a key, with the options the policy sets.
func (c *Core) KeyAuthorized(name string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	pk := c.pol.Key(name)
	if pk == nil {
		return "", fmt.Errorf("no key %q in the policy file", name)
	}
	ek := c.st.Keys[name]
	if ek == nil {
		return "", fmt.Errorf("key %q has not been created on the agent machine yet", name)
	}
	return c.authorizedLocked(pk, ek.PublicKey)
}

// authorizedLocked is the authorized_keys line for a key with this public key.
func (c *Core) authorizedLocked(pk *policy.Key, pub string) (string, error) {
	ag := c.pol.Agent(pk.Agent)
	if ag == nil {
		return "", fmt.Errorf("agent %q is not in the policy file", pk.Agent)
	}
	// No from=, whatever the agent's source_addresses say (they tie its certificates): the key
	// cannot leave its machine's chip, so it works from that machine only, at any address. A
	// list of addresses added nothing to that and refused the Mac whenever a router or a VPN
	// showed it from somewhere new.
	return fmt.Sprintf(`%s %s %s`, pk.Options, pub, wire.KeyMark(pk.Name, ag.Name, ag.Key.Marshal())), nil
}
