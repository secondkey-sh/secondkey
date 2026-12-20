package signer

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/secondkey-sh/secondkey/internal/policy"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Touch ID on an agent's Mac, as a second way to approve an unlock. The local agent offers two
// keys from the Mac's chip: one signs approvals, the other (the box key) opens copies of halves.
// They count for nothing until a passkey allows them on the Passkeys page, over a challenge that
// names the agent and both whole keys. After that the signer releases a half on the signing
// key's signature over the same text a passkey signs to approve, with a nonce this signer issued
// for that request and takes back on first use.
//
// For a key whose half the signer keeps, that is the half, as for a passkey. For a key kept only
// with passkeys the signer cannot open any copy; what it releases is the copy the local agent
// locked to the Mac's box key at the key's last unlock (keyHalves), which only the Mac's chip,
// after Touch ID, can open. A key with no such copy yet needs the phone once.
//
// Touch ID may approve for the time asked or a shorter one of wire.ShorterTimes, each with its
// own text and nonce from here; a new challenge for a request replaces the one before, so a
// signature over the text of another time approves nothing. What it cannot do: approve for
// fewer servers, or approve anything but an unlock.

// TouchID is one agent's Touch ID key.
type TouchID struct {
	PublicKey []byte    `json:"public_key"`
	BoxKey    []byte    `json:"box_key,omitempty"`
	Offered   time.Time `json:"offered"`
	// Allowed: a passkey allowed this key, with this signature, which the agent checks too. It
	// counts only while that passkey is enrolled: read it through touchIDAllowedLocked.
	Allowed   bool        `json:"allowed,omitempty"`
	AllowedBy string      `json:"allowed_by,omitempty"`
	Proof     *wire.Proof `json:"proof,omitempty"`
}

// touchIDNonce is a challenge issued for Touch ID to approve one request.
type touchIDNonce struct {
	nonce   []byte
	intent  string
	expires time.Time
	// ephemeral: of the Touch ID copy the approval will release, for a key kept with passkeys.
	ephemeral []byte
	// dur: how long the approval is for, which intent names.
	dur time.Duration
	// deny: a phone's challenge to deny the request, not to approve it.
	deny bool
	// hosts: the fewer servers a phone's approval is for, which intent names; nil for all.
	// Touch ID on a Mac shows no list of servers, so its challenges never have any.
	hosts []string
}

// touchIDDuration is the time a Touch ID challenge is asked for: the request's own with no body,
// or one of the shorter times the pages offer. Never longer.
func touchIDDuration(r *Req, body []byte) (time.Duration, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return r.Duration, nil
	}
	var in wire.TouchIDFor
	if err := decodeStrict(body, &in); err != nil {
		return 0, fmt.Errorf("bad request body: %v", err)
	}
	d, err := shorterTime(r, in.Seconds)
	if err != nil {
		return 0, fmt.Errorf("Touch ID approves for %v", err)
	}
	return d, nil
}

// shorterTime is the time an approval without a passkey may be for: the request's own when
// seconds is 0, or one of the shorter times the pages offer. Never longer.
func shorterTime(r *Req, seconds int64) (time.Duration, error) {
	if seconds == 0 {
		return r.Duration, nil
	}
	d := time.Duration(seconds) * time.Second
	if seconds < 0 || d > r.Duration || !slices.Contains(wire.ShorterTimes(r.Duration), d) {
		return 0, fmt.Errorf("the time asked (%s) or one of the shorter times offered, never longer", r.Duration)
	}
	return d, nil
}

// TouchIDApprover is the approver's name on grants that Touch ID approved.
const TouchIDApprover = "Touch ID"

func decodeStrict(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// touchIDOffered records the key an agent's Mac offers. A different key replaces the one
// before, allowed or not: the Mac made a new one, and the old one is no longer its.
func (c *Core) touchIDOffered(agent string, body []byte) (int, any) {
	var in wire.TouchIDOffer
	if err := decodeStrict(body, &in); err != nil {
		return 400, errBody("bad request body: %v", err)
	}
	if _, err := wire.TouchIDKey(in.PublicKey); err != nil {
		return 400, errBody("%v", err)
	}
	if err := wire.TouchIDBoxKey(in.BoxKey); err != nil {
		return 400, errBody("%v; update the SecondKey app", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if old := c.st.TouchID[agent]; old != nil && bytes.Equal(old.PublicKey, in.PublicKey) && bytes.Equal(old.BoxKey, in.BoxKey) {
		return 200, c.touchIDViewLocked(old)
	}
	if err := c.log.Append("touch_id_offered", map[string]any{"agent": agent, "code": wire.TouchIDCode(in.PublicKey, in.BoxKey)}); err != nil {
		return 500, errBody("%v", err)
	}
	t := &TouchID{PublicKey: bytes.Clone(in.PublicKey), BoxKey: bytes.Clone(in.BoxKey), Offered: c.now()}
	c.st.TouchID[agent] = t
	c.dropTouchIDLocked(agent)
	c.broadcastLocked()
	if err := c.saveLocked(); err != nil {
		return 500, errBody("%v", err)
	}
	return 200, c.touchIDViewLocked(t)
}

func (c *Core) touchIDGet(agent string) (int, any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.st.TouchID[agent]
	if t == nil {
		return 404, errBody("this Mac has offered no Touch ID key")
	}
	return 200, c.touchIDViewLocked(t)
}

// touchIDWithdrawn: the Mac turned Touch ID off. Taking away a way to approve needs no passkey.
func (c *Core) touchIDWithdrawn(agent string) (int, any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.st.TouchID[agent]
	if t == nil {
		return 200, struct{}{}
	}
	if err := c.log.Append("touch_id_removed", map[string]any{"agent": agent, "code": wire.TouchIDCode(t.PublicKey, t.BoxKey), "by": "agent"}); err != nil {
		return 500, errBody("%v", err)
	}
	delete(c.st.TouchID, agent)
	c.dropTouchIDLocked(agent)
	c.broadcastLocked()
	if err := c.saveLocked(); err != nil {
		return 500, errBody("%v", err)
	}
	return 200, struct{}{}
}

// proofStandsLocked says whether the passkey that signed proof is still one of an approver's.
// What a passkey allowed ends with it: somebody whose passkey was taken away must not go on
// approving with the phone or the Mac it allowed.
func (c *Core) proofStandsLocked(proof *wire.Proof) bool {
	if proof == nil {
		return false
	}
	for name, keys := range c.st.Approvers {
		if c.pol.HasApprover(name) && slices.ContainsFunc(keys, func(k *Passkey) bool { return bytes.Equal(k.ID, proof.Assertion.CredentialID) }) {
			return true
		}
	}
	return false
}

// touchIDAllowedLocked says whether a passkey that still counts allowed the Mac's keys.
func (c *Core) touchIDAllowedLocked(t *TouchID) bool {
	return t.Allowed && c.proofStandsLocked(t.Proof)
}

// allowedByLocked is the phones and the Macs whose keys one of these passkeys allowed.
func (c *Core) allowedByLocked(keys []*Passkey) (phones, macs []string) {
	by := func(allowed bool, proof *wire.Proof) bool {
		return allowed && proof != nil && slices.ContainsFunc(keys, func(k *Passkey) bool { return bytes.Equal(k.ID, proof.Assertion.CredentialID) })
	}
	for name, p := range c.st.Phones {
		if by(p.Allowed, p.Proof) {
			phones = append(phones, name)
		}
	}
	for agent, t := range c.st.TouchID {
		if by(t.Allowed, t.Proof) {
			macs = append(macs, agent)
		}
	}
	slices.Sort(phones)
	slices.Sort(macs)
	return phones, macs
}

// disallowLocked takes back what removed passkeys allowed. The phones stay paired and the Macs'
// keys stay offered, so another passkey can allow them again.
func (c *Core) disallowLocked(phones, macs []string) {
	for _, name := range phones {
		p := c.st.Phones[name]
		p.Allowed, p.AllowedBy, p.Proof = false, "", nil
		c.dropPhoneLocked(name)
	}
	for _, agent := range macs {
		t := c.st.TouchID[agent]
		t.Allowed, t.AllowedBy, t.Proof = false, "", nil
		c.dropTouchIDLocked(agent)
	}
}

func (c *Core) touchIDViewLocked(t *TouchID) wire.TouchIDView {
	v := wire.TouchIDView{PublicKey: t.PublicKey, BoxKey: t.BoxKey, Code: wire.TouchIDCode(t.PublicKey, t.BoxKey), Allowed: c.touchIDAllowedLocked(t)}
	if v.Allowed {
		v.Proof = t.Proof
	}
	return v
}

// allowedTouchIDLocked is the agent's Touch ID keys, if a passkey allowed them.
func (c *Core) allowedTouchIDLocked(agent string) *TouchID {
	if t := c.st.TouchID[agent]; t != nil && c.touchIDAllowedLocked(t) && len(t.BoxKey) > 0 {
		return t
	}
	return nil
}

// touchIDCopyLocked is the key's half as Touch ID on its Mac can open it, if it can: nil with
// ok for a half the signer keeps.
func (c *Core) touchIDCopyLocked(ek *EnclaveKey) (held []byte, ok bool) {
	if len(ek.Secret) > 0 {
		return nil, true
	}
	t := c.allowedTouchIDLocked(ek.Agent)
	if t == nil || len(ek.TouchIDCopy) == 0 || !bytes.Equal(ek.TouchIDKey, t.BoxKey) {
		return nil, false
	}
	return ek.TouchIDCopy, true
}

// touchIDRequestLocked finds a request Touch ID may approve.
func (c *Core) touchIDRequestLocked(agent, id string) (*Req, *TouchID, int, error) {
	r := c.st.Requests[id]
	if r == nil || r.Agent != agent {
		return nil, nil, 404, errors.New("no such request")
	}
	if r.Status != StatusPending {
		return nil, nil, 409, errors.New("this request is no longer pending")
	}
	if r.Mode != policy.ModeKey {
		return nil, nil, 403, errors.New("Touch ID approves only unlocks of a key on the Mac")
	}
	t := c.st.TouchID[agent]
	if t != nil && c.touchIDAllowedLocked(t) && len(t.BoxKey) == 0 {
		return nil, nil, 403, errors.New("Touch ID on this Mac was set up by an older version; turn it off and on again in the app's settings")
	}
	if t = c.allowedTouchIDLocked(agent); t == nil {
		return nil, nil, 403, errors.New("no passkey has allowed Touch ID on this Mac yet; allow it on the Passkeys page")
	}
	ek := c.st.Keys[r.Key]
	if ek == nil || !ek.Confirmed {
		return nil, nil, 409, errors.New("this key is not confirmed yet")
	}
	if _, ok := c.touchIDCopyLocked(ek); !ok {
		return nil, nil, 409, errors.New("this key's password is kept only with passkeys, and Touch ID gets its copy at the key's next unlock: approve this one on your phone")
	}
	return r, t, 0, nil
}

// touchIDChallenge issues the nonce for Touch ID to approve one request on all its servers, for
// the time asked or a shorter one (body). Fewer servers is for the iPhone app or the pages,
// which list the servers to untick; the Touch ID window does not. It replaces any
// challenge issued before for the request, whatever its time.
func (c *Core) touchIDChallenge(agent, id string, body []byte) (int, any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, _, status, err := c.touchIDRequestLocked(agent, id)
	if err != nil {
		return status, errBody("%v", err)
	}
	dur, err := touchIDDuration(r, body)
	if err != nil {
		delete(c.touchIDNonces, r.ID)
		return 400, errBody("%v", err)
	}
	nonce := make([]byte, 32)
	rand.Read(nonce)
	n := &touchIDNonce{
		nonce:   nonce,
		intent:  wire.ApproveIntent("approve", r.ID, requestHash(r), dur, nil),
		expires: c.now().Add(2 * time.Minute),
		dur:     dur,
	}
	if held, _ := c.touchIDCopyLocked(c.st.Keys[r.Key]); held != nil {
		if n.ephemeral, err = sealbox.P256Ephemeral(held); err != nil {
			return 500, errBody("the Touch ID copy of key %q is damaged; approve on your phone", r.Key)
		}
	}
	c.touchIDNonces[r.ID] = n
	return 200, wire.TouchIDChallenge{Intent: n.intent, Nonce: n.nonce, Expires: n.expires, Ephemeral: n.ephemeral}
}

// touchIDApprove releases the half on Touch ID's signature. The nonce is taken back whatever
// the outcome, so a signature is tried once.
func (c *Core) touchIDApprove(agent, id string, body []byte) (int, any) {
	var proof wire.Proof
	if err := decodeStrict(body, &proof); err != nil {
		return 400, errBody("bad request body: %v", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.touchIDNonces[id]
	delete(c.touchIDNonces, id)
	r, t, status, err := c.touchIDRequestLocked(agent, id)
	if err != nil {
		return status, errBody("%v", err)
	}
	if n == nil || c.now().After(n.expires) || !bytes.Equal(n.nonce, proof.Nonce) {
		return 409, errBody("the Touch ID prompt has expired; open the request on the Mac again")
	}
	// The request cannot have changed since, but the signature counts only for this record.
	if proof.Intent != n.intent || n.dur > r.Duration || n.intent != wire.ApproveIntent("approve", r.ID, requestHash(r), n.dur, nil) {
		return 409, errBody("the request changed; open it on the Mac again")
	}
	if proof.Local == nil || !bytes.Equal(proof.Local.PublicKey, t.PublicKey) {
		return 403, errBody("that is not the Touch ID key a passkey allowed for this Mac")
	}
	if err := wire.VerifyTouchID(t.PublicKey, proof.Nonce, proof.Intent, proof.Local.Signature); err != nil {
		return 403, errBody("%v", err)
	}
	// The copy whose ephemeral key the chip was given; a change of halves since replaced it.
	held, _ := c.touchIDCopyLocked(c.st.Keys[r.Key])
	if held != nil && (len(n.ephemeral) == 0 || !bytes.Equal(held[:sealbox.P256KeySize], n.ephemeral)) {
		return 409, errBody("the key's halves changed; open the request on the Mac again")
	}
	evidence := map[string]any{
		"touch_id": wire.TouchIDCode(t.PublicKey, t.BoxKey), "intent": proof.Intent,
		"nonce": hex.EncodeToString(proof.Nonce), "signature": proof.Local.Signature,
	}
	if held != nil {
		// Released below as the unlock's box: the signer cannot open it, the Mac's chip can.
		evidence["copy"] = "touch_id"
		r.sealed = bytes.Clone(held)
	}
	kept := &wire.Proof{Intent: proof.Intent, Nonce: proof.Nonce, Local: &wire.LocalAssertion{PublicKey: t.PublicKey, Signature: proof.Local.Signature}}
	if _, err := c.grantLocked(r, TouchIDApprover, n.dur, "", evidence, kept); err != nil {
		return 500, errBody("%v", err)
	}
	return 200, c.viewLocked(r, false)
}

// dropTouchIDLocked forgets what an agent's Touch ID keys could open or approve: when they are
// replaced or removed, nothing made for them counts any more.
func (c *Core) dropTouchIDLocked(agent string) {
	for id := range c.touchIDNonces {
		if r := c.st.Requests[id]; r == nil || r.Agent == agent {
			delete(c.touchIDNonces, id)
		}
	}
	for _, ek := range c.st.Keys {
		if ek.Agent == agent {
			ek.TouchIDCopy, ek.TouchIDKey = nil, nil
		}
	}
	c.dropMacLocked(agent)
}

// touchIDLocked is what the Passkeys page shows of each Mac's Touch ID key.
func (c *Core) touchIDLocked() []wire.UITouchID {
	var out []wire.UITouchID
	for agent, t := range c.st.TouchID {
		if c.pol.Agent(agent) == nil {
			continue
		}
		out = append(out, wire.UITouchID{
			Agent: agent, Code: wire.TouchIDCode(t.PublicKey, t.BoxKey), Offered: t.Offered,
			Allowed: c.touchIDAllowedLocked(t), AllowedBy: t.AllowedBy,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Agent < out[j].Agent })
	return out
}

// touchIDBeginLocked writes the intent of allowing or removing a Mac's Touch ID key. Both name
// the key by its whole hash, so the page cannot swap one Mac's key for another's.
func (c *Core) touchIDBeginLocked(in *wire.UIRequest, ch *challenge) (int, any) {
	t := c.st.TouchID[in.ID]
	if t == nil || c.pol.Agent(in.ID) == nil || wire.TouchIDCode(t.PublicKey, t.BoxKey) != in.Code {
		return 409, errBody("that Mac's Touch ID key has changed; reload the page")
	}
	ch.agent, ch.touchID = in.ID, wire.TouchIDHash(t.PublicKey, t.BoxKey)
	switch in.Action {
	case "allow_touch_id":
		if c.touchIDAllowedLocked(t) {
			return 409, errBody("Touch ID is already allowed on that Mac")
		}
		if len(t.BoxKey) == 0 {
			return 409, errBody("that Mac's Touch ID was set up by an older version; turn it off and on again in the app's settings")
		}
		ch.issued = c.now()
		ch.intent = wire.TouchIDIntent(in.ID, t.PublicKey, t.BoxKey, ch.issued)
	case "remove_touch_id":
		ch.intent = "secondkey-intent-v1\nremove-touch-id\n" + in.ID + "\n" + hex.EncodeToString(ch.touchID)
	}
	return 0, nil
}

func (c *Core) touchIDFinishLocked(ch *challenge, who string, evidence map[string]any, proof *wire.Proof) (int, any) {
	t := c.st.TouchID[ch.agent]
	if t == nil || !bytes.Equal(wire.TouchIDHash(t.PublicKey, t.BoxKey), ch.touchID) {
		return 409, errBody("that Mac's Touch ID key has changed; reload the page")
	}
	code := wire.TouchIDCode(t.PublicKey, t.BoxKey)
	switch ch.action {
	case "allow_touch_id":
		if c.touchIDAllowedLocked(t) {
			return 409, errBody("Touch ID is already allowed on that Mac")
		}
		if err := c.log.Append("touch_id_allowed", map[string]any{"agent": ch.agent, "code": code, "approver": who, "passkey": evidence}); err != nil {
			return 500, errBody("%v", err)
		}
		t.Allowed, t.AllowedBy, t.Proof = true, who, proof
	case "remove_touch_id":
		if err := c.log.Append("touch_id_removed", map[string]any{"agent": ch.agent, "code": code, "approver": who, "passkey": evidence}); err != nil {
			return 500, errBody("%v", err)
		}
		delete(c.st.TouchID, ch.agent)
		c.dropTouchIDLocked(ch.agent)
	}
	c.broadcastLocked()
	if err := c.saveLocked(); err != nil {
		return 500, errBody("%v", err)
	}
	return 200, struct{}{}
}
