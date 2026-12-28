package signer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/policy"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Touch ID on one Mac approving an unlock another Mac asked for.
//
// A Mac's Touch ID keys, once a passkey allowed them (touchid.go), are an approver for every
// agent of this broker, as a passkey is. That is the signer's side only: the Mac that asked
// unlocks on such an approval only if a person at that Mac put the other Mac's keys on its own
// list, after comparing their code. The signer releases the half the same way it does on the
// Mac's own Touch ID: the half it keeps, locked to the request's one-time key, or, for a key
// kept only with passkeys, the copy the asking Mac's agent locked to the approving Mac's box key
// at the key's last unlock. That Mac's chip works out what opens the copy; that comes with the
// approval, locked to the request's one-time key, and is passed on unopened.

// maxMacCopies bounds how many other Macs a key keeps a copy for.
const maxMacCopies = 8

// macCopyLocked is the key's half as Touch ID on the Mac named approver can open it, if it
// can: nil with ok for a half the signer keeps.
func (c *Core) macCopyLocked(ek *EnclaveKey, approver string, t *TouchID) (held []byte, ok bool) {
	if len(ek.Secret) > 0 {
		return nil, true
	}
	box := ek.MacCopies[approver]
	if len(box) == 0 || !bytes.Equal(ek.MacKeys[approver], t.BoxKey) {
		return nil, false
	}
	return box, true
}

// macCopiesLocked reads the copies an agent made for other Macs at a change of halves, keeping
// each only if it is locked to the box key a passkey allowed for that Mac, as the agent says it
// locked to.
func (c *Core) macCopiesLocked(agent string, in *wire.KeyHalves) (copies, keys map[string][]byte, names []string) {
	if len(in.Macs) > maxMacCopies {
		return nil, nil, nil
	}
	for name, b64 := range in.Macs {
		t := c.allowedTouchIDLocked(name)
		if name == agent || c.pol.Agent(name) == nil || t == nil || in.MacKeys[name] != base64.StdEncoding.EncodeToString(t.BoxKey) {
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
		copies[name], keys[name] = box, bytes.Clone(t.BoxKey)
		names = append(names, name)
	}
	sort.Strings(names)
	return copies, keys, names
}

// macRequestLocked finds a request of another Mac that Touch ID on approver's Mac may approve.
func (c *Core) macRequestLocked(approver, id string) (*Req, *TouchID, int, error) {
	t := c.allowedTouchIDLocked(approver)
	if t == nil {
		return nil, nil, 403, errors.New("no passkey has allowed Touch ID on this Mac yet; allow it on the Passkeys page")
	}
	r := c.st.Requests[id]
	if r == nil || r.Agent == approver || r.Mode != policy.ModeKey || c.pol.Agent(r.Agent) == nil {
		return nil, nil, 404, errors.New("no such request")
	}
	if r.Status != StatusPending {
		return nil, nil, 409, errors.New("this request is no longer pending")
	}
	ek := c.st.Keys[r.Key]
	if ek == nil || !ek.Confirmed || ek.Agent != r.Agent {
		return nil, nil, 409, errors.New("this key is not confirmed yet")
	}
	if _, ok := c.macCopyLocked(ek, approver, t); !ok {
		return nil, nil, 409, errors.New(macNotReady)
	}
	return r, t, 0, nil
}

const macNotReady = "this key's password is kept only with passkeys, and this Mac gets its copy at the key's next unlock: approve this one with a passkey"

// approvalsLocked lists the requests of other Macs that wait, for approver's Mac to show.
func (c *Core) approvalsLocked(approver string) wire.ApprovalList {
	out := wire.ApprovalList{Requests: []wire.ApprovalView{}}
	t := c.allowedTouchIDLocked(approver)
	if t == nil {
		return out
	}
	for _, r := range c.st.Requests {
		if r.Status != StatusPending || r.Mode != policy.ModeKey || r.Agent == approver || c.pol.Agent(r.Agent) == nil {
			continue
		}
		ek := c.st.Keys[r.Key]
		if ek == nil || !ek.Confirmed || ek.Agent != r.Agent {
			continue
		}
		v := wire.ApprovalView{Request: c.viewLocked(r, false), Recipient: r.Recipient}
		if _, v.Ready = c.macCopyLocked(ek, approver, t); !v.Ready {
			v.Why = macNotReady
		}
		out.Requests = append(out.Requests, v)
	}
	sort.Slice(out.Requests, func(i, j int) bool { return out.Requests[i].Request.ID < out.Requests[j].Request.ID })
	out.Keys = c.macKeysLocked(approver, t)
	out.Times = wire.ShorterSteps()
	for _, a := range c.pol.Agents {
		if n := c.st.Names[a.Name]; n != "" && a.Name != approver {
			if out.Names == nil {
				out.Names = map[string]string{}
			}
			out.Names[a.Name] = n
		}
	}
	h := sha256.New()
	for _, v := range out.Requests {
		h.Write([]byte(v.Request.ID))
		if v.Ready {
			h.Write([]byte{1})
		}
		h.Write([]byte{0})
	}
	// The keys' state names the list too, so the Mac that waits hears of an unlock and a lock.
	// The seconds left are not part of it: they change all the time.
	for _, k := range out.Keys {
		fmt.Fprintf(h, "%s %s %t %t %t %s %q %q\n", k.Agent, k.Name, k.Ready, k.Online, k.Unlocked, k.By, k.Limited, k.Programs)
	}
	// A new name for a Mac changes the list too, so the approving Mac shows it soon.
	names := slices.Sorted(maps.Keys(out.Names))
	for _, a := range names {
		fmt.Fprintf(h, "name %s %q\n", a, out.Names[a])
	}
	out.Have = hex.EncodeToString(h.Sum(nil)[:8])
	return out
}

// setName keeps what the person called the agent's Mac, to be shown by. It is a label: the
// agent's name in the policy stays, and so does everything an approval signs. It is written to
// the audit log, as everything an agent changes at the broker is.
func (c *Core) setName(agent string, body []byte) (int, any) {
	var in wire.AgentName
	if err := decodeStrict(body, &in); err != nil {
		return 400, errBody("bad request body: %v", err)
	}
	in.Name = wire.PlainText(in.Name)
	if in.Name != "" && !wire.ValidDisplayName(in.Name) {
		return 400, errBody("a Mac's name is one line of at most %d characters, with no space at either end", wire.MaxDisplayName)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.st.Names[agent] == in.Name {
		return 200, struct{}{}
	}
	if err := c.log.Append("agent_named", map[string]any{"agent": agent, "name": in.Name}); err != nil {
		return 500, errBody("audit log: %v", err)
	}
	if c.st.Names == nil {
		c.st.Names = map[string]string{}
	}
	if in.Name == "" {
		delete(c.st.Names, agent)
	} else {
		c.st.Names[agent] = in.Name
	}
	c.broadcastLocked()
	if err := c.saveLocked(); err != nil {
		return 500, errBody("%v", err)
	}
	return 200, struct{}{}
}

// macKeysLocked is the confirmed keys of the other Macs and their state, for the app on
// approver's Mac to show. An iPhone is told the same state of every key (phonekeys.go). It tells that Mac which servers the others reach and when: a passkey
// allowed its Touch ID to approve for them, and what it may approve it may see. It gets names,
// never addresses, host keys or anything that unlocks.
func (c *Core) macKeysLocked(approver string, t *TouchID) []wire.MacKey {
	now := c.now()
	var out []wire.MacKey
	for i := range c.pol.Keys {
		pk := &c.pol.Keys[i]
		ek := c.st.Keys[pk.Name]
		if pk.Agent == approver || c.pol.Agent(pk.Agent) == nil || ek == nil || !ek.Confirmed || ek.Agent != pk.Agent {
			continue
		}
		k := wire.MacKey{Agent: pk.Agent, Name: pk.Name, Hosts: slices.Clone(pk.HostNames), Users: pk.KeyUsers().Union()}
		_, k.Ready = c.macCopyLocked(ek, approver, t)
		if seen, ok := c.seen[pk.Agent]; ok {
			k.Online = now.Sub(seen) < onlineWithin
		}
		u := c.keyUnlockLocked(pk, time.Time{})
		k.Unlocked, k.By, k.Limited, k.Programs = u.unlocked, u.by, u.limited, u.programs
		if k.Unlocked {
			k.Left = max(1, int64(u.ends.Sub(now)/time.Second))
		}
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Agent != out[j].Agent {
			return out[i].Agent < out[j].Agent
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// approvals answers at once when the list is not the one the caller has, and otherwise when it
// changes or the wait is over.
func (c *Core) approvals(ctx context.Context, approver, have string, wait time.Duration) (int, any) {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for {
		c.mu.Lock()
		out := c.approvalsLocked(approver)
		ch := c.changed
		c.mu.Unlock()
		if wait == 0 || out.Have != have {
			return 200, out
		}
		select {
		case <-ch:
		case <-deadline.C:
			wait = 0
		case <-ctx.Done():
			wait = 0
		}
	}
}

func macNonceKey(id, approver string) string { return id + " " + approver }

// macChallenge issues the nonce for Touch ID on approver's Mac to approve one request of
// another Mac, on all its servers, for the time asked or a shorter one (body), as for the Mac's
// own Touch ID. It replaces any challenge issued before for the request on that Mac.
func (c *Core) macChallenge(approver, id string, body []byte) (int, any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, t, status, err := c.macRequestLocked(approver, id)
	if err != nil {
		return status, errBody("%v", err)
	}
	dur, err := touchIDDuration(r, body)
	if err != nil {
		delete(c.macNonces, macNonceKey(r.ID, approver))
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
	if held, _ := c.macCopyLocked(c.st.Keys[r.Key], approver, t); held != nil {
		if n.ephemeral, err = sealbox.P256Ephemeral(held); err != nil {
			return 500, errBody("this Mac's copy of key %q is damaged; approve with a passkey", r.Key)
		}
	}
	c.macNonces[macNonceKey(r.ID, approver)] = n
	return 200, wire.TouchIDChallenge{Intent: n.intent, Nonce: n.nonce, Expires: n.expires, Ephemeral: n.ephemeral}
}

// macApprove releases the half on the signature of Touch ID on another Mac. The nonce is taken
// back whatever the outcome, so a signature is tried once.
func (c *Core) macApprove(approver, id string, body []byte) (int, any) {
	var in wire.MacApproval
	if err := decodeStrict(body, &in); err != nil {
		return 400, errBody("bad request body: %v", err)
	}
	proof := &in.Proof
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.macNonces[macNonceKey(id, approver)]
	delete(c.macNonces, macNonceKey(id, approver))
	r, t, status, err := c.macRequestLocked(approver, id)
	if err != nil {
		return status, errBody("%v", err)
	}
	if n == nil || c.now().After(n.expires) || !bytes.Equal(n.nonce, proof.Nonce) {
		return 409, errBody("the Touch ID prompt has expired; open the request again")
	}
	if proof.Intent != n.intent || n.dur > r.Duration || n.intent != wire.ApproveIntent("approve", r.ID, requestHash(r), n.dur, nil) {
		return 409, errBody("the request changed; open it again")
	}
	if proof.Local == nil || !bytes.Equal(proof.Local.PublicKey, t.PublicKey) {
		return 403, errBody("that is not the Touch ID key a passkey allowed for this Mac")
	}
	if err := wire.VerifyTouchID(t.PublicKey, proof.Nonce, proof.Intent, proof.Local.Signature); err != nil {
		return 403, errBody("%v", err)
	}
	held, _ := c.macCopyLocked(c.st.Keys[r.Key], approver, t)
	if held != nil && (len(n.ephemeral) == 0 || !bytes.Equal(held[:sealbox.P256KeySize], n.ephemeral)) {
		return 409, errBody("the key's halves changed; open the request again")
	}
	if !wellAnswered(held, in.AnswerKey, in.Answer) {
		return 400, errBody("the approval came without what opens this Mac's copy of the key's half; update the SecondKey app on that Mac")
	}
	if err := c.takesAnswerLocked(r.Agent, in.AnswerKey); err != nil {
		return 409, errBody("%v", err)
	}
	code := wire.TouchIDCode(t.PublicKey, t.BoxKey)
	evidence := map[string]any{
		"touch_id": code, "mac": approver, "intent": proof.Intent,
		"nonce": hex.EncodeToString(proof.Nonce), "signature": proof.Local.Signature,
	}
	if held != nil {
		// Released below as the unlock's box: the signer cannot open it, nor the answer.
		evidence["copy"] = "mac"
		r.sealed, r.answerKey, r.answer = bytes.Clone(held), bytes.Clone(in.AnswerKey), bytes.Clone(in.Answer)
	}
	kept := &wire.Proof{Intent: proof.Intent, Nonce: proof.Nonce, Local: &wire.LocalAssertion{PublicKey: t.PublicKey, Signature: proof.Local.Signature}}
	if _, err := c.grantLocked(r, wire.MacApprover(approver), n.dur, "", evidence, kept); err != nil {
		return 500, errBody("%v", err)
	}
	return 200, struct{}{}
}

// wellAnswered says whether an approval from another Mac or a phone came with what it must: with
// a copy released (held), what opens it, in the form of now or of before and never both; with a
// half the signer keeps, nothing, since there is nothing to open.
func wellAnswered(held, answerKey, answer []byte) bool {
	if held == nil {
		return len(answerKey) == 0 && len(answer) == 0
	}
	return (len(answerKey) == 0) != (len(answer) == 0) && len(answerKey) <= 256 && len(answer) <= 256
}

// takesAnswerLocked refuses an answer of the form of now when the Mac that asked said it runs a
// SecondKey of before, which cannot read it: the unlock would fail there after the approval. It
// only refuses. Nothing here asks the approving side for the older form, which says more than
// the request shown needs. A Mac that has said nothing yet is let through, and refuses itself.
func (c *Core) takesAnswerLocked(agent string, answerKey []byte) error {
	if said := c.trust[agent]; len(answerKey) > 0 && said != nil && !said.answerKey {
		return fmt.Errorf("the Mac that asked, %s, runs an older SecondKey that cannot take this approval. Update SecondKey on %s, or approve this one with your passkey", agent, agent)
	}
	return nil
}

// dropMacLocked forgets what a Mac's Touch ID keys could open or approve for other Macs.
func (c *Core) dropMacLocked(approver string) {
	for k := range c.macNonces {
		if strings.HasSuffix(k, " "+approver) {
			delete(c.macNonces, k)
		}
	}
	for _, ek := range c.st.Keys {
		delete(ek.MacCopies, approver)
		delete(ek.MacKeys, approver)
	}
}

// byTouchID says whether a grant's approver is Touch ID, on the Mac that asked or on another.
func byTouchID(approver string) bool {
	return approver == TouchIDApprover || strings.HasPrefix(approver, TouchIDApprover+" on ")
}

// macsLocked is the Touch ID keys a passkey allowed, for a Mac's own list (ApproverExport).
func (c *Core) macsLocked() []wire.TrustedMac {
	var out []wire.TrustedMac
	for agent, t := range c.st.TouchID {
		if c.pol.Agent(agent) == nil || !c.touchIDAllowedLocked(t) || len(t.BoxKey) == 0 {
			continue
		}
		out = append(out, wire.TrustedMac{
			Agent: agent, PublicKey: t.PublicKey, BoxKey: t.BoxKey,
			Code: wire.TouchIDCode(t.PublicKey, t.BoxKey), Proof: t.Proof,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Agent < out[j].Agent })
	return out
}
