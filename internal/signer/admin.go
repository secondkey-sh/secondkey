package signer

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// The functions in this file are reachable only through the admin socket.
//
// There is deliberately no way to approve a request from here: an approval is a passkey
// signature. The console can only take access away (deny, revoke) and manage approvers.

func (c *Core) Pending() []wire.RequestView {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pendingLocked()
}

func (c *Core) pendingLocked() []wire.RequestView {
	out := []wire.RequestView{}
	for _, r := range c.st.Requests {
		if r.Status == StatusPending {
			out = append(out, c.viewLocked(r, false))
		}
	}
	slices.SortFunc(out, func(a, b wire.RequestView) int { return a.Created.Compare(b.Created) })
	return out
}

func (c *Core) LiveGrants() []wire.GrantView {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.liveGrantsLocked()
}

func (c *Core) liveGrantsLocked() []wire.GrantView {
	out := []wire.GrantView{}
	for _, g := range c.st.Grants {
		if c.liveLocked(g) {
			out = append(out, c.grantViewLocked(g, false))
		}
	}
	slices.SortFunc(out, func(a, b wire.GrantView) int { return a.Ends.Compare(b.Ends) })
	return out
}

func (c *Core) Deny(id, by string) (wire.RequestView, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := c.st.Requests[id]
	if r == nil {
		return wire.RequestView{}, fmt.Errorf("no such request")
	}
	if err := c.denyLocked(r, by, nil); err != nil {
		return wire.RequestView{}, err
	}
	return c.viewLocked(r, false), nil
}

func (c *Core) denyLocked(r *Req, by string, evidence map[string]any) error {
	if r.Status != StatusPending {
		return fmt.Errorf("request is %s, not pending", r.Status)
	}
	data := map[string]any{"request": r.ID, "agent": r.Agent, "approver": by}
	if evidence != nil {
		data["passkey"] = evidence
	}
	if err := c.log.Append("denied", data); err != nil {
		return err
	}
	r.Status, r.Decided = StatusDenied, c.now()
	c.broadcastLocked()
	return c.saveLocked()
}

// Revoke ends a grant from the broker side. It takes effect on hosts within cert_ttl.
func (c *Core) Revoke(id, by string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.st.Requests[id] == nil && c.st.Grants[id] == nil {
		return fmt.Errorf("no such grant")
	}
	return c.endLocked(id, by, nil)
}

// ---- approvers ----

type enrolment struct {
	name      string
	tokenHash string
	userID    []byte
	expires   time.Time
	used      bool
	pending   *passkey.Credential // registered in the browser, waiting for the console
	// trusted: opened from the pages by an approver, signed with one of their passkeys (by is its
	// code). The new passkey then needs no confirmation on the console.
	trusted bool
	by      string
}

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// addCode is a one-time code the console gives for adding a passkey on the pages.
type addCode struct {
	hash    string
	expires time.Time
	tries   int
}

// codeAlphabet leaves out letters and digits that are easy to mistake for each other.
const codeAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

func normCode(code string) string {
	var b []byte
	for _, r := range code {
		switch {
		case r >= 'a' && r <= 'z':
			b = append(b, byte(r-'a'+'A'))
		case r == '-' || r == ' ':
		case r < 128:
			b = append(b, byte(r))
		default:
			b = append(b, '?')
		}
	}
	return string(b)
}

// ApproverCode gives a code that, typed on the Passkeys page within ten minutes, lets that page
// add a passkey. It is the console's part of adding one: the code alone approves nothing, and a
// passkey signature alone adds nothing. A new code replaces an older one.
func (c *Core) ApproverCode(name string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.pol.HasApprover(name) {
		return "", fmt.Errorf("%q is not an [[approver]] in the policy file", name)
	}
	if len(c.st.Approvers[name]) == 0 {
		return "", fmt.Errorf("%q has no passkey yet; add the first with: secondkey admin approver add %s", name, name)
	}
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	code := make([]byte, 8)
	for i, b := range raw {
		code[i] = codeAlphabet[int(b)%len(codeAlphabet)]
	}
	if err := c.log.Append("passkey_code_issued", map[string]any{"approver": name}); err != nil {
		return "", err
	}
	c.codes[name] = &addCode{hash: hashToken(string(code)), expires: c.now().Add(10 * time.Minute)}
	return string(code[:4]) + "-" + string(code[4:]), nil
}

// checkCodeLocked tells whether code is the approver's current console code, without using it
// up. Five wrong tries end the code.
func (c *Core) checkCodeLocked(approver, code string) (string, error) {
	k := c.codes[approver]
	if k == nil || c.now().After(k.expires) {
		delete(c.codes, approver)
		return "", fmt.Errorf("adding a passkey needs a code from the Mac. Run in a terminal there: sudo secondkey admin approver code %s", approver)
	}
	h := hashToken(normCode(code))
	if h != k.hash {
		if k.tries++; k.tries >= 5 {
			delete(c.codes, approver)
		}
		_ = c.log.Append("passkey_code_refused", map[string]any{"approver": approver})
		return "", fmt.Errorf("that code is not the one the Mac gave, or it has expired. Run the command again for a new one: sudo secondkey admin approver code %s", approver)
	}
	return h, nil
}

// takeCodeLocked uses up the approver's code, if it is still the one a challenge was issued for.
func (c *Core) takeCodeLocked(approver, hash string) bool {
	k := c.codes[approver]
	if k == nil || hash == "" || k.hash != hash || c.now().After(k.expires) {
		return false
	}
	delete(c.codes, approver)
	return true
}

// ApproverAdd starts an enrolment and returns the one-time link to open on the approver's
// device. The key is stored only after ApproverConfirm.
func (c *Core) ApproverAdd(name string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.pol.HasApprover(name) {
		return "", fmt.Errorf("%q is not an [[approver]] in the policy file", name)
	}
	if c.pol.Broker.Origin == "" {
		return "", fmt.Errorf("[broker] public_url is not set")
	}
	token := randomToken()
	uid := make([]byte, 16)
	rand.Read(uid)
	c.enrols[name] = &enrolment{name: name, tokenHash: hashToken(token), userID: uid, expires: c.now().Add(10 * time.Minute)}
	return c.pol.Broker.Origin + "/enrol/" + token, nil
}

// ApproverPending returns the fingerprint of a passkey registered through the link and not yet
// confirmed, or "" if the link has not been used.
func (c *Core) ApproverPending(name string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.enrols[name]
	if e == nil || c.now().After(e.expires) {
		return "", fmt.Errorf("no enrolment is open for %q (links last ten minutes)", name)
	}
	if e.pending == nil {
		return "", nil
	}
	return passkey.Fingerprint(e.pending), nil
}

// ApproverConfirm stores the registered passkey, provided the admin saw the same fingerprint.
func (c *Core) ApproverConfirm(name, fingerprint string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.enrols[name]
	if e == nil || e.pending == nil || c.now().After(e.expires) {
		return fmt.Errorf("no passkey is waiting for confirmation for %q", name)
	}
	got := passkey.Fingerprint(e.pending)
	if got != fingerprint && passkey.CodeNames(fingerprint, got) {
		// Three groups are too few to tell it from a passkey made to look the same.
		return fmt.Errorf("that is only the first three groups of the code. Type all five groups, as the phone shows them")
	}
	if got != fingerprint {
		return fmt.Errorf("fingerprint does not match: the registered passkey is %s", got)
	}
	if err := c.log.Append("approver_enrolled", map[string]any{
		"approver": name, "fingerprint": fingerprint,
		"credential": e.pending.ID, "public_key": e.pending.PublicKey,
	}); err != nil {
		return err
	}
	c.st.Approvers[name] = append(c.st.Approvers[name], &Passkey{Credential: *e.pending, Added: c.now()})
	delete(c.enrols, name)
	return c.saveLocked()
}

func (c *Core) ApproverList() []wire.ApproverInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []wire.ApproverInfo{}
	for _, a := range c.pol.Approvers {
		info := wire.ApproverInfo{Name: a.Name, Passkeys: []string{}}
		for _, k := range c.st.Approvers[a.Name] {
			info.Passkeys = append(info.Passkeys, passkey.Fingerprint(&k.Credential))
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ApproverRemove deletes every passkey of an approver and signs them out. The phones and Macs
// those passkeys allowed stop approving with them, and are named in what it returns.
func (c *Core) ApproverRemove(name string) (wire.ApproverRemoved, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.st.Approvers[name]) == 0 {
		return wire.ApproverRemoved{}, fmt.Errorf("%q has no passkeys", name)
	}
	var out wire.ApproverRemoved
	out.Phones, out.Macs = c.allowedByLocked(c.st.Approvers[name])
	if err := c.log.Append("approver_removed", map[string]any{"approver": name, "phones": out.Phones, "macs": out.Macs}); err != nil {
		return wire.ApproverRemoved{}, err
	}
	c.disallowLocked(out.Phones, out.Macs)
	delete(c.st.Approvers, name)
	delete(c.enrols, name) // a link made before is theirs too
	for k, s := range c.sessions {
		if s.Approver == name {
			delete(c.sessions, k)
		}
	}
	c.broadcastLocked()
	return out, c.saveLocked()
}

// FrontendConfig returns the settings the front end needs from the policy.
func (c *Core) FrontendConfig() wire.FrontendConfig {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := wire.FrontendConfig{PublicURL: c.pol.Broker.PublicURL}
	if n := c.pol.Notify.Ntfy; n != nil && slices.Contains(c.pol.Broker.Notify, "ntfy") {
		out.NtfyURL, out.NtfyToken = n.URL, n.Token
	}
	if t := c.pol.Notify.Telegram; t != nil && slices.Contains(c.pol.Broker.Notify, "telegram") {
		out.TelegramAPI, out.TelegramToken, out.TelegramChat = t.APIURL, t.Token, string(t.ChatID)
	}
	out.Push = c.pushTargetsLocked()
	if out.Wake = c.wakeLocked(); len(out.Wake) > 0 {
		out.Relay = c.pol.Broker.Relay
	}
	return out
}
