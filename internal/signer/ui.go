package signer

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/policy"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/webpush"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// The web pages are served by the front end, which is not trusted. Everything it asks for on
// the approver's behalf comes through HandleUI, and two rules hold here:
//
//   - Reading needs a view session, which exists only because this signer verified a passkey
//     sign-in.
//   - Changing anything needs a passkey signature over a challenge this signer issued for that
//     exact action. The front end cannot make one.

type challenge struct {
	kind     string // signin, act, enrol
	value    []byte // what the passkey signs
	nonce    []byte
	intent   string
	expires  time.Time
	approver string // act: who is signed in; enrol: whose key this will be

	action string
	id     string
	dur    time.Duration
	agent  string
	user   string
	hosts  []string
	note   string
	key    string // open and confirm_key: the enclave key
	fp     string // and its fingerprint when the challenge was issued
	// open, for a key: when the challenge was issued, and whether the unlock is for every
	// server of the key. Both are in the signed text, for the local agent to read.
	issued time.Time
	all    bool
	name   string        // rename_passkey
	add    []policy.Host // add_hosts
	// unlock: the action releases a half only the approver's browser can open. recipient is
	// where it is to go, for an unlock the approver starts.
	unlock    *wire.UIUnlock
	recipient []byte
	// boxFor: the passkey is asked for its derived key for this SSH key (wire.PRFSalt), and the
	// page sends back its public half. Only actions that need it ask.
	boxFor string
	// confirm_key: the approver chose to keep the broker's half only with passkeys, which hands
	// it over in the same signature.
	keep bool
	// add_passkey: the hash of the console's one-time code this challenge was issued against.
	codeHash string
	// allow_touch_id and remove_touch_id: the Mac's Touch ID key, as it was when the challenge
	// was issued. allow_phone and remove_phone: the phone's keys, with its name in agent.
	touchID []byte
	// add_push: the browser's subscription the signature is for.
	push *webpush.Subscription
}

type session struct {
	Approver string    `json:"approver"`
	Expires  time.Time `json:"expires"`
	Passkey  string    `json:"passkey,omitempty"` // the code of the passkey that signed in
}

const (
	// maxChallenges: prompts of signed-in people at a time, and the links to add a passkey.
	maxChallenges = 256
	// maxSignins: the same for sign-ins. Anybody who reaches the site can ask for one, so they
	// have a table of their own, large enough that a prompt lasts while a person answers it.
	maxSignins = 4096
)

func (c *Core) rpLocked() (passkey.RP, error) {
	if c.pol.Broker.Origin == "" {
		return passkey.RP{}, errors.New("[broker] public_url is not set in the policy file")
	}
	return passkey.RP{ID: c.pol.Broker.RPID, Origin: c.pol.Broker.Origin}, nil
}

// newChallengeLocked issues a challenge. For sign-in and actions it is SHA-256(nonce || intent),
// so the signature is bound to the intent and cannot be replayed for another one.
// A full table drops its oldest, so nobody is refused because of others: an action of a
// signed-in person least of all, for a lock must always go through.
func (c *Core) newChallengeLocked(ch *challenge) wire.UIChallenge {
	now := c.now()
	table, most := c.challengesFor(ch.kind)
	for len(table) >= most {
		oldest := ""
		for k, old := range table {
			if oldest == "" || old.expires.Before(table[oldest].expires) {
				oldest = k
			}
		}
		delete(table, oldest)
	}
	ch.nonce = make([]byte, 32)
	rand.Read(ch.nonce)
	ch.value = wire.Challenge(ch.nonce, ch.intent)
	ch.expires = now.Add(2 * time.Minute)
	id := newID()
	table[id] = ch
	out := wire.UIChallenge{
		ChallengeID: id,
		Challenge:   base64.RawURLEncoding.EncodeToString(ch.value),
		RPID:        c.pol.Broker.RPID,
	}
	if ch.kind == "act" {
		// The page checks that the challenge is the hash of this text before it signs, and
		// locks a password to no recipient but the one the text names.
		out.Intent, out.Nonce = ch.intent, base64.StdEncoding.EncodeToString(ch.nonce)
	}
	if ch.boxFor != "" {
		out.Salt = wire.PRFSalt(ch.boxFor)
	}
	return out
}

// challengesFor is the table a kind of challenge is kept in, and how many it holds.
func (c *Core) challengesFor(kind string) (map[string]*challenge, int) {
	if kind == "signin" {
		return c.signins, maxSignins
	}
	return c.challenges, maxChallenges
}

// takeChallengeLocked returns a challenge once. A second use, or a use after two minutes, fails.
func (c *Core) takeChallengeLocked(id, kind string) (*challenge, error) {
	table, _ := c.challengesFor(kind)
	ch := table[id]
	delete(table, id)
	if ch == nil || ch.kind != kind || c.now().After(ch.expires) {
		return nil, errors.New("this passkey prompt has expired; try again")
	}
	return ch, nil
}

// verifyLocked checks an assertion against a challenge and returns who signed.
func (c *Core) verifyLocked(ch *challenge, as *passkey.Assertion) (string, map[string]any, error) {
	rp, err := c.rpLocked()
	if err != nil {
		return "", nil, err
	}
	if as == nil {
		return "", nil, errors.New("missing passkey signature")
	}
	for _, a := range c.pol.Approvers {
		for _, k := range c.st.Approvers[a.Name] {
			if string(k.ID) != string(as.CredentialID) {
				continue
			}
			count, err := passkey.VerifyAssertion(rp, ch.value, &k.Credential, as)
			if err != nil {
				return "", nil, err
			}
			k.SignCount = count
			k.Used = c.now()
			evidence := map[string]any{
				"fingerprint": passkey.Fingerprint(&k.Credential), "credential": as.CredentialID,
				"intent": ch.intent, "nonce": hex.EncodeToString(ch.nonce),
				"client_data_json": as.ClientDataJSON, "authenticator_data": as.AuthenticatorData,
				"signature": as.Signature,
			}
			return a.Name, evidence, nil
		}
	}
	return "", nil, errors.New("this broker does not know that passkey. If your device offers several for this address, try another; and check the address, port included, is this broker's own")
}

func (c *Core) sessionLocked(token string) *session {
	if token == "" {
		return nil
	}
	s := c.sessions[hashToken(token)]
	if s == nil || c.now().After(s.Expires) || !c.pol.HasApprover(s.Approver) || len(c.st.Approvers[s.Approver]) == 0 {
		return nil
	}
	return s
}

// HandleUI answers one call made by the front end for the web pages.
func (c *Core) HandleUI(op string, payload []byte) (int, any) {
	var in wire.UIRequest
	if len(payload) > 0 {
		if err := json.Unmarshal(payload, &in); err != nil {
			return 400, errBody("bad message")
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := c.rpLocked(); err != nil {
		return 503, errBody("%v", err)
	}

	switch op {
	case "signin.begin":
		// A sign-in does not ask the passkey for its secret: only an action that needs it does.
		return 200, c.newChallengeLocked(&challenge{kind: "signin", intent: "secondkey-intent-v1\nsignin"})
	case "signin.finish":
		ch, err := c.takeChallengeLocked(in.ChallengeID, "signin")
		if err != nil {
			return 400, errBody("%v", err)
		}
		who, evidence, err := c.verifyLocked(ch, in.Assertion)
		if err != nil {
			return 403, errBody("%v", err)
		}
		token := randomToken()
		code, _ := evidence["fingerprint"].(string)
		s := &session{Approver: who, Expires: c.now().Add(c.pol.Broker.ViewSession.Duration), Passkey: code}
		c.sessions[hashToken(token)] = s
		_ = c.log.Append("signed_in", map[string]any{"approver": who})
		_ = c.saveLocked()
		return 200, wire.UISession{Token: token, Approver: who, Expires: s.Expires}
	case "enrol.begin":
		return c.enrolBeginLocked(in.EnrolToken)
	case "enrol.finish":
		return c.enrolFinishLocked(&in)
	}

	s := c.sessionLocked(in.Token)
	if s == nil {
		return 401, errBody("sign in with your passkey")
	}
	switch op {
	case "session":
		return 200, wire.UISession{Approver: s.Approver, Expires: s.Expires}
	case "signout":
		delete(c.sessions, hashToken(in.Token))
		// Sessions outlast a restart, so the end of one has to be written down too.
		if err := c.saveLocked(); err != nil {
			return 500, errBody("%v", err)
		}
		return 200, struct{}{}
	case "inbox":
		return 200, wire.UIInbox{Approver: s.Approver, Pending: c.pendingLocked(), Live: len(c.liveGrantsLocked())}
	case "grants":
		out := wire.UIGrants{Approver: s.Approver, Grants: c.liveGrantsLocked(), Rules: []wire.UIRule{}, Keys: c.keyViewsLocked(""), Pending: len(c.pendingLocked())}
		for _, r := range c.pol.Rules {
			for _, m := range r.Modes {
				if m == policy.ModeSession {
					out.Rules = append(out.Rules, wire.UIRule{Agent: r.Agent, User: r.User, Hosts: r.HostNames, Scope: r.Hosts, MaxTTL: r.MaxTTL.String()})
				}
			}
		}
		return 200, out
	case "home":
		return 200, c.homeLocked(s)
	case "hosts":
		return 200, c.hostsLocked(s)
	case "hosts.check":
		// Asking the agent machine to look again changes nothing here, so a session is enough.
		c.checkWanted = c.now().Unix()
		c.broadcastLocked()
		return 200, struct{}{}
	case "passkeys":
		return 200, c.passkeysLocked(s)
	case "push.test":
		// A test changes nothing but what this phone shows, so a session is enough.
		return c.pushTestLocked(s, in.ID)
	case "state":
		return 200, map[string]string{"state": c.pageStateLocked(s, in.Page)}
	case "activity":
		return c.activityLocked(s, &in)
	case "act.begin":
		return c.actBeginLocked(s, &in)
	case "act.finish":
		return c.actFinishLocked(s, &in)
	}
	return 404, errBody("unknown operation")
}

// actBeginLocked validates an action and issues the challenge that authorises exactly it.
func (c *Core) actBeginLocked(s *session, in *wire.UIRequest) (int, any) {
	ch := &challenge{kind: "act", approver: s.Approver, action: in.Action, id: in.ID}
	in.Note = wire.PlainText(in.Note) // it is signed, and shown in the history
	switch in.Action {
	case "approve", "deny":
		r := c.st.Requests[in.ID]
		if r == nil || r.Status != StatusPending {
			return 409, errBody("this request is no longer pending")
		}
		ch.dur = r.Duration
		if in.Action == "approve" && in.Duration != "" {
			d, err := time.ParseDuration(in.Duration)
			if err != nil || d < time.Second {
				return 400, errBody("bad duration")
			}
			if d > r.Duration {
				return 400, errBody("you may shorten the duration (%s) but not lengthen it", r.Duration)
			}
			ch.dur = d
		}
		// A key unlock may be approved for fewer servers than were asked for.
		if in.Action == "approve" && r.Mode == policy.ModeKey && len(in.Hosts) > 0 {
			hosts, err := wire.FewerServers(r.Hosts, in.Hosts)
			if err != nil {
				return 400, errBody("%v", err)
			}
			ch.hosts = hosts
		}
		// A half the signer cannot open is released by the approver's browser.
		if ek := c.st.Keys[r.Key]; in.Action == "approve" && r.Mode == policy.ModeKey && ek != nil && len(ek.Secret) == 0 {
			u, err := c.unlockForLocked(s.Approver, ek, r.Recipient)
			if err != nil {
				return 409, errBody("%v", err)
			}
			ch.unlock, ch.boxFor = u, r.Key
		}
		// The request hash covers everything shown on the page, so the signature is for this
		// request as recorded and for nothing else. Where the browser locks the password, the
		// intent also names the key and the recipient in the clear, for the page to check.
		ch.intent = approvalIntent(ch, r)
	case "confirm_key":
		// The approver vouches that this public key is the one the agent machine made.
		ek := c.st.Keys[in.ID]
		if pk := c.pol.Key(in.ID); ek == nil || pk == nil || pk.Agent != ek.Agent {
			return 409, errBody("no such key is waiting")
		}
		if ek.Confirmed {
			return 409, errBody("this key is already confirmed")
		}
		ch.key, ch.agent, ch.fp = ek.Name, ek.Agent, fingerprint(ek.PublicKey)
		// The code the person compared, as the page showed it: the Mac may have made the key anew
		// since, and that one nobody looked at.
		switch in.Code {
		case wire.KeyCode(ch.fp):
		case "":
			return 409, errBody("this page is from before SecondKey was updated; reload it, compare the key's code again and confirm")
		default:
			return 409, errBody("this key was replaced since the page was opened; reload the page and compare its new code")
		}
		keep := "broker"
		switch {
		case in.Keep == "passkeys" && len(ek.Secret) == 0:
			keep = "passkeys" // it replaces a key kept with passkeys, and already is
		case in.Keep == "passkeys":
			if !ek.Split {
				return 409, errBody("%s made this key the older way, so the broker holds its whole password. Keep it with the broker for now; at its first unlock the Mac splits the password, and then you can hand the broker's half to your passkeys", ek.Agent)
			}
			// The passkey that signs derives its key for this SSH key in the same ceremony.
			keep, ch.keep, ch.boxFor = "passkeys", true, ek.Name
		case in.Keep != "" && in.Keep != "broker":
			return 400, errBody("keep must be passkeys or broker")
		}
		// The choice is in the signed text: a page cannot turn one into the other unseen by the
		// signer, and the audit log shows which was signed.
		ch.intent = fmt.Sprintf("secondkey-intent-v1\nconfirm-key\n%s\n%s\n%s\nkeep-with-%s", ch.agent, ch.key, ch.fp, keep)
	case "open":
		if in.Key != "" {
			pk := c.pol.Key(in.Key)
			if pk == nil {
				return 400, errBody("unknown key")
			}
			_, ek, err := c.readyKeyLocked(pk.Name, pk.Agent)
			if err != nil {
				return 409, errBody("%v", err)
			}
			d, err := time.ParseDuration(in.Duration)
			if err != nil || d < time.Second {
				return 400, errBody("bad duration")
			}
			// An unlock opened here is for any program on the Mac: at most a day, even for a key
			// that stays unlocked until it is locked when one program asks.
			if d > pk.OpenLongest() {
				return 403, errBody("an unlock opened here may last at most %s for this key", pk.OpenLongest())
			}
			if !wire.ValidNote(in.Note) {
				return 400, errBody("the note may be one line of at most 200 characters")
			}
			hosts := pk.HostNames
			if len(in.Hosts) > 0 {
				// Unlock for some of the key's servers only.
				if hosts, err = c.pol.Resolve(in.Hosts); err != nil {
					return 400, errBody("%v", err)
				}
				if !subset(hosts, pk.HostNames) {
					return 400, errBody("the key is not installed on all of those servers")
				}
			}
			ch.key, ch.fp, ch.agent, ch.user, ch.hosts, ch.dur, ch.note = pk.Name, fingerprint(ek.PublicKey), pk.Agent, keyUser(pk), hosts, d, in.Note
			// With no request of the agent's behind it, the signed text says when it was made,
			// so the agent can refuse it once it is old, and whether it is for all of the key's
			// servers or for these only, so the agent need not take the broker's word for that.
			ch.issued, ch.all = time.Unix(c.now().Unix(), 0), len(hosts) == len(pk.HostNames)
			ch.intent = wire.OpenKeyIntent(&wire.OpenKey{
				Agent: ch.agent, Key: ch.key, Fingerprint: ch.fp, User: ch.user, Hosts: ch.hosts,
				Duration: d, Issued: ch.issued, All: ch.all, Note: in.Note,
			})
			if len(ek.Secret) == 0 {
				// The browser locks the password for the agent now, so it has to know where the
				// agent wants it. The agent says so whenever it is running.
				ch.recipient = c.st.Recipients[pk.Name]
				if len(ch.recipient) == 0 {
					return 409, errBody("%s has not said where to send the password since it started. Ask from that machine instead: secondkey unlock %s", pk.Agent, pk.Name)
				}
				u, err := c.unlockForLocked(s.Approver, ek, ch.recipient)
				if err != nil {
					return 409, errBody("%v", err)
				}
				ch.unlock, ch.boxFor = u, pk.Name
				ch.intent += wire.UnlockSuffix(u)
			}
			break
		}
		if c.pol.Agent(in.Agent) == nil || !userRE.MatchString(in.User) {
			return 400, errBody("unknown agent or bad user")
		}
		hosts, err := c.pol.Resolve(in.Hosts)
		if err != nil {
			return 400, errBody("%v", err)
		}
		limit, err := c.pol.Cover(in.Agent, in.User, policy.ModeSession, hosts)
		if err != nil {
			return 403, errBody("%v", err)
		}
		d, err := time.ParseDuration(in.Duration)
		if err != nil || d < time.Second {
			return 400, errBody("bad duration")
		}
		if d > limit {
			return 403, errBody("the policy allows at most %s here", limit)
		}
		if !wire.ValidNote(in.Note) {
			return 400, errBody("the note may be one line of at most 200 characters")
		}
		ch.agent, ch.user, ch.hosts, ch.dur, ch.note = in.Agent, in.User, hosts, d, in.Note
		ch.intent = fmt.Sprintf("secondkey-intent-v1\nopen\n%s\n%s\n%s\n%d\n%s", in.Agent, in.User, strings.Join(hosts, ","), int64(d/time.Second), in.Note)
	case "revoke":
		g := c.st.Grants[in.ID]
		if g == nil || !c.liveLocked(g) {
			return 409, errBody("this grant is no longer live")
		}
		ch.intent = "secondkey-intent-v1\nrevoke\n" + g.ID
	case "add_hosts", "remove_host", "add_passkey", "rename_passkey", "remove_passkey", "dismiss_finding", "seal_key", "hold_key", "remove_key":
		if status, body := c.portalBeginLocked(s, in, ch); status != 0 {
			return status, body
		}
	case "add_push", "remove_push":
		if status, body := c.pushBeginLocked(s, in, ch); status != 0 {
			return status, body
		}
	case "allow_touch_id", "remove_touch_id":
		if status, body := c.touchIDBeginLocked(in, ch); status != 0 {
			return status, body
		}
	case "allow_phone", "remove_phone":
		if status, body := c.phoneBeginLocked(in, ch); status != 0 {
			return status, body
		}
	default:
		return 400, errBody("unknown action")
	}
	out := c.newChallengeLocked(ch)
	out.Unlock = ch.unlock
	return 200, out
}

// sealedFromLocked reads what the approver's browser sends for an action that releases a half
// the signer cannot open: the half locked for the agent. The signer cannot look inside; the
// agent finds out whether it opens the key.
func (c *Core) sealedFromLocked(ch *challenge, in *wire.UIRequest) ([]byte, error) {
	if ch.unlock == nil {
		return nil, nil
	}
	sealed, err := base64.StdEncoding.DecodeString(in.Sealed)
	if err != nil || len(sealed) < sealbox.PublicKeySize+16 || len(sealed) > 512 {
		return nil, errors.New("the browser did not send the password locked for the agent; use a passkey that holds it")
	}
	return sealed, nil
}

// takeBoxLocked records the public key a passkey derives for one SSH key, as the page reports
// it after a ceremony that asked for it. The first one counts; it is not replaced, so a later
// page cannot quietly take a passkey's copies away from it. The signature does not cover it (the
// passkey makes its secret in the same ceremony), so a tampered page could report its own key:
// what it would then receive is the broker's half, which is useless without the agent's.
func (c *Core) takeBoxLocked(ch *challenge, who string, evidence map[string]any, b64 string) bool {
	code, _ := evidence["fingerprint"].(string)
	k := c.passkeyByCodeLocked(who, code)
	if ch.boxFor == "" || k == nil {
		return false
	}
	if len(k.BoxKeys[ch.boxFor]) > 0 {
		return true
	}
	box, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(box) != sealbox.PublicKeySize {
		return false
	}
	if k.BoxKeys == nil {
		k.BoxKeys = map[string][]byte{}
	}
	k.BoxKeys[ch.boxFor] = box
	_ = c.log.Append("passkey_can_hold_key", map[string]any{"approver": who, "fingerprint": code, "key": ch.boxFor, "box_key": box})
	return true
}

func (c *Core) actFinishLocked(s *session, in *wire.UIRequest) (int, any) {
	ch, err := c.takeChallengeLocked(in.ChallengeID, "act")
	if err != nil {
		return 400, errBody("%v", err)
	}
	who, evidence, err := c.verifyLocked(ch, in.Assertion)
	if err != nil {
		return 403, errBody("%v", err)
	}
	if who != ch.approver || who != s.Approver {
		return 403, errBody("this action was started by a different approver")
	}
	canHold := c.takeBoxLocked(ch, who, evidence, in.Box)
	// The same signature, kept with a key grant for the local agent to check for itself.
	proof := &wire.Proof{Intent: ch.intent, Nonce: ch.nonce, Assertion: *in.Assertion}
	switch ch.action {
	case "approve", "deny":
		r := c.st.Requests[ch.id]
		if r == nil || r.Status != StatusPending {
			return 409, errBody("this request is no longer pending")
		}
		// The request cannot have changed since the challenge was issued, but the signature is
		// only meaningful if it still names this exact record.
		if approvalIntent(ch, r) != ch.intent {
			return 409, errBody("the request changed; reload the page")
		}
		if ch.action == "approve" {
			sealed, err := c.sealedFromLocked(ch, in)
			if err != nil {
				return 400, errBody("%v", err)
			}
			// only: the approver's narrower choice, which the signature covers.
			r.sealed, r.only = sealed, ch.hosts
		}
		if ch.action == "deny" {
			if err := c.denyLocked(r, who, evidence); err != nil {
				return 500, errBody("%v", err)
			}
		} else if _, err := c.grantLocked(r, who, ch.dur, "", evidence, proof); err != nil {
			return 500, errBody("%v", err)
		}
		return 200, c.viewLocked(r, false)
	case "confirm_key":
		ek := c.st.Keys[ch.key]
		if ek == nil || ek.Confirmed || ek.Agent != ch.agent || fingerprint(ek.PublicKey) != ch.fp {
			return 409, errBody("the key changed; reload the page")
		}
		confirmed := map[string]any{
			"key": ek.Name, "agent": ek.Agent, "fingerprint": ch.fp, "approver": who, "passkey": evidence, "kept": "broker",
		}
		var wrapped, phoneCopies, phoneKeys map[string][]byte
		if len(ek.Secret) == 0 {
			confirmed["kept"] = "passkeys"
		} else if ch.keep {
			if !ek.Split {
				return 409, errBody("the key changed; reload the page")
			}
			if !canHold {
				return 409, errBody("this passkey cannot hold a password: it did not derive a key. Nothing was changed. Choose the broker, or add a new passkey on the Passkeys page and confirm with that")
			}
			if wrapped, err = c.wrapForPasskeysLocked(ek.Name, ek.Secret); err != nil || len(wrapped) == 0 {
				return 409, errBody("no passkey can hold the password")
			}
			codes := make([]string, 0, len(wrapped))
			for code := range wrapped {
				codes = append(codes, code)
			}
			slices.Sort(codes)
			confirmed["kept"], confirmed["passkeys"] = "passkeys", codes
			// The phones a passkey allowed get their copy in the same step, while the half is here.
			var phones []string
			if phoneCopies, phoneKeys, phones, err = c.handPhonesLocked(ek.Agent, ek.Name, ek.Secret); err != nil {
				return 500, errBody("%v", err)
			}
			if len(phones) > 0 {
				confirmed["phones"] = phones
			}
		}
		if err := c.log.Append("key_confirmed", confirmed); err != nil {
			return 500, errBody("%v", err)
		}
		if wrapped != nil {
			clear(ek.Secret)
			ek.Secret, ek.Wrapped = nil, wrapped
			ek.PhoneCopies, ek.PhoneKeys = phoneCopies, phoneKeys
		}
		ek.Confirmed, ek.ConfirmedBy = true, who
		c.broadcastLocked()
		if err := c.saveLocked(); err != nil {
			return 500, errBody("%v", err)
		}
		return 200, struct{}{}
	case "open":
		mode := policy.ModeSession
		if ch.key != "" {
			mode = policy.ModeKey
			pk, ek, err := c.readyKeyLocked(ch.key, ch.agent)
			if err != nil {
				return 409, errBody("%v", err)
			}
			// "All servers" was signed for the servers the key had then: one added since is not
			// among them.
			if fingerprint(ek.PublicKey) != ch.fp || keyUser(pk) != ch.user || !subset(ch.hosts, pk.HostNames) || ch.dur > pk.OpenLongest() ||
				ch.all != (len(ch.hosts) == len(pk.HostNames)) {
				return 409, errBody("the key or the policy changed; reload the page")
			}
		} else if _, err := c.pol.Cover(ch.agent, ch.user, policy.ModeSession, ch.hosts); err != nil {
			return 403, errBody("%v", err)
		}
		sealed, err := c.sealedFromLocked(ch, in)
		if err != nil {
			return 400, errBody("%v", err)
		}
		now := c.now()
		g := &Grant{
			ID: newID(), Agent: ch.agent, Hosts: ch.hosts, User: ch.user, Mode: mode,
			Start: now, End: now.Add(ch.dur), Approver: who, Open: true, Note: ch.note,
			Key: ch.key, Fingerprint: ch.fp, Recipient: ch.recipient, Sealed: sealed,
		}
		if mode == policy.ModeKey {
			g.Proof = proof
		}
		opened := map[string]any{
			"grant": g.ID, "agent": g.Agent, "hosts": g.Hosts, "user": g.User, "approver": who, "mode": mode,
			"duration": ch.dur.String(), "ends": g.End.UTC(), "note": g.Note, "passkey": evidence,
		}
		if g.Key != "" {
			opened["key"], opened["fingerprint"] = g.Key, g.Fingerprint
		}
		if err := c.log.Append("grant_opened", opened); err != nil {
			return 500, errBody("%v", err)
		}
		c.st.Grants[g.ID] = g
		c.broadcastLocked()
		if err := c.saveLocked(); err != nil {
			return 500, errBody("%v", err)
		}
		return 200, c.grantViewLocked(g, false)
	case "revoke":
		ids := []string{ch.id}
		// Locking a key from its card ends every unlock of it: the card is the key, whichever
		// of its unlocks it names. Ending more access than signed for only takes access away.
		if g := c.st.Grants[ch.id]; g != nil && g.Mode == policy.ModeKey && !g.Open {
			for _, o := range c.st.Grants {
				if o.ID != g.ID && o.Mode == policy.ModeKey && !o.Open && o.Key == g.Key && o.Agent == g.Agent && c.liveLocked(o) {
					ids = append(ids, o.ID)
				}
			}
		}
		for _, id := range ids {
			if err := c.endLocked(id, who, evidence); err != nil {
				return 500, errBody("%v", err)
			}
		}
		return 200, struct{}{}
	case "add_hosts", "remove_host", "add_passkey", "rename_passkey", "remove_passkey", "dismiss_finding", "seal_key", "hold_key", "remove_key":
		return c.portalFinishLocked(s, ch, who, evidence, canHold)
	case "add_push", "remove_push":
		return c.pushFinishLocked(s, ch, who, evidence)
	case "allow_touch_id", "remove_touch_id":
		return c.touchIDFinishLocked(ch, who, evidence, proof)
	case "allow_phone", "remove_phone":
		return c.phoneFinishLocked(ch, who, evidence, proof)
	}
	return 400, errBody("unknown action")
}

// approvalIntent is what a passkey signs to approve or deny r under this challenge: the request
// as it stands now, the time, the narrower choice of servers if there is one, and, where the
// browser locks the password, the key and the recipient in the clear for the page to check.
func approvalIntent(ch *challenge, r *Req) string {
	return wire.ApproveIntent(ch.action, r.ID, requestHash(r), ch.dur, ch.hosts) + wire.UnlockSuffix(ch.unlock)
}

func (c *Core) enrolByTokenLocked(token string) *enrolment {
	if token == "" {
		return nil
	}
	h := hashToken(token)
	for _, e := range c.enrols {
		if e.tokenHash == h && !e.used && c.now().Before(e.expires) {
			return e
		}
	}
	return nil
}

func (c *Core) enrolBeginLocked(token string) (int, any) {
	e := c.enrolByTokenLocked(token)
	if e == nil {
		return 404, errBody("this enrolment link is not valid, was already used, or has expired")
	}
	// One at a time for a link: whoever holds it must not push out what others are signing.
	for k, old := range c.challenges {
		if old.kind == "enrol" && old.approver == e.name {
			delete(c.challenges, k)
		}
	}
	out := c.newChallengeLocked(&challenge{kind: "enrol", approver: e.name, intent: "secondkey-intent-v1\nenrol\n" + e.name})
	out.UserID = base64.RawURLEncoding.EncodeToString(e.userID)
	out.UserName = e.name
	return 200, out
}

func (c *Core) enrolFinishLocked(in *wire.UIRequest) (int, any) {
	e := c.enrolByTokenLocked(in.EnrolToken)
	if e == nil {
		return 404, errBody("this enrolment link is not valid, was already used, or has expired")
	}
	ch, err := c.takeChallengeLocked(in.ChallengeID, "enrol")
	if err != nil || ch.approver != e.name {
		return 400, errBody("this passkey prompt has expired; reload the page")
	}
	rp, _ := c.rpLocked()
	cred, err := passkey.VerifyRegistration(rp, ch.value, in.Attestation)
	if err != nil {
		return 403, errBody("%v", err)
	}
	if e.trusted {
		// The approver asked for this link and signed for it with a passkey they already have,
		// so the new one counts at once, without the console.
		e.used = true
		if err := c.log.Append("approver_enrolled", map[string]any{
			"approver": e.name, "fingerprint": passkey.Fingerprint(cred), "credential": cred.ID,
			"public_key": cred.PublicKey, "authorised_by": e.by,
		}); err != nil {
			return 500, errBody("%v", err)
		}
		c.st.Approvers[e.name] = append(c.st.Approvers[e.name], &Passkey{Credential: *cred, Added: c.now()})
		delete(c.enrols, e.name)
		if err := c.saveLocked(); err != nil {
			return 500, errBody("%v", err)
		}
		return 200, map[string]string{"approver": e.name, "fingerprint": passkey.Fingerprint(cred), "enrolled": "yes"}
	}
	// One link registers one passkey. It is kept aside until the admin confirms it on the
	// console; until then it can approve nothing.
	e.used, e.pending = true, cred
	return 200, map[string]string{"approver": e.name, "fingerprint": passkey.Fingerprint(cred)}
}
