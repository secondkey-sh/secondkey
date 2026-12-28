package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Touch ID on one Mac approving an unlock another Mac asked for.
//
// Two Macs of one broker. The Mac that asks keeps the keys; the Mac that approves has the app,
// a local agent and Touch ID keys a passkey allowed, and need have no SSH key of its own.
//
// The asking Mac decides for itself whether the other counts. Its own list (approvers.json)
// names the other Mac's Touch ID keys, put there by a person at this Mac as root, who compared
// their code with the one the other Mac's app shows (secondkey trust add). The entry counts only
// while the passkey signature that allowed those keys checks against a passkey on the same list.
// At each change of halves this agent locks one more copy of a passkeys' half to each such
// Mac's box key.
//
// The approving Mac asks the broker which requests wait, shows one in its app, and has Touch ID
// sign the text that approves it. It has no record of the request, so it works the request's
// hash out from what the broker showed and signs only a text that names that hash: what the
// window shows is what is signed. For a key kept only with passkeys its chip also answers for
// its copy; from that this agent works out the key that opens a copy for the Mac and the SSH key
// the window showed, locks it to the request's one-time key and sends it with the signature. The
// chip's answer itself goes nowhere: it would open any copy the broker had named in its place. A
// broker that lies about the request gets a signature the asking Mac refuses; it can also give
// its own one-time key and so read what opens the copy, which is the broker's half of that one
// key and nothing more (the docs say so).

// usableMacs is the other Macs on the list whose keys a passkey still on the list allowed.
func usableMacs(list *wire.TrustList) []wire.TrustedMac {
	if list == nil {
		return nil
	}
	var out []wire.TrustedMac
	for _, m := range list.Macs {
		if CheckTouchIDAllowed(list, m.Agent, m.PublicKey, m.BoxKey, m.Proof) == nil {
			out = append(out, m)
		}
	}
	return out
}

// checkMacs reads the Macs of a list from its file: each a name and two keys of the right
// shape, with the code worked out again from the keys.
func checkMacs(path string, list *wire.TrustList) error {
	for i := range list.Macs {
		m := &list.Macs[i]
		if !wire.ValidName(m.Agent) {
			return fmt.Errorf("%s: another Mac on the list has a bad name", path)
		}
		if _, err := wire.TouchIDKey(m.PublicKey); err != nil {
			return fmt.Errorf("%s: the Touch ID key of %q is damaged", path, m.Agent)
		}
		if err := wire.TouchIDBoxKey(m.BoxKey); err != nil {
			return fmt.Errorf("%s: the Touch ID key of %q is damaged", path, m.Agent)
		}
		m.Code = wire.TouchIDCode(m.PublicKey, m.BoxKey)
	}
	return nil
}

// macCopies locks a passkeys' half to each other Mac's box key, by that Mac's name.
func macCopies(agent, key string, half []byte, macs []wire.TrustedMac, body *wire.KeyHalves) error {
	for _, m := range macs {
		box, err := sealbox.SealP256(m.BoxKey, wire.TouchIDHalfInfo(agent, key), half)
		if err != nil {
			return err
		}
		if body.Macs == nil {
			body.Macs, body.MacKeys = map[string]string{}, map[string]string{}
		}
		body.Macs[m.Agent] = base64.StdEncoding.EncodeToString(box)
		body.MacKeys[m.Agent] = base64.StdEncoding.EncodeToString(m.BoxKey)
	}
	return nil
}

// openMacCopy opens the copy another Mac's Touch ID, or a phone's Face ID, released, with what
// that device sent for it, which came locked to this request's one-time key. boxKey is the
// device's box key from this Mac's own list.
//
// A device of now sends the key that opens the copy; one from before sends its chip's answer,
// which that key is worked out from here. Each has its own field and is locked for its own
// purpose, so one is never read as the other.
func (a *KeyAgent) openMacCopy(p *pendingUnlock, boxKey []byte, g *wire.GrantView, box []byte) ([]byte, error) {
	info := wire.TouchIDHalfInfo(a.c.Cfg.Agent, p.key)
	if g.AnswerKey != "" {
		sealed, err := base64.StdEncoding.DecodeString(g.AnswerKey)
		if err != nil {
			return nil, errors.New("the other Mac sent nothing that opens its copy of the key's half")
		}
		key, err := sealbox.Open(p.priv, wire.AnswerKeyInfo(a.c.Cfg.Agent, p.key, p.id), sealed)
		if err != nil {
			return nil, errors.New("what the other Mac sent was not locked to this request")
		}
		defer clear(key)
		return sealbox.OpenP256Key(key, info, box)
	}
	sealed, err := base64.StdEncoding.DecodeString(g.Answer)
	if err != nil || len(sealed) == 0 {
		return nil, errors.New("the other Mac sent nothing that opens its copy of the key's half")
	}
	shared, err := sealbox.Open(p.priv, wire.MacAnswerInfo(a.c.Cfg.Agent, p.key, p.id), sealed)
	if err != nil {
		return nil, errors.New("what the other Mac sent was not locked to this request")
	}
	defer clear(shared)
	if len(shared) != 32 {
		return nil, errors.New("the other Mac sent a bad answer from its chip")
	}
	return sealbox.OpenP256Shared(shared, boxKey, info, box)
}

// link is a broker this Mac's Touch ID may approve at: the agent's own, for the other Macs of
// that broker, and each one named under approve_for in config.toml, where this Mac is only an
// approver. A Mac that has a broker of its own (its own keys, its own passkey) approves for
// another Mac through such a link, with the same Touch ID keys and the same enrolment key.
type link struct {
	c *Client
	// name is how the other side is shown: the name of the broker's machine.
	name   string
	remote bool
	// allowed: that broker says a passkey of its own allowed this Mac's Touch ID keys. Under
	// the agent's lock.
	allowed bool
	// What the broker last said of the other Macs' keys, and when by the agent's own clock;
	// reached: it answered the last time it was asked. Under the agent's lock.
	keys    []wire.MacKey
	keysAt  time.Duration
	reached bool
	// names: what the broker says each other Mac's person called it, by agent. Under the
	// agent's lock; shown only, beside the name this Mac knows it by.
	names map[string]string
	// steps: the shorter times that broker says it takes on an approval, in seconds; none from
	// a broker from before it said any. Under the agent's lock. It only narrows what this
	// Mac's window offers: the broker checks the time itself.
	steps []int64
}

// otherRequest is a waiting request of another Mac, and the broker it came from.
type otherRequest struct {
	v wire.ApprovalView
	l *link
}

// ApproveFor is one entry of approve_for in config.toml: another broker, and this Mac's name
// there.
type ApproveFor struct {
	Broker string `toml:"broker"`
	Agent  string `toml:"agent"`
}

// CheckApproveFor says whether a broker's address and a name are fit for config.toml.
func CheckApproveFor(broker, agent string) error {
	u, err := url.Parse(broker)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.User != nil {
		return fmt.Errorf("%q is not a broker's address: it looks like https://mac-mini.example.ts.net:9443", broker)
	}
	if !wire.ValidName(agent) {
		return fmt.Errorf("%q is not a name for this Mac: letters, digits, dots, dashes and underscores", agent)
	}
	return nil
}

// linkName is the machine a broker's address names, for a person to read.
func linkName(broker string) string {
	u, err := url.Parse(broker)
	if err != nil || u.Hostname() == "" {
		return broker
	}
	host := u.Hostname()
	if i := strings.IndexByte(host, '.'); i > 0 && net.ParseIP(host) == nil {
		return host[:i]
	}
	return host
}

// makeLinks sets up the agent's own broker and those of approve_for.
func (a *KeyAgent) makeLinks() error {
	a.links = []*link{{c: a.c, name: a.c.Cfg.Agent}}
	seen := map[string]bool{strings.TrimRight(a.c.Cfg.Broker, "/"): true}
	for _, f := range a.c.Cfg.ApproveFor {
		broker := strings.TrimRight(f.Broker, "/")
		if err := CheckApproveFor(broker, f.Agent); err != nil {
			return fmt.Errorf("config.toml: approve_for: %v", err)
		}
		if seen[broker] {
			continue
		}
		seen[broker] = true
		c := &Client{Home: a.c.Home, Cfg: Config{Broker: broker, Agent: f.Agent}, signer: a.c.signer, http: a.c.http}
		a.links = append(a.links, &link{c: c, name: linkName(broker), remote: true})
	}
	return nil
}

// allLinks is the brokers to ask; an agent made without any (a test) has its own.
func (a *KeyAgent) allLinks() []*link {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.links == nil {
		a.links = []*link{{c: a.c, name: a.c.Cfg.Agent}}
	}
	return a.links
}

// syncLinksSoon runs syncLinks apart from the caller, one at a time, and not more than twice a
// minute unless now: another broker may be out of reach, and nothing here waits for it.
func (a *KeyAgent) syncLinksSoon(now bool) {
	a.mu.Lock()
	if a.linksBusy || (!now && contNow()-a.linksAt < 30*time.Second && a.linksAt != 0) {
		a.mu.Unlock()
		return
	}
	a.linksBusy = true
	a.mu.Unlock()
	go func() {
		a.syncLinks()
		a.mu.Lock()
		a.linksBusy, a.linksAt = false, contNow()
		a.mu.Unlock()
	}()
}

// syncLinks offers this Mac's Touch ID keys to each other broker it approves at, and learns
// whether a passkey there allowed them. Nothing is checked here: an approval made with these
// keys is checked by that broker's signer and by the Mac that asked, against its own list.
func (a *KeyAgent) syncLinks() {
	st, err := loadTouchID(a.c.Home)
	for _, l := range a.allLinks() {
		if !l.remote {
			continue
		}
		if err != nil || st == nil {
			a.mu.Lock()
			l.allowed = false
			a.mu.Unlock()
			continue
		}
		var v wire.TouchIDView
		status, err := l.c.call("GET", "/v1/touchid", nil, &v)
		if status == 404 || (err == nil && !sameKeys(&v, st)) {
			_, err = l.c.call("POST", "/v1/touchid", wire.TouchIDOffer{PublicKey: st.PublicKey, BoxKey: st.BoxKey}, &v)
		}
		if err != nil {
			continue // out of reach: what was known stands
		}
		a.mu.Lock()
		was := l.allowed
		l.allowed = v.Allowed && sameKeys(&v, st)
		now := l.allowed
		a.mu.Unlock()
		if now && !was {
			a.logf("a passkey at %s allowed this Mac's Touch ID keys %s: it can approve for that Mac once that Mac accepts them", l.name, wire.TouchIDCode(st.PublicKey, st.BoxKey))
		}
	}
}

// unlinkTouchID tells the other brokers that this Mac's Touch ID keys are gone.
func (a *KeyAgent) unlinkTouchID() {
	for _, l := range a.allLinks() {
		if l.remote {
			_, _ = l.c.call("DELETE", "/v1/touchid", nil, nil)
			a.mu.Lock()
			l.allowed = false
			a.mu.Unlock()
		}
	}
}

// watchOthers keeps asking one broker which requests of other Macs wait, while this Mac has
// Touch ID keys. It holds one call open, which the broker answers when the list changes.
func (a *KeyAgent) watchOthers(ctx context.Context, l *link) {
	have := ""
	pause := func(d time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(d):
			return true
		}
	}
	for ctx.Err() == nil {
		if st, err := loadTouchID(a.c.Home); err != nil || st == nil {
			a.setOthers(l, nil)
			have = ""
			if !pause(10 * time.Second) {
				return
			}
			continue
		}
		var list wire.ApprovalList
		_, err := l.c.call("GET", "/v1/approvals?wait=25&have="+url.QueryEscape(have), nil, &list)
		if err != nil {
			// A broker out of reach, or one from before this: nothing waits that this Mac
			// could approve.
			a.setOthers(l, nil)
			a.setMacKeys(l, nil, false)
			a.setSteps(l, nil)
			have = ""
			var api *APIError
			wait := 15 * time.Second
			if errors.As(err, &api) {
				wait = time.Minute
			}
			if !pause(wait) {
				return
			}
			continue
		}
		have = list.Have
		a.setOthers(l, list.Requests)
		a.setMacKeys(l, list.Keys, true)
		a.setMacNames(l, list.Names)
		a.setSteps(l, list.Times)
	}
}

// setSteps keeps the shorter times one broker says it takes. The broker's word, used only to
// offer fewer times in this Mac's window: a list too long to be one is read as none.
func (a *KeyAgent) setSteps(l *link, steps []int64) {
	if len(steps) > 32 {
		steps = nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	l.steps = slices.Clone(steps)
}

// setMacNames keeps what one broker says the other Macs are called, for the app to show beside
// the names this Mac knows them by. Like the keys it is the broker's word, checked for shape
// and used for nothing else.
func (a *KeyAgent) setMacNames(l *link, list map[string]string) {
	names := map[string]string{}
	for agent, n := range list {
		if len(names) == maxMacKeys {
			break
		}
		if wire.ValidName(agent) && agent != l.c.Cfg.Agent && wire.ValidDisplayName(n) {
			names[agent] = n
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !maps.Equal(l.names, names) {
		l.names = names
		a.pendChangedLocked()
	}
}

// remoteName is what the person at another broker's Mac called it: the one name that broker
// gives, other than this Mac's own.
func (l *link) remoteName() string {
	if len(l.names) != 1 {
		return ""
	}
	for _, n := range l.names {
		return n
	}
	return ""
}

// How much of another Mac's keys this agent keeps to show: a broker's list is not trusted to
// be short.
const (
	maxMacKeys     = 200
	maxMacKeyHosts = 2000
)

// oneLine says whether a text from a broker is fit to show in one line of the app.
func oneLine(s string) bool {
	return len(s) <= 200 && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// setMacKeys keeps what one broker says of the other Macs' keys, for the app to show, and
// wakes the app's watch when their state changed. It is the broker's word and is used for
// nothing else: an approval is checked against the request's own facts, and this Mac unlocks
// nothing with it. Every name is checked before it is kept, as the app puts them on screen.
func (a *KeyAgent) setMacKeys(l *link, list []wire.MacKey, reached bool) {
	var keys []wire.MacKey
	for _, k := range list {
		if len(keys) == maxMacKeys {
			break
		}
		if !wire.ValidName(k.Agent) || !wire.ValidName(k.Name) || k.Agent == l.c.Cfg.Agent || len(k.Hosts) > maxMacKeyHosts ||
			slices.ContainsFunc(k.Hosts, func(h string) bool { return !wire.ValidName(h) }) ||
			slices.ContainsFunc(k.Limited, func(h string) bool { return !slices.Contains(k.Hosts, h) }) ||
			slices.ContainsFunc(k.Users, func(u string) bool { return !wire.ValidUser(u) }) ||
			len(k.Programs) > 50 || !oneLine(k.By) || slices.ContainsFunc(k.Programs, func(s string) bool { return !oneLine(s) }) {
			continue
		}
		// One agent has one key of a name: a second is not kept.
		if slices.ContainsFunc(keys, func(o wire.MacKey) bool { return o.Agent == k.Agent && o.Name == k.Name }) {
			continue
		}
		if !k.Unlocked || k.Left <= 0 {
			k.Unlocked, k.Left, k.By, k.Limited, k.Programs = false, 0, "", nil, nil
		}
		// Never null to the app, which reads a list there.
		if k.Hosts == nil {
			k.Hosts = []string{}
		}
		keys = append(keys, k)
	}
	same := func(x, y wire.MacKey) bool {
		x.Left, y.Left = 0, 0
		return reflect.DeepEqual(x, y)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	changed := l.reached != reached || !slices.EqualFunc(l.keys, keys, same)
	l.keys, l.keysAt, l.reached = keys, contNow(), reached
	if changed {
		a.pendChangedLocked()
	}
}

// setOthers keeps one broker's list and wakes the app's watch when it changed.
func (a *KeyAgent) setOthers(l *link, list []wire.ApprovalView) {
	next := map[string]otherRequest{}
	for _, v := range list {
		r := &v.Request
		// Names from the broker are shown and sent back; they are checked first.
		if !wire.ValidID(r.ID) || !wire.ValidName(r.Agent) || !wire.ValidName(r.Key) || r.Agent == l.c.Cfg.Agent || r.Mode != "key" {
			continue
		}
		next[r.ID] = otherRequest{v: v, l: l}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	changed := false
	was := 0
	for id, o := range a.others {
		if o.l != l {
			continue
		}
		was++
		if n, ok := next[id]; !ok || n.v.Ready != o.v.Ready {
			changed = true
		}
		delete(a.others, id)
		if _, still := next[id]; !still {
			delete(a.otherEph, id)
		}
	}
	if a.others == nil {
		a.others = map[string]otherRequest{}
	}
	now := 0
	for id, o := range next {
		// A request this agent made itself, or one another broker listed, keeps its id.
		if _, mine := a.pend[id]; mine {
			continue
		}
		if _, taken := a.others[id]; taken {
			continue
		}
		a.others[id] = o
		now++
	}
	if changed || now != was {
		a.pendChangedLocked()
	}
}

// otherFacts is what the hash of another Mac's request covers, from what the broker showed.
func otherFacts(v *wire.ApprovalView) (*wire.RequestFacts, error) {
	r := &v.Request
	dur, err := time.ParseDuration(r.Duration)
	if err != nil || dur <= 0 {
		return nil, errors.New("the broker did not say how long the request is for")
	}
	return &wire.RequestFacts{
		ID: r.ID, Agent: r.Agent, Hosts: r.Hosts, User: r.User, Mode: "key", Command: r.Command, Repeat: r.Repeat,
		Duration: dur, Reason: r.Reason, Created: r.Created,
		Key: r.Key, Fingerprint: r.Fingerprint, Recipient: v.Recipient,
		Scope: r.Scope, Program: r.Program,
	}, nil
}

// macName is the Mac a request is from, for a person: the broker's machine, or, among the
// Macs of this agent's own broker, the asking agent's name.
func (o *otherRequest) macName() string {
	if o.l.remote {
		return o.l.name
	}
	return o.v.Request.Agent
}

// otherChallenge gets the broker's nonce for Touch ID here to approve a request of another Mac,
// and checks that the text to sign approves the request as the app will show it.
func (a *KeyAgent) otherChallenge(o otherRequest, want string) AgentReply {
	v, r := o.v, &o.v.Request
	if !v.Ready {
		return AgentReply{Error: v.Why}
	}
	st, err := loadTouchID(a.c.Home)
	if err != nil || st == nil {
		return AgentReply{Error: "Touch ID is not set up on this Mac: turn it on in the app's settings"}
	}
	facts, err := otherFacts(&v)
	if err != nil {
		return AgentReply{Error: err.Error()}
	}
	full := facts.Duration.Truncate(time.Second)
	// Only the times that Mac's broker takes: one from before half a day and a day were among
	// them would refuse those two.
	a.mu.Lock()
	steps := slices.Clone(o.l.steps)
	a.mu.Unlock()
	dur, err := touchIDTimeAmong(want, full, steps)
	if err != nil {
		return AgentReply{Error: err.Error()}
	}
	intent := wire.ApproveIntent("approve", r.ID, wire.RequestHash(facts), dur, nil)
	ch, err := touchIDChallengeFor(o.l.c, "/v1/approvals/"+r.ID+"/touchid/challenge", dur, full, intent,
		"the broker asked Touch ID to sign something other than the request it showed; approve it with a passkey instead")
	if err != nil {
		return AgentReply{Error: err.Error()}
	}
	if len(ch.Ephemeral) > 0 && (wire.TouchIDBoxKey(ch.Ephemeral) != nil || len(v.Recipient) != sealbox.PublicKeySize) {
		return AgentReply{Error: "the broker sent a damaged Touch ID copy; approve with a passkey"}
	}
	users := r.User
	if u, err := wire.ParseKeyUsers(r.User); err == nil {
		users = u.String()
	}
	a.mu.Lock()
	if a.otherEph == nil {
		a.otherEph = map[string][]byte{}
	}
	a.otherEph[r.ID] = bytes.Clone(ch.Ephemeral)
	a.mu.Unlock()
	who, program := otherPrograms(r)
	return AgentReply{Status: "prompt", Prompt: &TouchIDPrompt{
		ID: r.ID, Key: r.Key, For: who + " on the Mac " + o.macName(), Mac: o.macName(), Program: program, AnyProgram: program == "", Reason: r.Reason,
		Duration: dur.String(), Servers: slices.Clone(r.Hosts), Users: users,
		Intent: ch.Intent, Nonce: ch.Nonce, Blob: st.Blob, Expires: ch.Expires,
		BoxBlob: st.BoxBlob, Ephemeral: ch.Ephemeral, Times: touchIDTimesAmong(full, steps),
	}}
}

// otherPrograms is which programs of another Mac a request lets use the key, in words, and the
// one program it names, if it does. Only what is signed counts: with no scope the hash leaves
// the program out, so a name that came with it is nobody's word, and the request is for any
// program, as requests were before scopes.
func otherPrograms(r *wire.RequestView) (words, program string) {
	switch {
	case r.Scope == "" || r.Scope == ScopeAny:
		return "any program", ""
	case r.Program == "":
		// No agent asks so (wire.ValidScope); what it means is not known, so nothing narrower
		// is claimed for it.
		return "any program", ""
	case r.Scope == ScopeApp:
		return "the app " + r.Program, r.Program
	}
	return r.Program, r.Program
}

// otherAnswer is what opens this Mac's copy of the half for the request that was shown, worked
// out from the chip's answer and locked to the request's one-time key. ephemeral is the key the
// chip answered for, as the prompt named it. The key is made for the Mac and the SSH key of the
// request, so it opens no copy for another, whichever copy the broker took the ephemeral key
// from.
func (a *KeyAgent) otherAnswer(v *wire.ApprovalView, boxKey, ephemeral, shared []byte) ([]byte, error) {
	r := &v.Request
	key, err := sealbox.P256BoxKey(shared, ephemeral, boxKey, wire.TouchIDHalfInfo(r.Agent, r.Key))
	if err != nil {
		return nil, errors.New("the app sent a bad answer from the chip")
	}
	defer clear(key)
	return sealbox.Seal(v.Recipient, wire.AnswerKeyInfo(r.Agent, r.Key, r.ID), key)
}

// otherApprove passes Touch ID's signature for another Mac's request to the broker, with what
// opens this Mac's copy, if there is one, locked to that request's one-time key.
func (a *KeyAgent) otherApprove(o otherRequest, intent string, nonce, sig, shared []byte) AgentReply {
	v, r := o.v, &o.v.Request
	st, err := loadTouchID(a.c.Home)
	if err != nil || st == nil {
		return AgentReply{Error: "Touch ID is not set up on this Mac"}
	}
	if err := wire.VerifyTouchID(st.PublicKey, nonce, intent, sig); err != nil {
		return AgentReply{Error: err.Error()}
	}
	// What was signed is this request, for no longer than it asked. The broker checks the text
	// against its nonce and the Mac that asked checks it again at the unlock; this is for the
	// list of what this Mac approved, which shows the time.
	signed, err := wire.ParseIntent(intent)
	asked, aerr := time.ParseDuration(r.Duration)
	if err != nil || aerr != nil || signed.Action != "approve" || signed.Request != r.ID || signed.Only || signed.Duration > asked {
		return AgentReply{Error: "Touch ID signed something other than this request; approve it with a passkey instead"}
	}
	body := wire.MacApproval{Proof: wire.Proof{Intent: intent, Nonce: nonce, Local: &wire.LocalAssertion{PublicKey: st.PublicKey, Signature: sig}}}
	if len(shared) > 0 {
		a.mu.Lock()
		eph := a.otherEph[r.ID]
		a.mu.Unlock()
		if body.AnswerKey, err = a.otherAnswer(&v, st.BoxKey, eph, shared); err != nil {
			return AgentReply{Error: err.Error()}
		}
	}
	if _, err := o.l.c.call("POST", "/v1/approvals/"+r.ID+"/touchid", body, nil); err != nil {
		var api *APIError
		if errors.As(err, &api) && api.Status == 400 && strings.Contains(api.Msg, `unknown field "answer_key"`) {
			// A broker from before refuses every field it does not know. The older form is not
			// sent in its place: it opens more than the request that was shown.
			err = fmt.Errorf("SecondKey on the Mac %s is older and cannot take this approval. Update SecondKey there, or approve this one with your passkey", o.macName())
		}
		return AgentReply{ID: r.ID, Error: err.Error()}
	}
	a.logf("approved request %s of the Mac %s for key %s with Touch ID", r.ID, o.macName(), r.Key)
	_, program := otherPrograms(r)
	done := AgentApproved{Mac: o.macName(), Key: r.Key, Program: program, At: time.Now().Unix(), Seconds: int64(signed.Duration / time.Second)}
	a.mu.Lock()
	a.approved = append([]AgentApproved{done}, a.approved...)
	if len(a.approved) > maxApprovedShown {
		a.approved = a.approved[:maxApprovedShown]
	}
	a.mu.Unlock()
	return AgentReply{ID: r.ID, Status: "approved"}
}

// other is the waiting request of another Mac with this id, if a broker listed one.
func (a *KeyAgent) other(id string) (otherRequest, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	o, ok := a.others[id]
	return o, ok
}

// AgentOther is a request of another Mac that waits, which Touch ID here may approve.
type AgentOther struct {
	ID      string `json:"id"`
	Mac     string `json:"mac"`
	Key     string `json:"key"`
	Program string `json:"program,omitempty"`
	// AnyProgram: the unlock is for every program on that Mac, not for one it names.
	AnyProgram bool `json:"any_program,omitempty"`
	// Ready: Touch ID here can approve it now. Not yet, for a key kept only with passkeys
	// whose copy for this Mac is made at its next unlock.
	Ready bool `json:"ready"`
	// What it asks for, as the broker showed it, for the other Mac's page. The Touch ID window
	// shows the same from the prompt, after the text to sign was checked against it.
	Seconds int64  `json:"seconds,omitempty"`
	Servers int    `json:"servers,omitempty"`
	Users   string `json:"users,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// othersLocked lists them, in the order of their ids.
func (a *KeyAgent) othersLocked() []AgentOther {
	var out []AgentOther
	for _, o := range a.others {
		r := &o.v.Request
		_, program := otherPrograms(r)
		v := AgentOther{ID: r.ID, Mac: o.macName(), Key: r.Key, Program: program, AnyProgram: program == "", Ready: o.v.Ready, Servers: len(r.Hosts)}
		if d, err := time.ParseDuration(r.Duration); err == nil && d > 0 {
			v.Seconds = int64(d / time.Second)
		}
		if u, err := wire.ParseKeyUsers(r.User); err == nil {
			v.Users = strings.Join(u.Union(), ", ")
		}
		if oneLine(r.Reason) {
			v.Reason = r.Reason
		}
		out = append(out, v)
	}
	slices.SortFunc(out, func(x, y AgentOther) int { return strings.Compare(x.ID, y.ID) })
	return out
}

// maxApprovedShown is how many of its own approvals for other Macs the agent remembers.
const maxApprovedShown = 10

// AgentApproved is an approval this Mac's Touch ID gave another Mac, since the agent started.
// The record that counts is the broker's audit log; this is for the app to show.
type AgentApproved struct {
	Mac     string `json:"mac"`
	Key     string `json:"key"`
	Program string `json:"program,omitempty"`
	Seconds int64  `json:"seconds,omitempty"`
	At      int64  `json:"at"`
}

// AgentMac is another Mac this Mac's Touch ID approves for, as the app shows it: one for each
// broker under approve_for, and one for each other Mac of the agent's own broker.
type AgentMac struct {
	Name string `json:"name"`
	// Site: where that Mac's approval pages are, when this agent knows. Agent: this Mac's name
	// at that broker. Remote: the broker is not this agent's own.
	Site   string `json:"site,omitempty"`
	Agent  string `json:"agent,omitempty"`
	Remote bool   `json:"remote,omitempty"`
	// Display: what the person at that Mac called it, as its broker says; shown beside Name.
	Display string `json:"display,omitempty"`
	// Allowed: a passkey there allowed this Mac's Touch ID keys. Reached: its broker answered
	// the last time it was asked. Told: that broker says what the Mac's keys are.
	Allowed bool          `json:"allowed"`
	Reached bool          `json:"reached"`
	Keys    []AgentMacKey `json:"keys,omitempty"`
}

// AgentMacKey is a key of another Mac and its state, as that Mac's broker told it. Nothing here
// was checked by this Mac, and nothing here unlocks.
type AgentMacKey struct {
	Name    string   `json:"name"`
	Servers []string `json:"servers"`
	Users   []string `json:"users,omitempty"`
	Ready   bool     `json:"ready,omitempty"`
	Online  bool     `json:"online,omitempty"`
	// Unlocked: for Left more seconds, By whom, for which Programs, on Limited servers only
	// when not on all. ByHere: this Mac's Touch ID approved it.
	Unlocked bool     `json:"unlocked,omitempty"`
	Left     int64    `json:"left,omitempty"`
	By       string   `json:"by,omitempty"`
	ByHere   bool     `json:"by_here,omitempty"`
	Limited  []string `json:"limited,omitempty"`
	Programs []string `json:"programs,omitempty"`
}

// macsLocked is the other Macs this one approves for. own: a passkey of the agent's own broker
// allowed this Mac's Touch ID, so the other Macs of that broker count.
func (a *KeyAgent) macsLocked(own bool, site string) []AgentMac {
	var out []AgentMac
	now := contNow()
	for _, l := range a.links {
		if !l.remote && !own {
			continue
		}
		byName := map[string]int{}
		mac := func(agent string) *AgentMac {
			name := agent
			if l.remote {
				name = l.name
			}
			i, ok := byName[name]
			if !ok {
				i = len(out)
				byName[name] = i
				m := AgentMac{Name: name, Remote: l.remote, Allowed: l.allowed || !l.remote, Reached: l.reached}
				if l.remote {
					m.Site, m.Agent, m.Display = l.c.Cfg.Broker, l.c.Cfg.Agent, l.remoteName()
				} else {
					m.Site, m.Display = site, l.names[agent]
				}
				out = append(out, m)
			}
			return &out[i]
		}
		if l.remote {
			mac("")
		}
		gone := int64((now - l.keysAt) / time.Second)
		for _, k := range l.keys {
			v := AgentMacKey{Name: k.Name, Servers: k.Hosts, Users: k.Users, Ready: k.Ready, Online: k.Online}
			// The seconds left are counted down by this agent's own clock since the broker
			// said them, so a key is not shown unlocked past its time while the broker is
			// out of reach.
			if k.Unlocked && k.Left > gone {
				v.Unlocked, v.Left, v.By, v.Limited, v.Programs = true, k.Left-gone, k.By, k.Limited, k.Programs
				v.ByHere = k.By == wire.MacApprover(l.c.Cfg.Agent)
			}
			m := mac(k.Agent)
			m.Keys = append(m.Keys, v)
		}
	}
	return out
}

// sameKeys says whether a Touch ID record at the broker is for these keys.
func sameKeys(v *wire.TouchIDView, st *touchIDState) bool {
	return bytes.Equal(v.PublicKey, st.PublicKey) && bytes.Equal(v.BoxKey, st.BoxKey)
}

// TouchIDLink is one other broker this Mac's Touch ID approves at, as the app shows it.
type TouchIDLink struct {
	// Name: that broker's machine. Site: its address. Agent: this Mac's name there.
	Name  string `json:"name"`
	Site  string `json:"site"`
	Agent string `json:"agent"`
	// Allowed: a passkey there allowed this Mac's keys. The Mac there must accept them too
	// (secondkey trust add), which only an approval shows.
	Allowed bool `json:"allowed"`
}

func (a *KeyAgent) touchIDLinks() []TouchIDLink {
	var out []TouchIDLink
	for _, l := range a.allLinks() {
		if l.remote {
			a.mu.Lock()
			out = append(out, TouchIDLink{Name: l.name, Site: l.c.Cfg.Broker, Agent: l.c.Cfg.Agent, Allowed: l.allowed})
			a.mu.Unlock()
		}
	}
	return out
}
