package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Touch ID on this Mac, as a second way to approve an unlock, beside the phone.
//
// The menu bar app makes two keys in the Secure Enclave that work only with Touch ID, and hands
// them to this agent, which keeps them in its own home: one signs approvals, the other (the box
// key) opens copies of halves. The chip ties the keys to the user's session, so the agent cannot
// use them; and the user's other programs, an AI agent among them, cannot read them here. The
// agent gives them back only to the installed app, which shows a request as this agent has it
// and asks for Touch ID to sign the text that approves it.
//
// For a key kept only with passkeys the broker cannot open its half, so this agent, at each
// change of halves, locks one more copy to the box key (halvesBody). A Touch ID approval
// releases that copy; under the same touch the chip exchanges with the copy's ephemeral key, and
// the app hands the agent the shared secret, which opens the copy here. The app never sees the
// copy, and the broker never sees the secret.
//
// The keys approve nothing until a passkey on this Mac's list allows them, on the Passkeys page,
// by signing wire.TouchIDIntent. The agent checks that signature itself, every time it reads
// its list: keys a passkey has not allowed, or allowed for another agent, are not on the list,
// and no copy is locked to them.

// TouchIDApprover is who approved, on an unlock that Touch ID approved.
const TouchIDApprover = "Touch ID"

// AppHashPath is where the installer writes the code hash of /Applications/SecondKey.app.
const AppHashPath = "/Library/SecondKey/app.cdhash"

const touchIDFile = "touchid.json"

// maxTouchIDBlob bounds the Secure Enclave's wrapped key, which is a few hundred bytes.
const maxTouchIDBlob = 8192

// installedApp checks that a process is the installed menu bar app. Tests replace it.
var installedApp = osInstalledApp

// touchIDState is the Touch ID key, kept in the agent's home.
type touchIDState struct {
	PublicKey []byte `json:"public_key"`
	// Blob is the key as the Secure Enclave wrapped it. It works only in the user's session and
	// only with Touch ID; the agent gives it to nobody but the installed app. BoxKey and BoxBlob
	// are the same for the key that opens copies.
	Blob    []byte `json:"blob"`
	BoxKey  []byte `json:"box_key"`
	BoxBlob []byte `json:"box_blob"`
	// Proof is the passkey's signature that allowed the key, as the broker passed it on.
	Proof *wire.Proof `json:"proof,omitempty"`
}

func touchIDPath(home string) string { return filepath.Join(home, touchIDFile) }

func loadTouchID(home string) (*touchIDState, error) {
	b, err := os.ReadFile(touchIDPath(home))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st touchIDState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("%s is not a Touch ID key: %v", touchIDPath(home), err)
	}
	if _, err := wire.TouchIDKey(st.PublicKey); err != nil || len(st.Blob) == 0 {
		return nil, fmt.Errorf("%s is not a Touch ID key", touchIDPath(home))
	}
	if len(st.BoxKey) == 0 {
		return nil, errTouchIDOld
	}
	if wire.TouchIDBoxKey(st.BoxKey) != nil || len(st.BoxBlob) == 0 {
		return nil, fmt.Errorf("%s is not a Touch ID key", touchIDPath(home))
	}
	return &st, nil
}

// errTouchIDOld: keys from a version that made no box key. They are dropped, and Touch ID is
// set up again from the app.
var errTouchIDOld = errors.New("Touch ID was set up by an older version; turn it on again in the app's settings")

func saveTouchID(home string, st *touchIDState) error {
	b, err := json.MarshalIndent(st, "", " ")
	if err != nil {
		return err
	}
	return writeAtomic(touchIDPath(home), append(b, '\n'))
}

func touchIDStamp(home string) string {
	st, err := os.Stat(touchIDPath(home))
	if err != nil {
		return "none"
	}
	return fmt.Sprintf("%d %d", st.ModTime().UnixNano(), st.Size())
}

// CheckTouchIDAllowed checks that proof is a passkey on list allowing the keys pub and box for
// agent.
func CheckTouchIDAllowed(list *wire.TrustList, agent string, pub, box []byte, proof *wire.Proof) error {
	if list == nil || len(list.Passkeys) == 0 || list.RPID == "" || list.Origin == "" {
		return errors.New("this Mac has no list of passkeys, so no passkey can allow Touch ID")
	}
	if proof == nil || proof.Local != nil || len(proof.Assertion.Signature) == 0 {
		return errors.New("no passkey has allowed Touch ID on this Mac yet")
	}
	if _, _, err := checkPasskey(list, proof); err != nil {
		return err
	}
	who, hash, err := wire.ParseTouchIDIntent(proof.Intent)
	if err != nil {
		return err
	}
	if who != agent || !bytes.Equal(hash, wire.TouchIDHash(pub, box)) {
		return errors.New("the passkey allowed another Mac's Touch ID key")
	}
	return nil
}

// touchIDLocal is the Touch ID key this agent accepts approvals from, or nil. Called with the
// list just read, under a.mu.
func (a *KeyAgent) touchIDLocal(list *wire.TrustList) *wire.TrustedLocal {
	st, err := loadTouchID(a.c.Home)
	if err != nil {
		a.logf("the Touch ID key cannot be read, so Touch ID approves nothing: %v", err)
		return nil
	}
	if st == nil || st.Proof == nil {
		return nil
	}
	if err := CheckTouchIDAllowed(list, a.c.Cfg.Agent, st.PublicKey, st.BoxKey, st.Proof); err != nil {
		a.logf("Touch ID approves nothing: %v", err)
		return nil
	}
	return &wire.TrustedLocal{PublicKey: st.PublicKey, BoxKey: st.BoxKey, Code: wire.TouchIDCode(st.PublicKey, st.BoxKey)}
}

// AgentTouchID is Touch ID on this Mac, as the app shows it. State is offered (waiting for a
// passkey to allow it on the Passkeys page), allowed, or approver: a passkey allowed it, but
// this Mac has no list of passkeys that says so, so it approves only for other Macs.
type AgentTouchID struct {
	State string `json:"state"`
	Code  string `json:"code"`
	// Links: the other brokers this Mac approves at, from approve_for in config.toml.
	Links []TouchIDLink `json:"links,omitempty"`
}

// TouchIDPrompt is what the app shows and asks Touch ID to sign: the request as this agent has
// it, the text that approves it, with the broker's nonce, and the key to sign with. Ephemeral,
// for a key kept with passkeys, is the key the box key exchanges with under the same touch.
type TouchIDPrompt struct {
	ID       string    `json:"id"`
	Key      string    `json:"key"`
	For      string    `json:"for"`
	Program  string    `json:"program,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Duration string    `json:"duration"`
	Servers  []string  `json:"servers"`
	Users    string    `json:"users"`
	Intent   string    `json:"intent"`
	Nonce    []byte    `json:"nonce"`
	Blob     []byte    `json:"blob"`
	Expires  time.Time `json:"expires"`
	// AnyProgram: every program of that Mac may use the key, not only the one that asked. The
	// window says it apart, where it cannot be missed.
	AnyProgram bool `json:"any_program,omitempty"`
	// Mac: the request is another Mac's, of this name; For says so in words.
	Mac       string `json:"mac,omitempty"`
	BoxBlob   []byte `json:"box_blob,omitempty"`
	Ephemeral []byte `json:"ephemeral,omitempty"`
	// Times: what the app may offer instead of Duration, the time asked first. Picking one asks
	// for a new prompt (touchid.prompt with that duration): a new text and nonce from the
	// broker, which this agent checks again.
	Times []string `json:"times,omitempty"`
}

// touchIDTime reads the time the app asks a prompt to be for: none is the time asked, any other
// must be one of the shorter times offered. The broker checks the same, and the agent that asked
// checks the signed text at the unlock.
func touchIDTime(want string, asked time.Duration) (time.Duration, error) {
	if want == "" {
		return asked, nil
	}
	d, err := time.ParseDuration(want)
	if err != nil || !wire.MayApproveFor(asked, d) {
		return 0, fmt.Errorf("Touch ID approves for the time asked (%s) or one of the shorter times offered, never longer", asked)
	}
	return d, nil
}

// touchIDTimes is TouchIDPrompt.Times.
func touchIDTimes(asked time.Duration) []string {
	var out []string
	for _, d := range wire.ShorterTimes(asked) {
		out = append(out, d.String())
	}
	return out
}

// touchIDTimeAmong is touchIDTime for a request of another Mac, whose broker takes steps.
func touchIDTimeAmong(want string, asked time.Duration, steps []int64) (time.Duration, error) {
	if want == "" {
		return asked, nil
	}
	d, err := time.ParseDuration(want)
	if err != nil || !wire.MayApproveForAmong(asked, d, steps) {
		return 0, fmt.Errorf("Touch ID approves for the time asked (%s) or one of the shorter times offered, never longer", asked)
	}
	return d, nil
}

// touchIDTimesAmong is TouchIDPrompt.Times for a request of another Mac.
func touchIDTimesAmong(asked time.Duration, steps []int64) []string {
	var out []string
	for _, d := range wire.ShorterTimesAmong(asked, steps) {
		out = append(out, d.String())
	}
	return out
}

// touchIDChallengeFor asks the broker for the text Touch ID is to sign, for dur, and checks it
// is want; if not, the error is other. A broker from before shorter times answers for the time
// asked whatever it is sent.
func touchIDChallengeFor(c *Client, path string, dur, asked time.Duration, want, other string) (*wire.TouchIDChallenge, error) {
	var body any
	if dur != asked {
		body = wire.TouchIDFor{Seconds: int64(dur / time.Second)}
	}
	var ch wire.TouchIDChallenge
	if _, err := c.call("POST", path, body, &ch); err != nil {
		return nil, err
	}
	if ch.Intent != want {
		if in, err := wire.ParseIntent(ch.Intent); err == nil && dur != asked && in.Duration == asked {
			return nil, errors.New("the broker cannot approve for a shorter time yet; pick the time asked, or approve on the approval site")
		}
		return nil, errors.New(other)
	}
	return &ch, nil
}

// fromApp refuses a caller that is not the installed menu bar app.
func (a *KeyAgent) fromApp(ac *agentConn) error {
	if ac.peer == 0 || ac.chain() == nil {
		return errors.New("the program that asked has quit")
	}
	if err := installedApp(ac.peer, ac.token); err != nil {
		return fmt.Errorf("Touch ID is set up and used from the SecondKey app only: %v", err)
	}
	// The same process still: not another that got its number in the meantime.
	if ac.chain() == nil {
		return errors.New("the program that asked has quit")
	}
	return nil
}

func (a *KeyAgent) touchIDStatus() *AgentTouchID {
	st, err := loadTouchID(a.c.Home)
	if err != nil || st == nil {
		return nil
	}
	out := &AgentTouchID{State: "offered", Code: wire.TouchIDCode(st.PublicKey, st.BoxKey), Links: a.touchIDLinks()}
	a.mu.Lock()
	approver := a.approver
	a.mu.Unlock()
	switch list := a.trusted(); {
	case list != nil && list.Local != nil && bytes.Equal(list.Local.PublicKey, st.PublicKey):
		out.State = "allowed"
	case approver:
		out.State = "approver"
	}
	return out
}

// touchIDOffer keeps the app's new keys and offers them to the broker for a passkey to allow.
func (a *KeyAgent) touchIDOffer(pub, blob, box, boxBlob []byte) AgentReply {
	if _, err := wire.TouchIDKey(pub); err != nil {
		return AgentReply{Error: err.Error()}
	}
	if err := wire.TouchIDBoxKey(box); err != nil {
		return AgentReply{Error: err.Error()}
	}
	if len(blob) == 0 || len(blob) > maxTouchIDBlob || len(boxBlob) == 0 || len(boxBlob) > maxTouchIDBlob {
		return AgentReply{Error: "the app sent no usable Touch ID key"}
	}
	if old, _ := loadTouchID(a.c.Home); old == nil || !bytes.Equal(old.PublicKey, pub) || !bytes.Equal(old.BoxKey, box) {
		st := &touchIDState{PublicKey: bytes.Clone(pub), Blob: bytes.Clone(blob), BoxKey: bytes.Clone(box), BoxBlob: bytes.Clone(boxBlob)}
		if err := saveTouchID(a.c.Home, st); err != nil {
			return AgentReply{Error: fmt.Sprintf("the Touch ID key could not be kept: %v", err)}
		}
		a.logf("Touch ID key %s offered; it approves nothing until a passkey allows it", wire.TouchIDCode(pub, box))
	}
	a.syncTouchID()
	a.syncLinksSoon(true)
	return AgentReply{Status: "offered", TouchID: a.touchIDStatus()}
}

func (a *KeyAgent) touchIDRemove() AgentReply {
	if err := os.Remove(touchIDPath(a.c.Home)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return AgentReply{Error: fmt.Sprintf("the Touch ID key could not be removed: %v", err)}
	}
	a.logf("Touch ID key removed")
	go a.unlinkTouchID()
	if _, err := a.c.call("DELETE", "/v1/touchid", nil, nil); err != nil {
		return AgentReply{Status: "removed", Warning: "The Mac no longer accepts Touch ID, but the broker could not be told: " + err.Error()}
	}
	return AgentReply{Status: "removed"}
}

// syncTouchID offers the key to the broker until a passkey allows it, then keeps the passkey's
// signature, once it has checked it.
func (a *KeyAgent) syncTouchID() {
	st, err := loadTouchID(a.c.Home)
	if errors.Is(err, errTouchIDOld) {
		// Keys from before the box key: Touch ID could approve only some keys with them. Gone
		// here and at the broker; the app offers to set it up again.
		if os.Remove(touchIDPath(a.c.Home)) == nil {
			a.logf("%v", err)
			_, _ = a.c.call("DELETE", "/v1/touchid", nil, nil)
		}
		return
	}
	if err != nil || st == nil || st.Proof != nil {
		return
	}
	var v wire.TouchIDView
	status, err := a.c.call("GET", "/v1/touchid", nil, &v)
	same := func() bool { return bytes.Equal(v.PublicKey, st.PublicKey) && bytes.Equal(v.BoxKey, st.BoxKey) }
	if status == 404 || (err == nil && !same()) {
		_, err = a.c.call("POST", "/v1/touchid", wire.TouchIDOffer{PublicKey: st.PublicKey, BoxKey: st.BoxKey}, &v)
	}
	a.mu.Lock()
	a.approver = err == nil && v.Allowed && same()
	a.mu.Unlock()
	if err != nil || !v.Allowed || !same() {
		return
	}
	if err := CheckTouchIDAllowed(a.trusted(), a.c.Cfg.Agent, st.PublicKey, st.BoxKey, v.Proof); err != nil {
		// This Mac cannot check that for itself (it has no list, or another passkey allowed
		// it), so Touch ID approves nothing of its own. It may still approve for other Macs,
		// which check it against their lists. Said once, not at every look.
		a.mu.Lock()
		said := a.touchWarned == err.Error()
		a.touchWarned = err.Error()
		a.mu.Unlock()
		if !said {
			a.logf("the broker says a passkey allowed Touch ID; this Mac cannot check that for its own keys (%v), so it approves only for other Macs", err)
		}
		return
	}
	st.Proof = v.Proof
	if err := saveTouchID(a.c.Home, st); err != nil {
		a.logf("the Touch ID key could not be kept: %v", err)
		return
	}
	a.logf("Touch ID key %s allowed by a passkey on this Mac's list", wire.TouchIDCode(st.PublicKey, st.BoxKey))
}

// touchIDChallenge gets the broker's nonce for Touch ID to approve one of this agent's waiting
// requests, for the time asked or a shorter one (want), and checks that the text to sign
// approves that request as this agent made it, for that time.
func (a *KeyAgent) touchIDChallenge(id, want string) AgentReply {
	list := a.trusted()
	if list == nil || list.Local == nil {
		return AgentReply{Error: "Touch ID is not allowed on this Mac yet: turn it on in the app's settings and allow it on the Passkeys page"}
	}
	a.mu.Lock()
	p := a.pend[id]
	var asked Asked
	var key, who string
	var anyProgram bool
	waiting := p != nil && !p.withdrawn
	if waiting {
		select {
		case <-p.done:
			waiting = false
		default:
			asked, key, who, anyProgram = p.asked, p.key, p.who.describe(), p.who == nil
		}
	}
	a.mu.Unlock()
	if !waiting {
		return AgentReply{Error: "no request " + id + " waits on this Mac"}
	}
	pub, err := a.ownPub(key)
	if err != nil {
		return AgentReply{Error: err.Error()}
	}
	asked.Fingerprint = ssh.FingerprintSHA256(pub)
	full := asked.Granted.Truncate(time.Second) // the signed text counts whole seconds
	dur, err := touchIDTime(want, full)
	if err != nil {
		return AgentReply{Error: err.Error()}
	}
	intent := wire.ApproveIntent("approve", id, wire.RequestHash(askedFacts(&asked)), dur, nil)
	ch, err := touchIDChallengeFor(a.c, "/v1/requests/"+id+"/touchid/challenge", dur, full, intent,
		"the broker asked Touch ID to sign something other than this request; approve it with a passkey instead")
	if err != nil {
		return AgentReply{Error: err.Error()}
	}
	// Any P-256 key: the chip's answer goes only to this agent, and opens nothing but a copy
	// the agent locked itself.
	if len(ch.Ephemeral) > 0 && wire.TouchIDBoxKey(ch.Ephemeral) != nil {
		return AgentReply{Error: "the broker sent a damaged Touch ID copy; approve with a passkey"}
	}
	st, err := loadTouchID(a.c.Home)
	if err != nil || st == nil || !bytes.Equal(st.PublicKey, list.Local.PublicKey) || !bytes.Equal(st.BoxKey, list.Local.BoxKey) {
		return AgentReply{Error: "the Touch ID key changed; try again"}
	}
	users := asked.User
	if u, err := wire.ParseKeyUsers(asked.User); err == nil {
		users = u.String()
	}
	return AgentReply{Status: "prompt", Prompt: &TouchIDPrompt{
		ID: id, Key: key, For: who, Program: asked.Program, AnyProgram: anyProgram, Reason: asked.Reason,
		Duration: dur.String(), Servers: slices.Clone(asked.Servers), Users: users,
		Intent: ch.Intent, Nonce: ch.Nonce, Blob: st.Blob, Expires: ch.Expires,
		BoxBlob: st.BoxBlob, Ephemeral: ch.Ephemeral, Times: touchIDTimes(full),
	}}
}

// touchIDApprove passes Touch ID's signature to the broker. The unlock itself comes the usual
// way, and is checked again then, as every approval is. shared, for a key kept with passkeys,
// is the chip's answer for the copy the approval releases: kept with the waiting request, in
// memory, until the copy comes.
func (a *KeyAgent) touchIDApprove(id, intent string, nonce, sig, shared []byte) AgentReply {
	list := a.trusted()
	if list == nil || list.Local == nil {
		return AgentReply{Error: "Touch ID is not allowed on this Mac"}
	}
	if err := wire.VerifyTouchID(list.Local.PublicKey, nonce, intent, sig); err != nil {
		return AgentReply{Error: err.Error()}
	}
	if len(shared) > 0 {
		if len(shared) != 32 {
			return AgentReply{Error: "the app sent a bad answer from the chip"}
		}
		a.mu.Lock()
		p := a.pend[id]
		if p == nil || p.withdrawn {
			a.mu.Unlock()
			return AgentReply{Error: "no request " + id + " waits on this Mac"}
		}
		clear(p.touchShared)
		p.touchShared = bytes.Clone(shared)
		a.mu.Unlock()
	}
	proof := &wire.Proof{Intent: intent, Nonce: nonce, Local: &wire.LocalAssertion{PublicKey: list.Local.PublicKey, Signature: sig}}
	var v wire.RequestView
	if _, err := a.c.call("POST", "/v1/requests/"+id+"/touchid", proof, &v); err != nil {
		var api *APIError
		if errors.As(err, &api) {
			// Refused: no copy comes for this answer. (Had the call only been cut, the
			// approval may yet come, and the answer is still needed.)
			a.mu.Lock()
			if p := a.pend[id]; p != nil {
				clear(p.touchShared)
				p.touchShared = nil
			}
			a.mu.Unlock()
		}
		return AgentReply{ID: id, Error: err.Error()}
	}
	return AgentReply{ID: id, Status: v.Status}
}

// touchIDFor is AgentKey.TouchID for a key as the broker describes it, with Touch ID on (on)
// or not.
func touchIDFor(on bool, k *wire.KeyView) string {
	switch {
	case !on:
		return ""
	case k.TouchID:
		return "ready"
	case k.Kept == "passkeys":
		return "next"
	}
	return ""
}

// keyTouchID is AgentKey.TouchID for one key, asking the broker now.
func (a *KeyAgent) keyTouchID(key string) string {
	if list := a.trusted(); list == nil || list.Local == nil {
		return ""
	}
	keys, err := a.c.BrokerKeys()
	if err != nil {
		return ""
	}
	for i := range keys.Keys {
		if keys.Keys[i].Name == key {
			return touchIDFor(true, &keys.Keys[i])
		}
	}
	return ""
}

// presence passes on whether the person is at this Mac, for the broker to hold the phone's
// notification of a request Touch ID can approve. It approves nothing (see the signer's
// presence.go), so the app's word goes as it is; the calls run apart, the app does not wait.
//
// A broker this Mac only approves at is told too, once a passkey there allowed this Mac's Touch
// ID: a request of another Mac opens its window here, and the phone should wait for that as it
// does at the Mac that asked. Before that it could approve nothing there, so it says nothing.
func (a *KeyAgent) presence(here bool) AgentReply {
	for _, l := range a.allLinks() {
		a.mu.Lock()
		tell := !l.remote || l.allowed
		a.mu.Unlock()
		if !tell {
			continue
		}
		go func() {
			if _, err := l.c.call("POST", "/v1/presence", wire.Presence{Here: here}, nil); err != nil {
				a.logf("could not tell the broker of %s whether the person is at this Mac: %v", l.name, err)
			}
		}()
	}
	return AgentReply{Status: "ok"}
}

// askedFacts is what the request hash covers, from this agent's own record of the request.
func askedFacts(k *Asked) *wire.RequestFacts {
	return &wire.RequestFacts{
		ID: k.Request, Agent: k.Agent, Hosts: k.Servers, User: k.User, Mode: "key",
		Duration: k.Granted, Reason: k.Reason, Created: k.Created,
		Key: k.Key, Fingerprint: k.Fingerprint, Recipient: k.Recipient,
		Scope: k.Scope, Program: k.Program,
	}
}
