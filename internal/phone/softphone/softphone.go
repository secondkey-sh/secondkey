// Package softphone is a software iPhone for tests: it does what the SecondKey iPhone app does,
// with keys in a file where the app's are in the phone's chip behind Face ID.
//
// The app is closed source. This is the open statement of what it must do, and the tests run
// the signer and the local agent against it. It must change with the app: a step the app takes
// before it signs (working the request's hash out again, comparing the text it is asked to sign
// with the one it would write itself) is a step taken here.
//
// Never pair it with a real broker: its keys need no face.
package softphone

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/channel"
	"github.com/secondkey-sh/secondkey/internal/mailbox"
	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Phone is one software phone, paired or about to be.
type Phone struct {
	Name string
	// URL is where it reaches the signer's front end, and SignerKey the key it seals its calls
	// to. Both come from the pairing code.
	URL       string
	SignerKey []byte
	// Relay and Mailbox are the second way to the same signer, where URL cannot be reached:
	// from the pairing code, and from what the signer says of itself since.
	Relay   string
	Mailbox string

	device   *ecdsa.PrivateKey // signs calls; in the app, a chip key that needs no face
	approval *ecdsa.PrivateKey // signs approvals; in the app, behind Face ID
	box      *ecdh.PrivateKey  // opens copies of halves; in the app, behind Face ID

	// Send carries one sealed frame and returns the sealed answer. HTTP by default.
	Send func(frame []byte) ([]byte, error)
	// Now is the phone's clock.
	Now func() time.Time
}

// ParseLink reads a pairing code: the text of the QR code a Mac shows.
func ParseLink(link string) (*wire.PhonePairing, error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || u.Scheme != wire.PhoneScheme || u.Host != "pair" {
		return nil, errors.New("this is not a SecondKey pairing code")
	}
	q := u.Query()
	if q.Get("v") != "1" {
		return nil, errors.New("this pairing code is from a newer SecondKey; update the app")
	}
	out := &wire.PhonePairing{Name: q.Get("name"), URL: q.Get("url")}
	if out.Key, err = base64.RawURLEncoding.DecodeString(q.Get("key")); err != nil || len(out.Key) != sealbox.PublicKeySize {
		return nil, errors.New("this pairing code holds no key")
	}
	if out.Token, err = base64.RawURLEncoding.DecodeString(q.Get("token")); err != nil || len(out.Token) == 0 {
		return nil, errors.New("this pairing code holds no token")
	}
	at, err := url.Parse(out.URL)
	if !wire.ValidName(out.Name) || err != nil || (at.Scheme != "https" && at.Scheme != "http") || at.Host == "" {
		return nil, errors.New("this pairing code names no Mac to reach")
	}
	// The second way is taken only whole and well-formed: the mailbox goes into an address.
	if relay, box := q.Get("relay"), q.Get("mailbox"); ValidRelay(relay) && mailbox.ValidName(box) {
		out.Relay, out.Mailbox = relay, box
	}
	return out, nil
}

// ValidRelay says whether s is an address a relay can be at: https, or plain http on this
// machine, and nothing after the host.
func ValidRelay(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return false
	}
	local := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"
	return u.Scheme == "https" || (u.Scheme == "http" && local)
}

// New makes a phone with new keys for a pairing code.
func New(pair *wire.PhonePairing) (*Phone, error) {
	p := &Phone{Name: pair.Name, URL: pair.URL, SignerKey: bytes.Clone(pair.Key), Relay: pair.Relay, Mailbox: pair.Mailbox}
	var err error
	if p.device, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return nil, err
	}
	if p.approval, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return nil, err
	}
	if p.box, err = ecdh.P256().GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	return p, nil
}

func point(k *ecdsa.PrivateKey) []byte {
	b, err := k.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	return b
}

// PublicKey is the approval key, BoxKey the key copies of halves are locked to, DeviceKey the
// key that signs calls: each an uncompressed P-256 point.
func (p *Phone) PublicKey() []byte { return point(p.approval) }
func (p *Phone) BoxKey() []byte    { return p.box.PublicKey().Bytes() }
func (p *Phone) DeviceKey() []byte { return point(p.device) }

// Code is what the app shows to compare with the Mac and the Passkeys page.
func (p *Phone) Code() string { return wire.TouchIDCode(p.PublicKey(), p.BoxKey()) }

// Trusted is the phone as a Mac's own list has it, once a passkey signed proof for its keys.
func (p *Phone) Trusted(proof *wire.Proof) wire.TrustedPhone {
	return wire.TrustedPhone{Name: p.Name, PublicKey: p.PublicKey(), BoxKey: p.BoxKey(), Code: p.Code(), Proof: proof}
}

func (p *Phone) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// Refused is the signer's answer when it is not a yes.
type Refused struct {
	Status int
	Text   string
}

func (e *Refused) Error() string { return e.Text }

// StatusOf is the status in err, if the signer refused; 0 for any other error, 200 for none.
func StatusOf(err error) int {
	var r *Refused
	switch {
	case err == nil:
		return 200
	case errors.As(err, &r):
		return r.Status
	}
	return 0
}

// Frame seals one signed call and returns it with what opens the answer.
func (p *Phone) Frame(op string, body any) (frame []byte, open func([]byte) (*channel.Reply, error), err error) {
	req := &channel.Request{Phone: p.Name, Op: op, Time: p.now().Unix()}
	if body != nil {
		if req.Body, err = json.Marshal(body); err != nil {
			return nil, nil, err
		}
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	req.Nonce = hex.EncodeToString(nonce)
	reply, err := sealbox.NewKey()
	if err != nil {
		return nil, nil, err
	}
	req.Reply = reply.PublicKey().Bytes()
	digest := sha256.Sum256(req.SigningBytes())
	if req.Signature, err = ecdsa.SignASN1(rand.Reader, p.device, digest[:]); err != nil {
		return nil, nil, err
	}
	if frame, err = channel.SealRequest(p.SignerKey, req); err != nil {
		return nil, nil, err
	}
	return frame, func(answer []byte) (*channel.Reply, error) { return channel.OpenReply(reply, req.Nonce, answer) }, nil
}

// Call makes one call and reads the answer into out. An answer that does not open with the
// call's one-time key did not come from the signer, and is an error whatever it says.
func (p *Phone) Call(op string, body, out any) error {
	frame, open, err := p.Frame(op, body)
	if err != nil {
		return err
	}
	send := p.Send
	if send == nil {
		send = HTTP(p.URL)
	}
	answer, err := send(frame)
	if err != nil {
		return err
	}
	reply, err := open(answer)
	if err != nil {
		return err
	}
	if reply.Status != 200 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(reply.Body, &e)
		return &Refused{Status: reply.Status, Text: e.Error}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(reply.Body, out)
}

// HTTP sends frames to the front end at base.
func HTTP(base string) func([]byte) ([]byte, error) {
	client := &http.Client{Timeout: 70 * time.Second}
	return func(frame []byte) ([]byte, error) {
		resp, err := client.Post(strings.TrimRight(base, "/")+"/v1/phone", "application/octet-stream", bytes.NewReader(frame))
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, channel.MaxFrame+1))
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != 200 {
			// Not sealed, so not the signer's word: whoever carried the frame says this.
			return nil, fmt.Errorf("the Mac did not take the call (%d): %s", resp.StatusCode, strings.TrimSpace(string(b)))
		}
		return b, nil
	}
}

// Relayed sends frames to a Mac's mailbox at the relay, for a phone that cannot reach the Mac.
// The frames are the same, and so is what comes back.
func Relayed(relay, box string) func([]byte) ([]byte, error) {
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(frame []byte) ([]byte, error) {
		if !ValidRelay(relay) || !mailbox.ValidName(box) {
			return nil, errors.New("this phone was told of no relay to reach its Mac through")
		}
		resp, err := client.Post(strings.TrimRight(relay, "/")+"/v1/mailbox/"+box, "application/octet-stream", bytes.NewReader(frame))
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, channel.MaxFrame+1))
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != 200 {
			// Not sealed, so not the signer's word: the relay or the front end says this.
			return nil, fmt.Errorf("the Mac did not take the call through the relay (%d): %s", resp.StatusCode, strings.TrimSpace(string(b)))
		}
		return b, nil
	}
}

// Enrol sends the phone's keys with the pairing code's one-time token.
func (p *Phone) Enrol(token []byte) (wire.PhoneStatus, error) {
	pub, box, dev := p.PublicKey(), p.BoxKey(), p.DeviceKey()
	digest := sha256.Sum256(wire.PhoneEnrolText(p.Name, pub, box, dev))
	sig, err := ecdsa.SignASN1(rand.Reader, p.approval, digest[:])
	if err != nil {
		return wire.PhoneStatus{}, err
	}
	var out wire.PhoneStatus
	err = p.Call("enrol", wire.PhoneEnrol{Token: token, DeviceKey: dev, PublicKey: pub, BoxKey: box, Signature: sig}, &out)
	same := out.FullCode == p.Code()
	if out.FullCode == "" {
		same = passkey.CodeNames(out.Code, p.Code()) // a Mac from before codes had five groups
	}
	if err == nil && !same {
		err = errors.New("the Mac has other keys for this phone than the ones it sent")
	}
	return out, err
}

// Status asks whether a passkey has allowed the phone, and keeps what the signer says of the
// second way to it: the answer is sealed, so it is the signer's word and nobody else's.
func (p *Phone) Status() (wire.PhoneStatus, error) {
	var out wire.PhoneStatus
	err := p.Call("status", nil, &out)
	if err == nil {
		p.Relay, p.Mailbox = "", ""
		if ValidRelay(out.Relay) && mailbox.ValidName(out.Mailbox) {
			p.Relay, p.Mailbox = out.Relay, out.Mailbox
		}
	}
	return out, err
}

// List is the unlocks that wait. With have and wait it answers when the list changes.
func (p *Phone) List(have string, wait int) (wire.PhoneList, error) {
	var out wire.PhoneList
	return out, p.Call("list", wire.PhoneListAsk{Have: have, Wait: wait}, &out)
}

// Keys is every key of the Mac's broker and its state, to show. With have and wait it answers
// when they change. Nothing in it is part of an approval.
func (p *Phone) Keys(have string, wait int) (wire.PhoneKeys, error) {
	var out wire.PhoneKeys
	if err := p.Call("keys", wire.PhoneKeysAsk{Have: have, Wait: wait}, &out); err != nil {
		return out, err
	}
	// As the app does: a key with a name of the wrong shape is not shown.
	out.Keys = slices.DeleteFunc(out.Keys, func(k wire.PhoneKey) bool { return !wire.ValidPhoneKey(&k) })
	return out, nil
}

// Activity is the approval site's history, newest first: of one key, of one Mac, or of all.
func (p *Phone) Activity(key, agent string) (wire.PhoneActivity, error) {
	var out wire.PhoneActivity
	return out, p.Call("activity", wire.PhoneActivityAsk{Key: key, Agent: agent}, &out)
}

// Push says where Apple delivers a notification to this phone, as the app does once the person
// let it show notifications. An empty address stops them.
func (p *Phone) Push(address, env string) error {
	return p.Call("push", wire.PhonePush{Address: address, Env: env}, nil)
}

// Lock ends every unlock of one key of one Mac now, as the app does with a tap: the device key
// signs the call, and no face. It returns how many unlocks it ended.
func (p *Phone) Lock(agent, key string) (int, error) {
	if !wire.ValidName(agent) || !wire.ValidName(key) {
		return 0, errors.New("a key or a Mac is named by letters, digits, dots, dashes and underscores")
	}
	var out wire.PhoneLocked
	err := p.Call("lock", wire.PhoneLock{Agent: agent, Key: key}, &out)
	return out.Ended, err
}

// Remove unpairs the phone.
func (p *Phone) Remove() error { return p.Call("remove", nil, nil) }

// Challenge asks what Face ID is to sign for a request on all its servers.
func (p *Phone) Challenge(r *wire.PhoneRequest, seconds int64, deny bool) (*wire.TouchIDChallenge, error) {
	return p.ChallengeFor(r, seconds, nil, deny)
}

// ErrNotServersAsked: a choice of servers that are not among the request's own. Nothing was
// asked or signed.
var ErrNotServersAsked = errors.New("you may approve fewer servers than were asked for, not others")

// ErrMacTooOld: the Mac's SecondKey is from before a phone could approve fewer servers.
var ErrMacTooOld = errors.New("to approve fewer servers from the phone, update SecondKey on the Mac; approve on all of them, or on the approval site")

// ChallengeFor asks what Face ID is to sign for a request, and takes the answer only if it is
// the text this phone would write for what it showed: the request's hash worked out again from
// the facts on the screen, the action, the time and the servers chosen. The signer's word for
// the text is not enough, since the text is all that a signature says. hosts are the servers
// chosen, of those the request names; none, or all of them, is all.
func (p *Phone) ChallengeFor(r *wire.PhoneRequest, seconds int64, hosts []string, deny bool) (*wire.TouchIDChallenge, error) {
	facts := r.Facts()
	dur := facts.Duration
	action := "approve"
	var only []string
	switch {
	case deny:
		action, seconds = "deny", 0
		if len(hosts) > 0 {
			return nil, errors.New("a denial is for the whole request")
		}
	case seconds != 0:
		dur = time.Duration(seconds) * time.Second
		if !slices.Contains(wire.ShorterTimes(facts.Duration), dur) {
			return nil, fmt.Errorf("%s is not a time this request can be approved for", dur)
		}
	}
	if !deny {
		var err error
		if only, err = wire.FewerServers(r.Hosts, hosts); err != nil {
			return nil, ErrNotServersAsked
		}
	}
	var ch wire.TouchIDChallenge
	if err := p.Call("challenge", wire.PhoneChallengeAsk{ID: r.ID, Seconds: seconds, Hosts: only, Deny: deny}, &ch); err != nil {
		if only != nil && StatusOf(err) == 400 && strings.Contains(err.Error(), `unknown field "hosts"`) {
			return nil, ErrMacTooOld
		}
		return nil, err
	}
	if ch.Intent != wire.ApproveIntent(action, r.ID, wire.RequestHash(facts), dur, only) {
		return nil, errors.New("the Mac asked this phone to sign something other than the request it shows; nothing was signed")
	}
	return &ch, nil
}

// Sign is Face ID: the approval key's signature over a challenge.
func (p *Phone) Sign(ch *wire.TouchIDChallenge) (*wire.Proof, error) {
	digest := sha256.Sum256(wire.Challenge(ch.Nonce, ch.Intent))
	sig, err := ecdsa.SignASN1(rand.Reader, p.approval, digest[:])
	if err != nil {
		return nil, err
	}
	return &wire.Proof{Intent: ch.Intent, Nonce: ch.Nonce, Local: &wire.LocalAssertion{PublicKey: p.PublicKey(), Signature: sig}}, nil
}

// ErrMacTooOldForAnswer: the Mac's SecondKey is from before wire.PhoneDecision had an answer key.
// The older form is not sent in its place: it says more than the request shown needs.
var ErrMacTooOldForAnswer = errors.New("update SecondKey on the Mac to approve this key from the phone, or approve it with your passkey")

// Answer is what opens this phone's copy of a half, locked to the request's one-time key, so
// that only the Mac that asked can use it. The chip gives the shared secret with the copy's
// one-time key, which the challenge names; what is sent is the key worked out from it for the
// Mac and the SSH key of the request on the screen, which opens their copy and no other.
func (p *Phone) Answer(r *wire.PhoneRequest, ephemeral []byte) ([]byte, error) {
	eph, err := ecdh.P256().NewPublicKey(ephemeral)
	if err != nil {
		return nil, errors.New("the Mac named no key for this phone's copy")
	}
	shared, err := p.box.ECDH(eph)
	if err != nil {
		return nil, err
	}
	key, err := sealbox.P256BoxKey(shared, ephemeral, p.BoxKey(), wire.TouchIDHalfInfo(r.Agent, r.Key))
	if err != nil {
		return nil, err
	}
	return sealbox.Seal(r.Recipient, wire.AnswerKeyInfo(r.Agent, r.Key, r.ID), key)
}

// OldAnswer is what an app from before sent in place of Answer: the shared secret itself. For
// the tests that such an app still approves.
func (p *Phone) OldAnswer(r *wire.PhoneRequest, ephemeral []byte) ([]byte, error) {
	eph, err := ecdh.P256().NewPublicKey(ephemeral)
	if err != nil {
		return nil, err
	}
	shared, err := p.box.ECDH(eph)
	if err != nil {
		return nil, err
	}
	return sealbox.Seal(r.Recipient, wire.MacAnswerInfo(r.Agent, r.Key, r.ID), shared)
}

// Decision is an approval or a denial ready to send: everything Face ID does, and no call.
func (p *Phone) Decision(r *wire.PhoneRequest, ch *wire.TouchIDChallenge) (*wire.PhoneDecision, error) {
	proof, err := p.Sign(ch)
	if err != nil {
		return nil, err
	}
	out := &wire.PhoneDecision{ID: r.ID, Proof: *proof}
	if len(ch.Ephemeral) > 0 {
		if out.AnswerKey, err = p.Answer(r, ch.Ephemeral); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Approve approves a waiting unlock for seconds, or for the time asked when seconds is 0.
func (p *Phone) Approve(r *wire.PhoneRequest, seconds int64) error {
	return p.ApproveFor(r, seconds, nil)
}

// ApproveFor approves a waiting unlock on hosts only, which must be among the servers asked;
// none is all of them.
func (p *Phone) ApproveFor(r *wire.PhoneRequest, seconds int64, hosts []string) error {
	ch, err := p.ChallengeFor(r, seconds, hosts, false)
	if err != nil {
		return err
	}
	d, err := p.Decision(r, ch)
	if err != nil {
		return err
	}
	err = p.Call("approve", d, nil)
	if StatusOf(err) == 400 && strings.Contains(err.Error(), `unknown field "answer_key"`) {
		return ErrMacTooOldForAnswer
	}
	return err
}

// Deny denies a waiting unlock.
func (p *Phone) Deny(r *wire.PhoneRequest) error {
	ch, err := p.Challenge(r, 0, true)
	if err != nil {
		return err
	}
	d, err := p.Decision(r, ch)
	if err != nil {
		return err
	}
	return p.Call("deny", d, nil)
}

// saved is the phone as a file keeps it.
type saved struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	SignerKey []byte `json:"signer_key"`
	Relay     string `json:"relay,omitempty"`
	Mailbox   string `json:"mailbox,omitempty"`
	Device    []byte `json:"device"`
	Approval  []byte `json:"approval"`
	Box       []byte `json:"box"`
}

// Save writes the phone, keys and all, to a file only its owner reads.
func (p *Phone) Save(path string) error {
	s := saved{Name: p.Name, URL: p.URL, SignerKey: p.SignerKey, Relay: p.Relay, Mailbox: p.Mailbox, Box: p.box.Bytes()}
	var err error
	if s.Device, err = x509.MarshalECPrivateKey(p.device); err != nil {
		return err
	}
	if s.Approval, err = x509.MarshalECPrivateKey(p.approval); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// Load reads a phone Save wrote.
func Load(path string) (*Phone, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s saved
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	p := &Phone{Name: s.Name, URL: s.URL, SignerKey: s.SignerKey, Relay: s.Relay, Mailbox: s.Mailbox}
	if p.device, err = x509.ParseECPrivateKey(s.Device); err != nil {
		return nil, err
	}
	if p.approval, err = x509.ParseECPrivateKey(s.Approval); err != nil {
		return nil, err
	}
	if p.box, err = ecdh.P256().NewPrivateKey(s.Box); err != nil {
		return nil, err
	}
	return p, nil
}
