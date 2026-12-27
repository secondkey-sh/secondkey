package wire

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Face ID on an iPhone is one more way to approve an unlock, beside a passkey and a Mac's Touch
// ID. The SecondKey iPhone app makes three keys in the phone's Secure Enclave: one signs
// approvals and one (the box key) opens copies of halves, both only after Face ID with the
// faces enrolled then and no passcode in its place; the third, the device key, needs no face
// and only signs the phone's calls to the signer, as an agent's enrolment key does.
//
// A phone is not an agent: it asks for nothing. It can read the requests that wait, approve
// one on all the servers asked or fewer of them, for the time asked or a shorter one, and deny
// one. It reads the keys and the Activity too, to show them (phonekeys.go), which are no part
// of any approval. And it locks a key with a tap, with the device key and no face (PhoneLock),
// as the console takes access away with no passkey: a lock only ends access. It counts only after a passkey signed PhoneIntent for its keys, and a Mac
// unlocks on its approval only if a person at that Mac, as root, put the phone on the Mac's own
// list after comparing its code.
//
// The app is closed source. What it speaks, what it signs and what it may show are here, and
// every check on what it sends is made by the signer and again by the Mac that asked. The app
// is trusted for one thing: to show the request it signs.

// PhoneScheme starts the links that open the iPhone app: the pairing code a Mac shows, and
// the link to a waiting request.
const PhoneScheme = "secondkey-approve"

// MaxPhones is how many phones one broker takes.
const MaxPhones = 8

// PhoneApprover is who approved, on an unlock that Face ID on a phone approved.
func PhoneApprover(name string) string { return "Face ID on " + name }

// PhoneIntent is what a passkey signs to let the phone called name approve unlocks with these
// keys. Like TouchIDIntent it names both whole keys, by their hash; it starts otherwise, so a
// phone and a Mac of one name are never taken for each other.
func PhoneIntent(name string, pub, box []byte, issued time.Time) string {
	return intentPrefix + "\nface-id\n" + name + "\n" + hex.EncodeToString(TouchIDHash(pub, box)) + "\n" + strconv.FormatInt(issued.Unix(), 10)
}

// ParsePhoneIntent reads PhoneIntent back: the phone and the TouchIDHash of the keys it allows.
func ParsePhoneIntent(text string) (name string, keyHash []byte, err error) {
	return parseAllowIntent(text, "face-id", "a phone's Face ID key")
}

// parseAllowIntent reads the text that allows a Mac's or a phone's keys.
func parseAllowIntent(text, action, what string) (string, []byte, error) {
	lines := strings.Split(text, "\n")
	if len(lines) != 5 || lines[0] != intentPrefix || lines[1] != action {
		return "", nil, errors.New("the signature is not for allowing " + what)
	}
	if !ValidName(lines[2]) {
		return "", nil, errors.New("the signature names nothing to allow")
	}
	h, err := hex.DecodeString(lines[3])
	if err != nil || len(h) != sha256.Size || hex.EncodeToString(h) != lines[3] {
		return "", nil, errors.New("the signature names no key")
	}
	if n, err := strconv.ParseInt(lines[4], 10, 64); err != nil || n < 1 || strconv.FormatInt(n, 10) != lines[4] {
		return "", nil, errors.New("the signature does not say when it was made")
	}
	return lines[2], h, nil
}

// PhoneEnrolText is what a phone's approval key signs once, when it pairs, to show the app can
// use the key it offers. It does not start as an intent does, so it approves nothing.
func PhoneEnrolText(name string, pub, box, device []byte) []byte {
	h := sha256.New()
	h.Write([]byte("secondkey-phone-enrol-v1\n" + name + "\n"))
	h.Write(pub)
	h.Write(box)
	h.Write(device)
	return h.Sum(nil)
}

// VerifyPhoneEnrol checks the approval key's signature over PhoneEnrolText.
func VerifyPhoneEnrol(name string, pub, box, device, sig []byte) error {
	key, err := TouchIDKey(pub)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(PhoneEnrolText(name, pub, box, device))
	if !ecdsa.VerifyASN1(key, digest[:], sig) {
		return errors.New("the phone could not sign with the approval key it offers")
	}
	return nil
}

// TrustedPhone is a phone whose Face ID a Mac accepts approvals from. It is on the Mac's list
// because a person at that Mac, as root, compared its code with the one the phone's app shows,
// and it counts only while Proof, a passkey's signature allowing those keys (PhoneIntent),
// checks against a passkey still on the list. BoxKey is what the Mac locks the phone's copies
// of halves to.
type TrustedPhone struct {
	Name      string `json:"name"`
	PublicKey []byte `json:"public_key"`
	BoxKey    []byte `json:"box_key"`
	Code      string `json:"code"`
	Proof     *Proof `json:"proof,omitempty"`
}

// PhoneRequest is all a phone is sent of a waiting request: the facts its hash covers, each as
// the hash takes it, and nothing else. The phone works the hash out again and signs only a
// text that names it, so the app has nothing to show that is not signed. A test fails when a
// field here is not in the hash.
type PhoneRequest struct {
	ID          string   `json:"id"`
	Agent       string   `json:"agent"`
	Hosts       []string `json:"hosts"`
	User        string   `json:"user"`
	Mode        string   `json:"mode"`
	Command     string   `json:"command,omitempty"`
	Repeat      bool     `json:"repeat,omitempty"`
	Seconds     int64    `json:"seconds"`
	Reason      string   `json:"reason,omitempty"`
	Created     int64    `json:"created"` // nanoseconds since 1970, as the hash takes it
	Key         string   `json:"key"`
	Fingerprint string   `json:"fingerprint"`
	Recipient   []byte   `json:"recipient"`
	Scope       string   `json:"scope,omitempty"`
	Program     string   `json:"program,omitempty"`
}

// PhoneRequestOf writes a request's facts as a phone is sent them.
func PhoneRequestOf(f *RequestFacts) PhoneRequest {
	return PhoneRequest{
		ID: f.ID, Agent: f.Agent, Hosts: f.Hosts, User: f.User, Mode: f.Mode, Command: f.Command, Repeat: f.Repeat,
		Seconds: int64(f.Duration / time.Second), Reason: f.Reason, Created: f.Created.UnixNano(),
		Key: f.Key, Fingerprint: f.Fingerprint, Recipient: f.Recipient, Scope: f.Scope, Program: f.Program,
	}
}

// Facts reads them back, for the hash.
func (p *PhoneRequest) Facts() *RequestFacts {
	return &RequestFacts{
		ID: p.ID, Agent: p.Agent, Hosts: p.Hosts, User: p.User, Mode: p.Mode, Command: p.Command, Repeat: p.Repeat,
		Duration: time.Duration(p.Seconds) * time.Second, Reason: p.Reason, Created: time.Unix(0, p.Created),
		Key: p.Key, Fingerprint: p.Fingerprint, Recipient: p.Recipient, Scope: p.Scope, Program: p.Program,
	}
}

// PhoneWaiting is one waiting request as a phone is told of it. Ready: the broker can release
// the key's half on this phone's Face ID now; otherwise Why says what is missing, in the
// signer's fixed words. Neither is part of what an approval is for.
type PhoneWaiting struct {
	Request PhoneRequest `json:"request"`
	Ready   bool         `json:"ready"`
	Why     string       `json:"why,omitempty"`
}

// PhoneList answers the phone's "list". Have names the list, to wait for a change of it.
//
// KeysHave is the Have of the keys ("keys") as they are now, and part of the list's own Have:
// an app that waits on the list hears that the keys changed too, and then reads them with no
// wait. One long wait serves both. Empty for a phone no passkey allowed, as the rest is.
//
// Beside the unlocks, three numbers and nothing more, of what only the approval site answers.
// The phone answers none of them, and only says that the site has something to do. (It reads
// the keys and the Activity with calls of their own, "keys" and "activity".)
//
//   - KeysWaiting: how many new keys wait to be confirmed.
//   - SiteRequests: how many certificate requests wait (modes session and command), which
//     only a passkey approves.
//   - Findings: how many logins without an unlock stand that nobody has dismissed.
type PhoneList struct {
	Requests     []PhoneWaiting `json:"requests"`
	KeysWaiting  int            `json:"keys_waiting,omitempty"`
	SiteRequests int            `json:"site_requests,omitempty"`
	Findings     int            `json:"findings,omitempty"`
	KeysHave     string         `json:"keys_have,omitempty"`
	Have         string         `json:"have"`
	// Times: the standard shorter times this Mac takes for an approval, in seconds
	// (ShorterSteps). Nothing of a request. A Mac from before says none, and takes at most
	// eight hours as a shorter time: an app that offered it more would be refused.
	Times []int64 `json:"times,omitempty"`
}

// PhoneListAsk is the body of "list": answer at once when the list is not Have, otherwise when
// it changes or after Wait seconds.
type PhoneListAsk struct {
	Have string `json:"have,omitempty"`
	Wait int    `json:"wait,omitempty"`
}

// PhoneLock is the body of "lock": end every live unlock of the key called Key on the Mac
// called Agent, now, the one started on the approval site and not taken up yet included. It
// needs no Face ID: the device key's signature on the call is all, as taking access away at
// the console needs no passkey. It approves nothing, and waiting requests are not its business:
// those Face ID denies.
type PhoneLock struct {
	Agent string `json:"agent"`
	Key   string `json:"key"`
}

// PhoneLocked answers "lock": how many unlocks it ended, 0 for a key that was locked already.
// The Mac locks the key when it next asks the broker, within seconds.
type PhoneLocked struct {
	Ended int `json:"ended"`
}

// PhoneLocker is who ended an unlock that a phone locked with a tap. It is not PhoneApprover:
// no Face ID signed it.
func PhoneLocker(name string) string { return "a tap on " + name }

// PhoneStatus answers "status": the phone as the signer has it. Allowed: a passkey allowed its
// keys.
//
// Relay and Mailbox: where the phone reaches this Mac when it cannot reach its address, as the
// pairing code says for a phone paired now. Empty when the Mac does not listen there. A phone
// keeps what it is told last, so a phone paired before there were mailboxes learns of it, and
// a Mac whose mailbox changed is found again.
//
// FullCode is the phone's code, all five groups. Code is its first three: an app from before
// compares exactly that with what it works out itself, and would refuse to pair otherwise.
type PhoneStatus struct {
	Name     string `json:"name"`
	Code     string `json:"code"`
	FullCode string `json:"full_code,omitempty"`
	Allowed  bool   `json:"allowed"`
	Relay    string `json:"relay,omitempty"`
	Mailbox  string `json:"mailbox,omitempty"`
}

// PhoneEnrol is the body of "enrol": the keys the app made, the one-time token of the pairing
// code the Mac showed, and the approval key's signature over PhoneEnrolText.
type PhoneEnrol struct {
	Token     []byte `json:"token"`
	DeviceKey []byte `json:"device_key"`
	PublicKey []byte `json:"public_key"`
	BoxKey    []byte `json:"box_key"`
	Signature []byte `json:"signature"`
}

// PhoneChallengeAsk is the body of "challenge": what Face ID is to sign for request ID. Deny:
// a denial. Otherwise an approval for Seconds, which is the time asked when 0 and else one of
// ShorterTimes of it, on Hosts, which are all the servers asked when empty and else fewer of
// them (FewerServers). The answer is a TouchIDChallenge.
//
// Hosts came after the first phones. A signer from before refuses a body with it, as it
// refuses every field it does not know, in words that name the field (`unknown field
// "hosts"`): the app reads that as a Mac to update. An app from before sends none, and is
// answered as it always was.
type PhoneChallengeAsk struct {
	ID      string   `json:"id"`
	Seconds int64    `json:"seconds,omitempty"`
	Hosts   []string `json:"hosts,omitempty"`
	Deny    bool     `json:"deny,omitempty"`
}

// FewerServers is the servers an approval is for, out of those a request asked: nil for all of
// them, which is what none chosen means too, and otherwise the ones chosen, sorted and each
// once, as ApproveIntent writes them after "only". A server the request did not ask for is an
// error, never dropped: the approver chose it, and an approval must not be for less or more
// than they saw. The page, the signer, the phone and the Mac that asked all read a choice so.
func FewerServers(asked, chosen []string) ([]string, error) {
	if len(chosen) == 0 {
		return nil, nil
	}
	only := slices.Clone(chosen)
	slices.Sort(only)
	only = slices.Compact(only)
	for _, h := range only {
		if !slices.Contains(asked, h) {
			return nil, errors.New("you may approve fewer servers than were asked for, not others")
		}
	}
	if len(only) == len(asked) {
		return nil, nil
	}
	return only, nil
}

// PhoneDecision is the body of "approve" and "deny": Face ID's signature over the challenge.
// AnswerKey, on an approval of a key kept only with passkeys, is what opens the phone's copy of
// the half and no other, locked to the request's one-time key; Answer is the chip's bare answer,
// which an app from before sends in its place. Both are as in MacApproval.
type PhoneDecision struct {
	ID        string `json:"id"`
	Proof     Proof  `json:"proof"`
	AnswerKey []byte `json:"answer_key,omitempty"`
	Answer    []byte `json:"answer,omitempty"`
}

// The relay is the one public service of SecondKey: it holds the key Apple takes notifications
// for the iPhone app from, which a broker on somebody's Mac cannot hold. A front end asks it to
// wake a phone; it is told the phone's push address and a kind, writes the fixed words itself,
// and is trusted with nothing (relay/src/relay.js).
const DefaultRelay = "https://relay.secondkey-sh.workers.dev"

// The two services of Apple's that deliver a notification: one for apps from the App Store and
// TestFlight, one for apps run from Xcode. An address is known to one of them only.
const (
	PushProduction = "production"
	PushSandbox    = "sandbox"
)

// What a front end may ask the relay to say. The words are the relay's.
const (
	WakeRequest = "request"
	WakeTest    = "test"
	// WakeKey: a new key waits to be confirmed. The app confirms none; it leads to the site.
	WakeKey = "key"
	// WakeSite: a certificate request waits. Only a passkey approves one; the app leads to the
	// site.
	WakeSite = "site"
	// WakeFinding: a key was used for a login that no unlock accounts for. News, not something
	// that waits: it is never taken back.
	WakeFinding = "finding"
)

// WakeOver is the kind that quietly replaces the notification of a kind that waits (request,
// key or site) once nothing of that sort waits any more: request_over, key_over, site_over.
func WakeOver(kind string) string { return kind + "_over" }

// Waiting is what the signer tells the front end of what waits, as numbers only, so that it can
// take a phone's notification back once the last of a sort is gone. Unlocks: unlock requests;
// SiteRequests: certificate requests; KeysWaiting: new keys to confirm; Findings: logins without
// an unlock that nobody dismissed.
type Waiting struct {
	Unlocks      int `json:"unlocks"`
	SiteRequests int `json:"site_requests"`
	KeysWaiting  int `json:"keys_waiting"`
	Findings     int `json:"findings"`
}

// Of says how many of the sort a wake kind stands for wait.
func (w Waiting) Of(kind string) int {
	switch kind {
	case WakeRequest:
		return w.Unlocks
	case WakeKey:
		return w.KeysWaiting
	case WakeSite:
		return w.SiteRequests
	}
	return 0
}

// PhonePush is the body of "push": the address Apple gave the app for notifications on this
// phone, and which of Apple's services knows it. With no address the phone is told of nothing
// any more. The address is not a secret that unlocks anything: whoever has it, and the relay,
// can make the phone show the relay's fixed words.
type PhonePush struct {
	Address string `json:"address,omitempty"`
	Env     string `json:"env,omitempty"`
}

// ValidPushAddress is the shape of an address Apple gives: 32 bytes as hex today, and Apple
// says it may grow.
func ValidPushAddress(s string) bool {
	if len(s) < 64 || len(s) > 200 || len(s)%2 != 0 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// PhoneWake is one phone the front end wakes through the relay when an unlock waits.
type PhoneWake struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Env     string `json:"env"`
}

// PhonePairing is what the console is given to show as a pairing code: where the phone reaches
// the signer, the key it seals its frames to, and a token that works once, for ten minutes.
//
// Relay and Mailbox: the second way to the same signer, for a phone that cannot reach URL: the
// relay, and this Mac's mailbox there (package mailbox). Empty when the Mac does not listen
// there. Frames sent that way are the same frames, sealed to the same key.
type PhonePairing struct {
	Name    string    `json:"name"`
	URL     string    `json:"url"`
	Key     []byte    `json:"key"`
	Token   []byte    `json:"token"`
	Expires time.Time `json:"expires"`
	Relay   string    `json:"relay,omitempty"`
	Mailbox string    `json:"mailbox,omitempty"`
}

// Link is the pairing code's text: what the QR code holds.
func (p *PhonePairing) Link() string {
	b64 := base64.RawURLEncoding.EncodeToString
	link := PhoneScheme + "://pair?v=1&name=" + p.Name + "&key=" + b64(p.Key) + "&token=" + b64(p.Token) + "&url=" + url.QueryEscape(p.URL)
	if p.Relay != "" && p.Mailbox != "" {
		link += "&relay=" + url.QueryEscape(p.Relay) + "&mailbox=" + p.Mailbox
	}
	return link
}

// MailboxPass is what the signer gives its front end to listen at the relay with: the relay,
// this Mac's mailbox there, and a pass that opens a connection for a few minutes. Off: the
// front end is not to listen (the policy says so, or no phone is paired).
type MailboxPass struct {
	Off     bool   `json:"off,omitempty"`
	Relay   string `json:"relay,omitempty"`
	Mailbox string `json:"mailbox,omitempty"`
	Pass    string `json:"pass,omitempty"`
}

// What NotifyStatus.Reach says of the iPhone app's way through the relay.
const (
	ReachOff  = "off"  // the policy turns it off
	ReachUp   = "up"   // the front end is connected to the relay
	ReachDown = "down" // it is not, and tries again
)

// UIPhone is one phone on the Passkeys page and at the console. Code is what the phone's app
// shows, to compare.
type UIPhone struct {
	Name      string    `json:"name"`
	Code      string    `json:"code"`
	Added     time.Time `json:"added"`
	Allowed   bool      `json:"allowed,omitempty"`
	AllowedBy string    `json:"allowed_by,omitempty"`
	// Notifies: the app on it asked to be told of waiting requests.
	Notifies bool `json:"notifies,omitempty"`
	// Waits: the keys it cannot approve yet. Their password is kept only with passkeys, and the
	// phone gets its copy at each one's next unlock, approved with a passkey.
	Waits []string `json:"waits,omitempty"`
}

// PhoneFrame carries a sealed frame between the front end and the signer.
type PhoneFrame struct {
	Frame []byte `json:"frame"`
}
