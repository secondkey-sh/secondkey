package wire

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/passkey"
)

// Touch ID on the Mac is a second way to approve an unlock, beside the phone. The app makes two
// keys in the Mac's Secure Enclave that work only with Touch ID, and the local agent keeps them:
// one signs approvals, the other (the box key) opens copies of the halves of keys kept only with
// passkeys, which the agent locks to it. A passkey allows the pair once, on the Passkeys page,
// by signing TouchIDIntent; the signer and the local agent each check that signature before
// they take the keys' word. After that, an unlock can be approved by the signing key's
// signature over the same text a passkey signs, with a nonce the signer issued for it.

// TouchIDHash names a Mac's pair of Touch ID keys as one.
func TouchIDHash(pub, box []byte) []byte {
	h := sha256.New()
	h.Write(pub)
	h.Write(box)
	return h.Sum(nil)
}

// TouchIDCode shortens a Mac's Touch ID keys to the code a person compares between the Mac app
// and the Passkeys page. It has the shape of a passkey's code.
func TouchIDCode(pub, box []byte) string {
	return passkey.Code(TouchIDHash(pub, box))
}

// TouchIDBoxKey checks the key the Mac's Touch ID copies are locked to: an uncompressed P-256
// point.
func TouchIDBoxKey(box []byte) error {
	if len(box) != 65 || box[0] != 4 {
		return errors.New("a Touch ID box key is an uncompressed P-256 point")
	}
	if _, err := ecdh.P256().NewPublicKey(box); err != nil {
		return errors.New("a Touch ID box key is an uncompressed P-256 point")
	}
	return nil
}

// TouchIDHalfInfo is what a copy of a key's half locked to the Mac's Touch ID is for.
func TouchIDHalfInfo(agent, key string) string { return "touch-id-half\n" + agent + "\n" + key }

// AnswerKeyInfo is what the key that opens one copy is for, on its way from the Mac or the phone
// that approved to the Mac that asked: locked to the one-time key of that request and no other.
func AnswerKeyInfo(agent, key, request string) string {
	return "touch-id-answer-key\n" + agent + "\n" + key + "\n" + request
}

// MacAnswerInfo is the same for the chip's bare answer, as apps and Macs from before
// AnswerKeyInfo send it. The two are sealed for different purposes, so neither passes for the
// other whoever carries them.
func MacAnswerInfo(agent, key, request string) string {
	return "touch-id-answer\n" + agent + "\n" + key + "\n" + request
}

// MacApprover is who approved, on an unlock that Touch ID on another Mac approved.
func MacApprover(agent string) string { return "Touch ID on " + agent }

// TouchIDKey reads an uncompressed P-256 point, as macOS gives a Secure Enclave key's public
// half.
func TouchIDKey(pub []byte) (*ecdsa.PublicKey, error) {
	if len(pub) != 65 || pub[0] != 4 {
		return nil, errors.New("a Touch ID key is an uncompressed P-256 point")
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pub)
	if err != nil {
		return nil, errors.New("a Touch ID key is an uncompressed P-256 point")
	}
	return key, nil
}

// VerifyTouchID checks a Touch ID signature over Challenge(nonce, intent).
func VerifyTouchID(pub []byte, nonce []byte, intent string, sig []byte) error {
	key, err := TouchIDKey(pub)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(Challenge(nonce, intent))
	if !ecdsa.VerifyASN1(key, digest[:], sig) {
		return errors.New("the Touch ID signature does not check")
	}
	return nil
}

// TouchIDTestIntent is what Touch ID signs when the app tests it. It does not start as an
// intent does, and no signer or agent takes it for an approval: the agent that issued it checks
// the signature and forgets it.
func TouchIDTestIntent(agent string) string { return "secondkey-touch-id-test-v1\n" + agent }

// TouchIDIntent is what a passkey signs to let one agent's Mac approve unlocks with these keys.
// It names both whole keys, by their hash, not just the short code.
func TouchIDIntent(agent string, pub, box []byte, issued time.Time) string {
	return intentPrefix + "\ntouch-id\n" + agent + "\n" + hex.EncodeToString(TouchIDHash(pub, box)) + "\n" + strconv.FormatInt(issued.Unix(), 10)
}

// ParseTouchIDIntent reads TouchIDIntent back: the agent and the TouchIDHash of the keys it
// allows.
func ParseTouchIDIntent(text string) (agent string, keyHash []byte, err error) {
	lines := strings.Split(text, "\n")
	if len(lines) != 5 || lines[0] != intentPrefix || lines[1] != "touch-id" {
		return "", nil, errors.New("the signature is not for allowing a Touch ID key")
	}
	if !ValidName(lines[2]) {
		return "", nil, errors.New("the signature names no agent")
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

// TouchIDOffer is the body of POST /v1/touchid: the local agent offers its Mac's Touch ID keys
// for a passkey to allow.
type TouchIDOffer struct {
	PublicKey []byte `json:"public_key"`
	BoxKey    []byte `json:"box_key"`
}

// TouchIDView is GET /v1/touchid: the agent's Touch ID key as the signer has it, and, once a
// passkey allowed it, that passkey's signature for the agent to check itself.
type TouchIDView struct {
	PublicKey []byte `json:"public_key"`
	BoxKey    []byte `json:"box_key"`
	Code      string `json:"code"`
	Allowed   bool   `json:"allowed"`
	Proof     *Proof `json:"proof,omitempty"`
}

// TouchIDChallenge is POST /v1/requests/{id}/touchid/challenge: what Touch ID is to sign to
// approve that request, with a nonce the signer issued for it and takes back on first use.
// Ephemeral, for a key kept only with passkeys, is the ephemeral key of the copy of its half
// locked to the Mac's Touch ID: the chip exchanges with it under the same touch, and the copy
// itself comes with the approval.
type TouchIDChallenge struct {
	Intent    string    `json:"intent"`
	Nonce     []byte    `json:"nonce"`
	Expires   time.Time `json:"expires"`
	Ephemeral []byte    `json:"ephemeral,omitempty"`
}

// TouchIDFor is the body of a Touch ID challenge, the Mac's own or another Mac's: how long the
// approval is to be for, in seconds. None, or no body, is the time the request asked for. Any
// other must be one of ShorterTimes of that time.
type TouchIDFor struct {
	Seconds int64 `json:"seconds,omitempty"`
}

// shorterSteps are the shorter times an approver may pick instead of the one asked for. The
// shortest is 15 minutes: AWS makes no credentials for less, and what the pages say of them
// stays true.
//
// Half a day and a day are among them for a request that asks for days, as one for a key that
// stays unlocked until it is locked does: without them the choice there was seven days or
// eight hours, with nothing between.
var shorterSteps = []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour, 8 * time.Hour,
	12 * time.Hour, 24 * time.Hour}

// ShorterSteps is the standard shorter times this version takes, in seconds: what a phone is
// told beside its list, so that an app never offers a time the Mac would refuse.
func ShorterSteps() []int64 {
	out := make([]int64, len(shorterSteps))
	for i, d := range shorterSteps {
		out[i] = int64(d / time.Second)
	}
	return out
}

// MayApproveFor says whether an approval of a request for asked may be for d: the time asked,
// or any standard step below it. That is more than ShorterTimes offers, and on purpose: an
// approver's app from before a step was added offers the steps it knows, and they still count.
func MayApproveFor(asked, d time.Duration) bool {
	return d > 0 && (d == asked || (d < asked && slices.Contains(shorterSteps, d)))
}

// ShorterTimes is the times an approval is offered for, given the time asked: that time first,
// then up to three of the standard steps below it, longest first. Never a longer one.
func ShorterTimes(asked time.Duration) []time.Duration {
	return ShorterTimesAmong(asked, ShorterSteps())
}

// stepsBefore is how many of shorterSteps a broker from before it said its steps takes: up to
// eight hours.
const stepsBefore = 6

// TakenSteps is the steps another broker takes, from what it said (ApprovalList.Times): those
// of this version's that it named. One that said none is from before it said any, and takes
// the steps up to eight hours.
func TakenSteps(said []int64) []time.Duration {
	if len(said) == 0 {
		return slices.Clone(shorterSteps[:stepsBefore])
	}
	var out []time.Duration
	for _, d := range shorterSteps {
		if slices.Contains(said, int64(d/time.Second)) {
			out = append(out, d)
		}
	}
	return out
}

// ShorterTimesAmong is ShorterTimes where another broker checks the time: only steps it takes
// (seconds, as it said them) are offered, so that a Mac never offers a time the broker of the
// Mac that asked would refuse.
func ShorterTimesAmong(asked time.Duration, steps []int64) []time.Duration {
	taken := TakenSteps(steps)
	out := []time.Duration{asked}
	for i := len(taken) - 1; i >= 0 && len(out) < 4; i-- {
		if taken[i] < asked {
			out = append(out, taken[i])
		}
	}
	return out
}

// MayApproveForAmong is MayApproveFor where another broker checks the time: the time asked, or
// a step below it that the broker takes.
func MayApproveForAmong(asked, d time.Duration, steps []int64) bool {
	return d > 0 && (d == asked || (d < asked && slices.Contains(TakenSteps(steps), d)))
}

// Approving for another Mac. A Mac's Touch ID keys, once a passkey allowed them, may approve an
// unlock another Mac of the same broker asked for, if that Mac has them on its own list. The
// approving Mac's local agent asks the broker which requests wait (GET /v1/approvals), shows one
// in its app, and sends Touch ID's signature over the same text a passkey signs.

// ApprovalView is one waiting request of another Mac, with everything its hash covers, so the
// approving Mac can work the hash out again and see that the text it signs is for what it
// shows. Ready: the broker can release the key's half on this Mac's Touch ID now; otherwise Why
// says what is missing.
type ApprovalView struct {
	Request   RequestView `json:"request"`
	Recipient []byte      `json:"recipient,omitempty"`
	Ready     bool        `json:"ready"`
	Why       string      `json:"why,omitempty"`
}

// ApprovalList is the reply to GET /v1/approvals. Have names the list, to wait for a change of
// it: GET /v1/approvals?wait=25&have=...
type ApprovalList struct {
	Requests []ApprovalView `json:"requests"`
	// Keys: the other Macs' keys and their state, for the approving Mac's app to show. A
	// broker from before this sends none.
	Keys []MacKey `json:"keys,omitempty"`
	// Names: what each other Mac's person called it, by its agent name, where they did. The
	// broker's word, for showing beside the name this Mac knows it by.
	Names map[string]string `json:"names,omitempty"`
	// Times: the shorter times this broker takes on an approval, in seconds (ShorterSteps), so
	// that the approving Mac offers none it would refuse. A broker from before says none, and
	// takes at most eight hours (TakenSteps).
	Times []int64 `json:"times,omitempty"`
	Have  string  `json:"have"`
}

// MacKey is a key of another Mac, as the broker tells a Mac whose Touch ID a passkey allowed:
// what the key is for and whether it is unlocked. It is for showing only; nothing in it
// unlocks, and the approving Mac approves a request from the request's own facts.
type MacKey struct {
	Agent string   `json:"agent"`
	Name  string   `json:"name"`
	Hosts []string `json:"hosts"`
	Users []string `json:"users"`
	// Ready: the broker can release the key's half on this Mac's Touch ID now. Online: the Mac
	// that has the key asked the broker moments ago.
	Ready  bool `json:"ready,omitempty"`
	Online bool `json:"online,omitempty"`
	// Unlocked, and the unlock that lasts longest: seconds left, who approved it, the servers
	// when it is not for all, and the programs of every live unlock.
	Unlocked bool     `json:"unlocked,omitempty"`
	Left     int64    `json:"left,omitempty"`
	By       string   `json:"by,omitempty"`
	Limited  []string `json:"limited,omitempty"`
	Programs []string `json:"programs,omitempty"`
}

// MacApproval is the body of POST /v1/approvals/{id}/touchid. AnswerKey, for a key kept only with
// passkeys, is what opens this Mac's copy of the half, locked to the request's one-time key
// (AnswerKeyInfo): the Mac that asked opens it, the broker cannot.
//
// It is the key worked out from the chip's answer for the Mac and the SSH key named in the
// request that was shown (sealbox.P256BoxKey), not the chip's answer itself. The answer would
// open whatever copy the broker took the ephemeral key from; the key opens a copy for what the
// person saw, and nothing else.
//
// Answer is the chip's answer, from a Mac of before. It is still taken, and no longer sent: a
// sender never falls back to it, whatever the broker says.
type MacApproval struct {
	Proof     Proof  `json:"proof"`
	AnswerKey []byte `json:"answer_key,omitempty"`
	Answer    []byte `json:"answer,omitempty"`
}
