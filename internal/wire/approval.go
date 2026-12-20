package wire

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/passkey"
)

// This file is what the signer and the local agent must agree on about an approval: the text a
// passkey signs, the hash of a request inside it, and how to read the text back. The signer
// writes it and the agent checks it, each for itself, so both use this one copy.

const intentPrefix = "secondkey-intent-v1"

// Challenge is what a passkey signs for an action: the hash of a nonce and the intent's text.
func Challenge(nonce []byte, intent string) []byte {
	h := sha256.New()
	h.Write(nonce)
	h.Write([]byte(intent))
	return h.Sum(nil)
}

// Proof is an approver's passkey signature for one unlock, as the signer took it. The local
// agent checks it against its own list of passkeys before it unlocks anything: the signer's
// word that somebody approved is not enough.
type Proof struct {
	Intent    string            `json:"intent"`
	Nonce     []byte            `json:"nonce"`
	Assertion passkey.Assertion `json:"assertion"`
	// Local, instead of Assertion: the approval was made with Touch ID on the Mac, by the
	// approval key a passkey allowed for that Mac (see touchid.go).
	Local *LocalAssertion `json:"local,omitempty"`
}

// LocalAssertion is a Touch ID approval's signature: ECDSA P-256 over SHA-256 of
// Challenge(nonce, intent), by the key whose uncompressed point is PublicKey.
type LocalAssertion struct {
	PublicKey []byte `json:"public_key"`
	Signature []byte `json:"signature"`
}

// RequestFacts is everything about a request that an approval is for. The approval page shows
// all of it, and the passkey signs its hash.
type RequestFacts struct {
	ID       string
	Agent    string
	Hosts    []string
	User     string // a key request: the key's users, as KeyUsers writes them
	Mode     string
	Command  string
	Repeat   bool
	Duration time.Duration
	Reason   string
	Created  time.Time
	// A key request: which key, and the one recipient the password may be encrypted to.
	Key         string
	Fingerprint string
	Recipient   []byte
	// A key request: which programs on the Mac may use the key (session, app or any), and the
	// one the local agent tied it to, in words. Empty for a request from before scopes.
	Scope   string
	Program string
}

// RequestHash covers everything an approval is for. Every field is written as its length and
// then its bytes, so no text in one field (a reason, a command) can pass for another.
func RequestHash(r *RequestFacts) []byte {
	h := sha256.New()
	field := func(b []byte) {
		fmt.Fprintf(h, "%d:", len(b))
		h.Write(b)
		h.Write([]byte{'\n'})
	}
	text := func(s string) { field([]byte(s)) }
	h.Write([]byte("secondkey-request-v2\n"))
	text(r.ID)
	text(r.Agent)
	text(strconv.Itoa(len(r.Hosts)))
	for _, host := range r.Hosts {
		text(host)
	}
	text(r.User)
	text(r.Mode)
	text(r.Command)
	text(strconv.FormatBool(r.Repeat))
	text(strconv.FormatInt(int64(r.Duration/time.Second), 10))
	text(r.Reason)
	text(strconv.FormatInt(r.Created.UnixNano(), 10))
	text(r.Key)
	text(r.Fingerprint)
	field(r.Recipient)
	// Added later, and only when set, so a request without them hashes as it always did: an
	// agent from before scopes, or a broker that does not know them, still agree on the hash.
	// The fields are framed by their lengths, so a hash with them cannot equal one without.
	if r.Scope != "" {
		text(r.Scope)
		text(r.Program)
	}
	return h.Sum(nil)
}

// ApproveIntent is what a passkey, Touch ID or Face ID signs to approve or deny a request. only
// is set when the approver allows fewer servers than were asked for (a passkey, or Face ID on
// a phone), sorted, as FewerServers gives them.
func ApproveIntent(action, request string, hash []byte, dur time.Duration, only []string) string {
	intent := fmt.Sprintf("%s\n%s\n%s\n%x\n%d", intentPrefix, action, request, hash, int64(dur/time.Second))
	if len(only) > 0 {
		intent += "\nonly\n" + strings.Join(only, ",")
	}
	return intent
}

// OpenKey is an unlock the approver starts from their side, with no request from the agent.
type OpenKey struct {
	Agent       string
	Key         string
	Fingerprint string
	User        string
	Hosts       []string
	Duration    time.Duration
	// Issued is when the signer made the challenge. With no request of the agent's to tie the
	// signature to, the agent refuses one that is older than the unlock is long.
	Issued time.Time
	// All: the unlock is for every server of the key. Otherwise it is for Hosts only, and the
	// agent signs logins to no others. The agent reads this from the signed text, not from what
	// the broker says the key's servers are.
	All  bool
	Note string
}

// OpenKeyIntent is what a passkey signs to start such an unlock.
func OpenKeyIntent(o *OpenKey) string {
	scope := "some"
	if o.All {
		scope = "all"
	}
	return fmt.Sprintf("%s\nopen-key\n%s\n%s\n%s\n%s\n%s\n%d\n%d\n%s\n%s", intentPrefix,
		o.Agent, o.Key, o.Fingerprint, o.User, strings.Join(o.Hosts, ","),
		int64(o.Duration/time.Second), o.Issued.Unix(), scope, o.Note)
}

// UnlockSuffix ends the intent of every action whose password the browser locks for the agent.
// The page reads the key and the recipient from these lines and locks to nothing else.
func UnlockSuffix(u *UIUnlock) string {
	if u == nil {
		return ""
	}
	return "\nunlock\n" + u.Key + "\n" + u.Recipient
}

// ValidNote says whether a note may go into an intent: one line, at most 200 bytes.
func ValidNote(note string) bool {
	return len(note) <= 200 && !strings.ContainsAny(note, "\n\r")
}

// Intent is an unlock's signed text, read back.
type Intent struct {
	Action string // approve, deny or open-key

	// approve and deny: the request and its hash.
	Request string
	Hash    []byte
	// Only: the approver allowed fewer servers than were asked for; they are in Hosts.
	Only bool

	// open-key.
	Agent       string
	Key         string
	Fingerprint string
	User        string
	Issued      time.Time
	All         bool
	Note        string

	Duration time.Duration
	Hosts    []string // approve: the servers of Only. open-key: the servers of the unlock

	// The unlock suffix, when the approver's browser locked the password: for which key, and to
	// which one-time key (base64).
	UnlockKey       string
	UnlockRecipient string
}

// ParseIntent reads an approval or an unlock back from its signed text. It is strict about the
// number of lines: a field that brought a line break with it would otherwise shift the rest,
// and one field could be read as another.
func ParseIntent(text string) (*Intent, error) {
	lines := strings.Split(text, "\n")
	if len(lines) < 2 || lines[0] != intentPrefix {
		return nil, errors.New("not a SecondKey approval")
	}
	in := &Intent{Action: lines[1]}
	rest := lines[2:]
	suffix := func(tail []string) error {
		switch {
		case len(tail) == 0:
			return nil
		case len(tail) == 3 && tail[0] == "unlock" && tail[1] != "" && tail[2] != "":
			in.UnlockKey, in.UnlockRecipient = tail[1], tail[2]
			return nil
		}
		return errors.New("the approval has lines that do not belong to it")
	}
	seconds := func(s string) (time.Duration, error) {
		n, err := strconv.ParseInt(s, 10, 64)
		// The text form must be the one the builder writes, so one meaning has one spelling.
		if err != nil || n < 1 || n > 1<<31 || strconv.FormatInt(n, 10) != s {
			return 0, errors.New("the approval's length of time is not a number of seconds")
		}
		return time.Duration(n) * time.Second, nil
	}
	hosts := func(s string) ([]string, error) {
		out := strings.Split(s, ",")
		for _, h := range out {
			if !ValidName(h) {
				return nil, fmt.Errorf("the approval names a server oddly: %q", h)
			}
		}
		return out, nil
	}
	var err error
	switch in.Action {
	case "approve", "deny":
		if len(rest) < 3 {
			return nil, errors.New("the approval is cut short")
		}
		in.Request = rest[0]
		if !ValidID(in.Request) {
			return nil, errors.New("the approval names no request")
		}
		if in.Hash, err = hex.DecodeString(rest[1]); err != nil || len(in.Hash) != sha256.Size || hex.EncodeToString(in.Hash) != rest[1] {
			return nil, errors.New("the approval carries no request hash")
		}
		if in.Duration, err = seconds(rest[2]); err != nil {
			return nil, err
		}
		rest = rest[3:]
		if len(rest) >= 2 && rest[0] == "only" {
			if in.Hosts, err = hosts(rest[1]); err != nil {
				return nil, err
			}
			in.Only = true
			rest = rest[2:]
		}
		if err := suffix(rest); err != nil {
			return nil, err
		}
	case "open-key":
		if len(rest) < 9 {
			return nil, errors.New("the approval is cut short")
		}
		in.Agent, in.Key, in.Fingerprint, in.User, in.Note = rest[0], rest[1], rest[2], rest[3], rest[8]
		if !ValidName(in.Agent) || !ValidName(in.Key) || in.Fingerprint == "" {
			return nil, errors.New("the approval does not name an agent and a key")
		}
		if _, err := ParseKeyUsers(in.User); err != nil {
			return nil, fmt.Errorf("the approval names its users oddly: %v", err)
		}
		if in.Hosts, err = hosts(rest[4]); err != nil {
			return nil, err
		}
		if in.Duration, err = seconds(rest[5]); err != nil {
			return nil, err
		}
		issued, err := strconv.ParseInt(rest[6], 10, 64)
		if err != nil || issued < 1 || strconv.FormatInt(issued, 10) != rest[6] {
			return nil, errors.New("the approval does not say when it was made")
		}
		in.Issued = time.Unix(issued, 0)
		switch rest[7] {
		case "all":
			in.All = true
		case "some":
		default:
			return nil, errors.New("the approval does not say whether it is for all of the key's servers")
		}
		if err := suffix(rest[9:]); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("a %q approval unlocks nothing", in.Action)
	}
	return in, nil
}

// Why a local agent refused an unlock the broker offered. The agent sends one of these to the
// broker, and the pages turn it into a sentence: fixed words, so nothing an attacker wrote
// reaches the approver's screen this way.
const (
	RefusedNoList    = "no-list"   // this Mac has no list of passkeys yet
	RefusedNoProof   = "no-proof"  // the broker sent no passkey signature
	RefusedUnknown   = "unknown"   // the signature is from a passkey this Mac does not accept
	RefusedSignature = "signature" // the signature does not check
	RefusedOther     = "other"     // the signature is for another request, key or agent
	RefusedMore      = "more"      // for longer, or for more servers, than was asked for
	RefusedStale     = "stale"     // an unlock started from the phone, used too late
	RefusedRecipient = "recipient" // the password was locked to a key that is not this agent's
	RefusedMemory    = "memory"    // the Mac could not keep the password out of swap
	RefusedPassword  = "password"  // the halves did not make the key's password
)

// RefusedReasons lists every reason code, for the signer to accept no other text.
var RefusedReasons = []string{
	RefusedNoList, RefusedNoProof, RefusedUnknown, RefusedSignature, RefusedOther,
	RefusedMore, RefusedStale, RefusedRecipient, RefusedMemory, RefusedPassword,
}

// KeyRefused is the body of POST /v1/keys/{name}/refused: the local agent did not unlock under
// Grant. The broker ends the grant, so the pages do not show a key as unlocked that is not.
type KeyRefused struct {
	Grant  string `json:"grant"`
	Reason string `json:"reason"`
}

// TrustedPasskey is one passkey a Mac accepts approvals from.
type TrustedPasskey struct {
	Approver   string `json:"approver"`
	Credential []byte `json:"credential"`
	PublicKey  []byte `json:"public_key"` // PKIX DER, P-256
	// Code is passkey.Fingerprint of the public key: what a person compares with the phone.
	Code string `json:"code"`
}

// TrustedLocal is the Touch ID key this Mac accepts approvals from. The local agent puts it on
// its list only after checking a passkey's signature, from its list, that allowed this key.
// BoxKey is the key the Mac's Touch ID copies of halves are locked to.
type TrustedLocal struct {
	PublicKey []byte `json:"public_key"`
	BoxKey    []byte `json:"box_key"`
	Code      string `json:"code"`
}

// TrustedMac is another Mac whose Touch ID this Mac accepts approvals from: the Mac named Agent
// at the broker, with the pair of keys its app made. It is on the list because a person at this
// Mac, as root, compared its code with the one the other Mac's app shows, and it counts only
// while Proof, a passkey's signature allowing those keys (TouchIDIntent), checks against a
// passkey still on this list. BoxKey is what this Mac locks that Mac's copies of halves to.
type TrustedMac struct {
	Agent     string `json:"agent"`
	PublicKey []byte `json:"public_key"`
	BoxKey    []byte `json:"box_key"`
	Code      string `json:"code"`
	Proof     *Proof `json:"proof,omitempty"`
}

// TrustList is the passkeys a Mac accepts, and the site they sign for. It is the Mac's own
// file; the console prints one for a broker on another machine (admin approver export), for
// the owner to carry over and compare.
type TrustList struct {
	RPID     string           `json:"rp_id"`
	Origin   string           `json:"origin"`
	Passkeys []TrustedPasskey `json:"passkeys"`
	// Macs: other Macs whose Touch ID may approve this Mac's unlocks.
	Macs []TrustedMac `json:"macs,omitempty"`
	// Phones: iPhones whose Face ID may approve this Mac's unlocks (phone.go).
	Phones []TrustedPhone `json:"phones,omitempty"`
	// Local is not in the file: the local agent fills it in from its Touch ID key, once a
	// passkey on this list has allowed that key.
	Local *TrustedLocal `json:"-"`
}

// TrustReport is the body of POST /v1/trust: the codes of the passkeys this agent's Mac
// accepts, for the Passkeys page to show beside each passkey. It is information only: the
// broker cannot change the list.
//
// AnswerKey: this Mac's agent takes an approval from another Mac or a phone in the form of now
// (MacApproval.AnswerKey). One from before does not say so, and the signer then refuses such an
// approval in words that name the Mac to update. Nothing is made weaker on its account.
type TrustReport struct {
	Codes     []string `json:"codes"`
	AnswerKey bool     `json:"answer_key,omitempty"`
}
