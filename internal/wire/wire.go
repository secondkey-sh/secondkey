// Package wire holds the message types shared by the client, the front end and the signer.
package wire

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/passkey"
)

// Envelope is one signed agent API call. The front end builds it from the HTTP request and
// passes it to the signer unchanged; only the signer decides whether it is genuine.
type Envelope struct {
	Agent     string `json:"agent"`
	Method    string `json:"method"`
	Path      string `json:"path"` // path plus raw query
	Body      []byte `json:"body"`
	Timestamp int64  `json:"ts"`
	Nonce     string `json:"nonce"`
	Signature []byte `json:"sig"` // ssh.Marshal of an ssh.Signature
}

// SigningBytes is what the agent's enrolment key signs.
func (e *Envelope) SigningBytes() []byte {
	h := sha256.Sum256(e.Body)
	return []byte(fmt.Sprintf("secondkey-api-v1\n%s\n%s\n%s\n%x\n%d\n%s",
		e.Agent, e.Method, e.Path, h, e.Timestamp, e.Nonce))
}

// HTTP header names carrying the envelope fields.
const (
	HeaderAgent     = "X-Secondkey-Agent"
	HeaderTimestamp = "X-Secondkey-Timestamp"
	HeaderNonce     = "X-Secondkey-Nonce"
	HeaderSignature = "X-Secondkey-Signature"
)

// RequestCreate is the body of POST /v1/requests.
type RequestCreate struct {
	Hosts     []string `json:"hosts"` // host names or "label:<name>"
	User      string   `json:"user"`
	Mode      string   `json:"mode"`
	Command   string   `json:"command,omitempty"`
	Repeat    bool     `json:"repeat,omitempty"` // command mode: allow more than one run per host
	Duration  string   `json:"duration,omitempty"`
	Reason    string   `json:"reason,omitempty"`
	PublicKey string   `json:"public_key,omitempty"`
	// Mode "key": unlock an enclave key. Key names it; hosts and user come from the policy.
	// Recipient is a one-time X25519 public key made for this request (base64); the unlock
	// secret is encrypted to it and to nothing else.
	Key       string `json:"key,omitempty"`
	Recipient string `json:"recipient,omitempty"`
	// Mode "key": which programs on the Mac may use the key once it is unlocked: session, app
	// or any. Program is the one the local agent tied it to, in words, for the approver.
	Scope   string `json:"scope,omitempty"`
	Program string `json:"program,omitempty"`
}

type HostAddr struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	// Users: as a server of an enclave key whose users differ by server, the users on this
	// one. Empty where the key's users apply.
	Users []string `json:"users,omitempty"`
}

// RequestView is how a request is reported to the agent and to the admin console.
type RequestView struct {
	ID       string     `json:"id"`
	Status   string     `json:"status"` // pending, approved, denied, expired, cancelled
	Agent    string     `json:"agent"`
	Hosts    []string   `json:"hosts"`
	User     string     `json:"user"`
	Mode     string     `json:"mode"`
	Command  string     `json:"command,omitempty"`
	Repeat   bool       `json:"repeat,omitempty"`
	Duration string     `json:"duration"`
	Reason   string     `json:"reason,omitempty"`
	Created  time.Time  `json:"created"`
	Grant    *GrantView `json:"grant,omitempty"`
	Hash     string     `json:"hash,omitempty"` // what an approval signs, hex
	// Repeated: this answers a request identical to one already waiting, so it is that request.
	Repeated bool `json:"repeated,omitempty"`
	// Mode "key": which enclave key, and its fingerprint.
	Key         string `json:"key,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Scope       string `json:"scope,omitempty"`
	Program     string `json:"program,omitempty"`
	// NotifyAfter: on a new request, seconds the front end waits before notifying the phone,
	// because the person is at the Mac and Touch ID there can approve it. If it is still
	// waiting then, the phone is notified as usual.
	NotifyAfter int `json:"notify_after,omitempty"`
}

// Presence is the body of POST /v1/presence: whether the person is at the agent's Mac, as the
// menu bar app sees it (screen unlocked and in use, or set by hand). It decides only whether a
// phone notification waits a little for Touch ID, there or for a request of another Mac that
// Mac can approve; it approves nothing.
type Presence struct {
	Here bool `json:"here"`
}

// RequestOutcome is how a request the front end notified about stands, for it to tidy the
// phone's notification. By: "touch_id" (approved on the Mac), "mac" (withdrawn there), "page"
// (decided by an approver on the pages), or empty.
type RequestOutcome struct {
	Status string `json:"status"`
	By     string `json:"by,omitempty"`
}

type GrantView struct {
	ID          string     `json:"id"`
	Agent       string     `json:"agent"`
	Hosts       []HostAddr `json:"hosts"`
	User        string     `json:"user"`
	Mode        string     `json:"mode"`
	Command     string     `json:"command,omitempty"`
	Repeat      bool       `json:"repeat,omitempty"`
	Start       time.Time  `json:"start"`
	Ends        time.Time  `json:"ends"`
	Approver    string     `json:"approver"`
	Certificate string     `json:"certificate,omitempty"`
	// Open marks a grant the approver opened in advance: it has no certificate of its own, and
	// a matching request from the agent is answered at once under it.
	Open   bool   `json:"open,omitempty"`
	Parent string `json:"parent,omitempty"`
	Note   string `json:"note,omitempty"`
	// Mode "key": the enclave key this grant unlocks. Sealed is its unlock secret, encrypted to
	// the one-time key of the request (base64). Left is how many seconds the grant still has, so
	// the agent machine does not depend on its own wall clock.
	Key         string `json:"key,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Sealed      string `json:"sealed,omitempty"`
	Left        int64  `json:"left,omitempty"`
	// AnswerKey: on an unlock that Touch ID on another Mac, or Face ID on a phone, approved, of a
	// key kept only with passkeys: what opens that device's copy (Sealed) and no other, locked to
	// the request's one-time key (base64; see MacApproval). Answer is the same from an app or a
	// Mac from before AnswerKey.
	AnswerKey string `json:"answer_key,omitempty"`
	Answer    string `json:"answer,omitempty"`
	// Narrow: the grant is for some of the key's hosts, listed in Hosts. The local agent then
	// signs only logins to those.
	Narrow bool `json:"narrow,omitempty"`
	// Proof: the passkey signature this unlock rests on, for the local agent to check itself.
	// A grant taken under one the approver opened carries that one's.
	Proof *Proof `json:"proof,omitempty"`
}

type GrantList struct {
	Grants  []GrantView   `json:"grants"`
	Pending []RequestView `json:"pending"`
	// CheckHosts is when the approver last asked for the hosts to be checked (Unix seconds). The
	// local agent runs a check when it sees a newer time than its last one.
	CheckHosts int64 `json:"check_hosts,omitempty"`
}

// HostCheck is the local agent's answer about one host: would it accept this key for this user?
// The agent asks without signing anything, so the key need not be unlocked.
type HostCheck struct {
	Host  string `json:"host"`
	User  string `json:"user"`
	State string `json:"state"` // installed, refused, unreachable
}

// HostChecks is the body of POST /v1/keys/{name}/hosts. At is the CheckHosts time it answers.
type HostChecks struct {
	At     int64       `json:"at"`
	Checks []HostCheck `json:"checks"`
}

// HostLogin is one accepted public-key login as a host's own log records it.
type HostLogin struct {
	Time        time.Time `json:"time"`
	User        string    `json:"user"`
	From        string    `json:"from,omitempty"`
	Fingerprint string    `json:"fingerprint"` // "SHA256:..."
}

// HostLogins is the body of POST /v1/keys/{name}/logins: what the local agent read from one
// host's log while the key was unlocked. Unreadable means it logged in and could not read it.
type HostLogins struct {
	Host       string      `json:"host"`
	Entries    []HostLogin `json:"entries"`
	Unreadable bool        `json:"unreadable,omitempty"`
}

// Finding is a login with an enclave key that no unlock accounts for.
type Finding struct {
	ID    string    `json:"id"`
	Kind  string    `json:"kind"` // outside: no unlock was live; uncovered: the unlock was not for this host
	Key   string    `json:"key"`
	Agent string    `json:"agent"`
	Host  string    `json:"host"`
	User  string    `json:"user"`
	From  string    `json:"from,omitempty"`
	Time  time.Time `json:"time"`  // when the login happened, by the host's log
	Found time.Time `json:"found"` // when the broker learnt of it
}

// KeyCode shortens a key fingerprint ("SHA256:...") to the code a person compares between a
// terminal and a phone. It is the start of the same hash.
func KeyCode(fingerprint string) string {
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(fingerprint, "SHA256:"))
	if err != nil || len(raw) < 10 {
		return ""
	}
	return passkey.Code(raw)
}

// KeyMark is the last word of a key's line in authorized_keys: how an install finds the line it
// put there before, to replace it. It names the key, the agent machine and the start of the
// hash of that machine's own key, so two people's keys of the same name on one server, or two
// Macs that share a name, never take each other's line. It stays the same when the key is
// rotated, so the new line replaces the old. agentKey is the agent's public key in SSH wire form.
func KeyMark(key, agent string, agentKey []byte) string {
	sum := sha256.Sum256(agentKey)
	return LegacyKeyMark(key) + "@" + agent + "." + hex.EncodeToString(sum[:3])
}

// LegacyKeyMark is the mark lines had before KeyMark: the key's name alone, which another
// person's key of the same name shares. An install removes such a line only when it holds this
// Mac's own key.
func LegacyKeyMark(key string) string { return "secondkey-key-" + key }

// EnrolInfo and UnlockInfo name what a sealed unlock secret is for. Both ends pass the same
// text to sealbox, so a box made for one key or grant does not open as another.
func EnrolInfo(agent, key string) string { return "enrol\n" + agent + "\n" + key }

// UnlockInfo is for a secret on its way to the local agent. It names the key and the one-time
// key it is locked to, so the same text is known before a grant has an id: the approver's
// browser makes such a box when it starts an unlock from its side.
func UnlockInfo(recipient []byte, key string) string {
	return "unlock\n" + key + "\n" + base64.StdEncoding.EncodeToString(recipient)
}

// WrapInfo is for a whole password at rest with the signer, locked to one passkey's derived
// key. Only keys made before the password was split have such copies, until their next unlock.
func WrapInfo(key string) string { return "wrap\n" + key }

// HalfInfo is for the broker's half of a password, locked to one passkey's derived key for this
// SSH key. The local agent makes these copies; the signer and the page cannot make the whole
// password from one.
func HalfInfo(key string) string { return "half\n" + key }

// HalvesInfo is for the broker's half on its way from the local agent to a signer that keeps it.
func HalvesInfo(agent, key string) string { return "halves\n" + agent + "\n" + key }

// PRFSaltV1 is what passkeys were once asked to derive their secret from: one input for every
// key. Kept only to open copies made that way, which are replaced at their key's next unlock.
const PRFSaltV1 = "secondkey-unlock-box-v1"

// PRFSalt is what a passkey derives its secret from for one SSH key. Each key has its own, and
// the version is in it, so a secret that leaked opens one key's copies and can be retired.
func PRFSalt(key string) string { return "secondkey-half-box-v2\n" + key }

// KeyCreate is the body of POST /v1/keys: a new enclave key and the broker's half of its
// password, encrypted to the signer's box key. Split says it is a half: the local agent keeps
// the other. A local agent from before the split sends the whole password and leaves it unset.
type KeyCreate struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"` // ecdsa-sha2-nistp256 authorized_keys line
	Sealed    string `json:"sealed"`     // base64
	Rotate    bool   `json:"rotate,omitempty"`
	Split     bool   `json:"split,omitempty"`
}

// KeyHalves is the body of POST /v1/keys/{name}/halves: new halves, chosen by the local agent
// while the key is unlocked under Grant. The broker's new half is either Sealed to the signer's
// box key (a key the signer keeps) or locked to each passkey that holds the key (Copies, by the
// passkey's code). Holders repeats the passkey keys the agent locked to, so the signer can see
// that nobody swapped them on the way. TouchID is one more copy of a passkeys' half, locked to
// the Mac's Touch ID box key, which TouchIDKey repeats, once a passkey has allowed Touch ID on
// the Mac.
type KeyHalves struct {
	Grant       string            `json:"grant"`
	Fingerprint string            `json:"fingerprint"`
	Sealed      string            `json:"sealed,omitempty"`
	Copies      map[string]string `json:"copies,omitempty"`
	Holders     map[string]string `json:"holders,omitempty"`
	TouchID     string            `json:"touch_id,omitempty"`
	TouchIDKey  string            `json:"touch_id_key,omitempty"`
	// Macs: the same copy for each other Mac whose Touch ID this Mac accepts, by that Mac's
	// code, with the box key it was locked to (MacKeys).
	Macs    map[string]string `json:"macs,omitempty"`
	MacKeys map[string]string `json:"mac_keys,omitempty"`
	// Phones: the same copy for each phone whose Face ID this Mac accepts, by the phone's name,
	// with the box key it was locked to (PhoneKeys).
	Phones    map[string]string `json:"phones,omitempty"`
	PhoneKeys map[string]string `json:"phone_keys,omitempty"`
}

// How long one unlock may last at most. An unlock that any program on the Mac may use ends
// within AnyProgramLongest, whatever the key's max_ttl says: the signer refuses a longer one.
// A key that stays unlocked until it is locked (until_locked in the policy) may be unlocked for
// UntilLockedLongest: for one program, an app or a terminal session, when no time is asked, and
// for any program only when that time is asked for. The local agent forgets every unlock after
// UntilLockedLongest, whatever was signed.
const (
	AnyProgramLongest  = 24 * time.Hour
	UntilLockedLongest = 7 * 24 * time.Hour
)

// KeyView is one enclave key as the policy and the signer know it.
type KeyView struct {
	Name        string     `json:"name"`
	Agent       string     `json:"agent"`
	Status      string     `json:"status"` // missing, unconfirmed, ready
	PublicKey   string     `json:"public_key,omitempty"`
	Fingerprint string     `json:"fingerprint,omitempty"`
	Hosts       []HostAddr `json:"hosts"`
	Users       []string   `json:"users"`
	MaxTTL      string     `json:"max_ttl"`
	// DefaultTTL: how long an unlock lasts when nobody asks for a time, if the policy says.
	// For a key that stays unlocked until it is locked, both are UntilLockedLongest.
	DefaultTTL string `json:"default_ttl,omitempty"`
	OpenOnly   bool   `json:"open_only,omitempty"`
	// UntilLocked: an unlock a program asks for lasts until it is locked, at most
	// UntilLockedLongest, unless it asks for less or the approver allows less.
	UntilLocked bool `json:"until_locked,omitempty"`
	// ByLabel: the policy names the key's servers by label, so a command cannot take one
	// out. Added: the servers given to it on the approval pages, which are taken out there.
	ByLabel bool      `json:"by_label,omitempty"`
	Added   []string  `json:"added,omitempty"`
	Created time.Time `json:"created,omitzero"`
	// Authorized: the key's line for the servers' authorized_keys, once an approver confirmed it.
	Authorized string `json:"authorized,omitempty"`
	// Kept: who keeps the broker's half, "signer" or "passkeys". Split: the broker's copy is a
	// half; before a key's first unlock after the upgrade it may still be the whole password.
	// Holders: for a key kept with passkeys, each passkey's derived public key for this key
	// (base64, by the passkey's code), for the local agent to lock new halves to. TouchID: the
	// broker can release the half on the Mac's Touch ID: the signer keeps it, or holds a copy
	// locked to the Touch ID box key a passkey allowed.
	Kept    string            `json:"kept,omitempty"`
	Split   bool              `json:"split,omitempty"`
	Holders map[string]string `json:"holders,omitempty"`
	TouchID bool              `json:"touch_id,omitempty"`
	// Phones: for a key kept with passkeys, the codes of the iPhones that hold a copy of its
	// half now, so that their Face ID can approve it. The Mac compares them with the phones on
	// its own list, to say which cannot approve the key yet; nothing is decided by them.
	Phones []string `json:"phones,omitempty"`
}

// KeyList is the reply to GET /v1/keys. Box is the signer's public key for receiving unlock
// secrets (base64); the agent machine pins it.
type KeyList struct {
	Box  string    `json:"box"`
	Keys []KeyView `json:"keys"`
	// Name: what the person called the asking Mac, to be shown by (PUT /v1/name).
	Name string `json:"name,omitempty"`
}

// AgentName is the body of PUT /v1/name: the name the person gives their Mac to be shown by,
// on their other Macs and in its own app. Empty takes it away. A label only: the agent's name
// in the policy, which approvals sign, stays as it is.
type AgentName struct {
	Name string `json:"name"`
}

// KeySigned is the body of POST /v1/keys/{name}/signed: the local agent reporting one signature.
type KeySigned struct {
	Grant string `json:"grant"`
	Host  string `json:"host,omitempty"`
	User  string `json:"user,omitempty"`
}

type Scope struct {
	Hosts  []string `json:"hosts"`
	User   string   `json:"user"`
	Modes  []string `json:"modes"`
	MaxTTL string   `json:"max_ttl"`
}

type ErrorBody struct {
	Error string `json:"error"`
}

// RPCRequest is one call on a signer socket: one JSON line in, one JSON line out.
type RPCRequest struct {
	Op       string            `json:"op"`
	Envelope *Envelope         `json:"envelope,omitempty"`
	Args     map[string]string `json:"args,omitempty"`
	Payload  json.RawMessage   `json:"payload,omitempty"`
}

type RPCResponse struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// FrontendConfig is what the signer tells the front end about the policy: only what the front
// end needs to serve pages and send notifications.
type FrontendConfig struct {
	PublicURL string `json:"public_url"`
	NtfyURL   string `json:"ntfy_url,omitempty"`
	NtfyToken string `json:"ntfy_token,omitempty"`

	TelegramAPI   string `json:"telegram_api,omitempty"`
	TelegramToken string `json:"telegram_token,omitempty"`
	TelegramChat  string `json:"telegram_chat,omitempty"`

	// Push: the devices that get notifications on the home-screen app, each with a token its
	// push service accepts for an hour. The key behind the tokens stays with the signer.
	Push []PushTarget `json:"push,omitempty"`

	// Relay and Wake: the iPhones whose app asked to be told of a waiting unlock, and the relay
	// that tells them. Empty when the policy turns the relay off.
	Relay string      `json:"relay,omitempty"`
	Wake  []PhoneWake `json:"wake,omitempty"`
}

// PushTarget is one subscription to send a notification to.
type PushTarget struct {
	ID            string `json:"id"`
	Endpoint      string `json:"endpoint"`
	P256dh        string `json:"p256dh"`
	Auth          string `json:"auth"`
	Authorization string `json:"authorization"`
}

// NotifyStatus is how the approver hears of a request, for the agent machine's app to show and
// test. No secret is in it: not the ntfy topic, not a token.
type NotifyStatus struct {
	// Ntfy, Telegram: sent when no phone says it showed the notification, or there is no phone.
	Ntfy     bool `json:"ntfy"`
	Telegram bool `json:"telegram"`
	// NtfyKept: the policy has an ntfy topic that is not in use, so turning ntfy on again needs
	// nothing new in the ntfy app.
	NtfyKept bool          `json:"ntfy_kept,omitempty"`
	Phones   []NotifyPhone `json:"phones"`
	// Apps: the iPhones whose SecondKey app asked to be told, by name. Apple tells them, through
	// the relay, and neither says whether a phone showed a notification.
	Apps []string `json:"apps,omitempty"`
	// Reach: whether an iPhone's app reaches this Mac through the relay, where the phone
	// cannot reach the Mac itself: ReachOff, ReachUp or ReachDown. Empty when no iPhone is
	// paired. Up and down are the front end's word, and show a line and nothing else. It is
	// about approving, not about being told: it travels here because this is what the Mac's
	// app is given of the broker's phones, and the app shows it in a section of its own.
	Reach string `json:"reach,omitempty"`
}

// NotifyPhone is one device with the approval site on its Home Screen. Tried and Shown are
// Unix seconds, 0 for never: when a notification was last sent to it, and when it last said it
// showed one. Missed counts the notifications in a row it did not say so for. The front end
// reports these and is not trusted: a wrong word shows a wrong warning and nothing else.
type NotifyPhone struct {
	ID      string `json:"id"`
	Service string `json:"service"`
	Added   int64  `json:"added"`
	Tried   int64  `json:"tried,omitempty"`
	Shown   int64  `json:"shown,omitempty"`
	Missed  int    `json:"missed,omitempty"`
}

// NotifyTest asks for a test notification: to the phones ("phone"), to ntfy and Telegram
// ("backup"), or to both (empty). Phone, from the Passkeys page, names the one device.
type NotifyTest struct {
	Channel string `json:"channel,omitempty"`
	Phone   string `json:"phone,omitempty"`
}

// NotifySent is how one test notification went. Accepted: the push service, ntfy or Telegram
// took it. Shown: the phone said it showed it, AfterMS milliseconds later; only a phone can.
type NotifySent struct {
	Channel  string `json:"channel"` // phone, app (the iPhone app; ID is the phone's name), ntfy, telegram
	ID       string `json:"id,omitempty"`
	Service  string `json:"service,omitempty"`
	Accepted bool   `json:"accepted"`
	Shown    bool   `json:"shown,omitempty"`
	AfterMS  int64  `json:"after_ms,omitempty"`
	Gone     bool   `json:"gone,omitempty"` // the push service says the device is no more
	Error    string `json:"error,omitempty"`
}

// NotifyResult is the answer to a test.
type NotifyResult struct {
	Sent []NotifySent `json:"sent"`
}
