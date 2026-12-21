package wire

import (
	"time"

	"github.com/secondkey-sh/secondkey/internal/passkey"
)

// UIRequest is the payload of every "ui" call from the front end to the signer. The front end
// fills it from the browser; the signer treats all of it as untrusted.
type UIRequest struct {
	Token       string `json:"token,omitempty"`        // view session
	ChallengeID string `json:"challenge_id,omitempty"` // finishing a ceremony
	EnrolToken  string `json:"enrol_token,omitempty"`

	// act.begin
	Action   string   `json:"action,omitempty"` // approve, deny, open, revoke, confirm_key, ...
	Key      string   `json:"key,omitempty"`    // open: unlock this enclave key instead of a session
	ID       string   `json:"id,omitempty"`     // request or grant
	Duration string   `json:"duration,omitempty"`
	Agent    string   `json:"agent,omitempty"`
	User     string   `json:"user,omitempty"`
	Hosts    []string `json:"hosts,omitempty"`
	Note     string   `json:"note,omitempty"`
	Name     string   `json:"name,omitempty"` // rename_passkey: the new name
	Text     string   `json:"text,omitempty"` // add_hosts: one host per line
	Page     string   `json:"page,omitempty"` // state: which page asks
	Code     string   `json:"code,omitempty"` // add_passkey: the one-time code from the console
	// confirm_key: who keeps the broker's half from now on, "passkeys" or "broker". Empty is
	// the broker, as before there was a choice.
	Keep string `json:"keep,omitempty"`

	// activity filters
	Host   string `json:"host,omitempty"`
	Status string `json:"status,omitempty"`

	// What the approver's browser worked out with the passkey's own secret, at act.finish.
	Box    string `json:"box,omitempty"`    // the passkey's derived public key for the challenge's Salt
	Sealed string `json:"sealed,omitempty"` // the broker's half, locked to the agent's one-time key

	Assertion   *passkey.Assertion   `json:"assertion,omitempty"`
	Attestation *passkey.Attestation `json:"attestation,omitempty"`
}

// UIChallenge is what the browser needs to run a passkey ceremony.
type UIChallenge struct {
	ChallengeID string `json:"challenge_id"`
	Challenge   string `json:"challenge"` // base64url
	RPID        string `json:"rp_id"`
	// Registration only.
	UserID   string `json:"user_id,omitempty"` // base64url
	UserName string `json:"user_name,omitempty"`
	// Intent and Nonce (base64) are what Challenge is the SHA-256 of, so the page can check
	// what it is about to sign, and lock a password only to the recipient the signature names.
	Intent string `json:"intent,omitempty"`
	Nonce  string `json:"nonce,omitempty"`
	// Salt, when set, asks the passkey to derive its secret for one SSH key, and the page to
	// send back the public half of the key that secret stands for (Box). Only actions that need
	// it ask: never a sign-in.
	Salt string `json:"salt,omitempty"`
	// Unlock is set when the action releases a password the signer cannot open: the browser
	// has to, with the passkey's own secret.
	Unlock *UIUnlock `json:"unlock,omitempty"`
}

// UIUnlock is what the approver's browser needs to open the broker's half of a key's password
// and lock it again for the local agent. Nothing in it is secret: every box here is locked to
// somebody's key. The recipient must also be the last line of the challenge's intent; the page
// refuses otherwise.
type UIUnlock struct {
	Key       string            `json:"key"`
	Recipient string            `json:"recipient"` // the agent's one-time key
	Wrapped   map[string]string `json:"wrapped"`   // credential id → the copy locked to that passkey
	Salt      string            `json:"salt"`      // what the passkey derives its secret from
	// Half: the copies hold the broker's half (HalfInfo). Unset: a whole password locked the
	// old way (WrapInfo), from before the split.
	Half bool `json:"half,omitempty"`
}

type UISession struct {
	Token    string    `json:"token,omitempty"`
	Approver string    `json:"approver"`
	Expires  time.Time `json:"expires"`
}

type UIInbox struct {
	Approver string        `json:"approver"`
	Pending  []RequestView `json:"pending"`
	Live     int           `json:"live"`
}

// UIRule is a session rule, offered on the Grants page as something the approver can open.
type UIRule struct {
	Agent  string   `json:"agent"`
	User   string   `json:"user"`
	Hosts  []string `json:"hosts"`
	Scope  string   `json:"scope"` // as written in the policy, for example label:guest
	MaxTTL string   `json:"max_ttl"`
}

type UIGrants struct {
	Approver string      `json:"approver"`
	Grants   []GrantView `json:"grants"`
	Rules    []UIRule    `json:"rules"`
	Keys     []KeyView   `json:"keys"`
	Pending  int         `json:"pending"`
}

// Story is one request from start to finish, assembled from the audit log.
type Story struct {
	ID    string    `json:"id"`
	Time  time.Time `json:"time"`
	Agent string    `json:"agent"`
	User  string    `json:"user"`
	Mode  string    `json:"mode"`
	Hosts []string  `json:"hosts"`
	// Limited: the servers an unlock was approved for, when the approver chose fewer than Hosts,
	// the servers asked. Empty when it was approved for every server asked.
	Limited   []string `json:"limited,omitempty"`
	Command   string   `json:"command,omitempty"`
	Repeat    bool     `json:"repeat,omitempty"`
	Reason    string   `json:"reason,omitempty"`
	Requested string   `json:"requested,omitempty"`
	// A key request: which programs on the Mac it was for (session, app or any), and the one
	// named, as the request said and the approver was shown.
	Scope   string `json:"scope,omitempty"`
	Program string `json:"program,omitempty"`

	// pending, live, ended, released, revoked, denied, expired, cancelled, refused
	Status   string    `json:"status"`
	Approver string    `json:"approver,omitempty"`
	Passkey  bool      `json:"passkey,omitempty"` // the decision carries a passkey signature
	Decided  time.Time `json:"decided,omitzero"`
	Granted  string    `json:"granted,omitempty"`
	Ends     time.Time `json:"ends,omitzero"`

	Certificates int    `json:"certificates,omitempty"`
	FirstSerial  uint64 `json:"first_serial,omitempty"`
	LastSerial   uint64 `json:"last_serial,omitempty"`

	Ended   time.Time `json:"ended,omitzero"`
	EndedBy string    `json:"ended_by,omitempty"`
	Why     string    `json:"why,omitempty"` // why a request was refused by policy

	Opened bool   `json:"opened,omitempty"` // a grant the approver opened in advance
	Parent string `json:"parent,omitempty"` // issued under an opened grant
	Note   string `json:"note,omitempty"`

	// Mode "key".
	Key         string   `json:"key,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Released    bool     `json:"released,omitempty"`     // the unlock secret left the signer
	Signatures  int      `json:"signatures,omitempty"`   // logins the agent machine reported
	SignedHosts []string `json:"signed_hosts,omitempty"` // where to, as far as it said
	Logins      []Login  `json:"logins,omitempty"`       // the most recent of them, oldest first
	// Refused: the local agent would not unlock, and this is why, as one of RefusedReasons. The
	// unlock ended then (Status is "revoked"). The page turns the code into a sentence.
	Refused string `json:"refused,omitempty"`
}

type UIActivity struct {
	Approver string   `json:"approver"`
	Stories  []Story  `json:"stories"`
	Agents   []string `json:"agents"`
	Hosts    []string `json:"hosts"`
	Keys     []string `json:"keys"`
	Pending  int      `json:"pending"`
	// More: stories that match were left out, since the answer holds only so many.
	More bool `json:"more,omitempty"`
}

// UIKey is one enclave key on the first page: what it is, and whether it is unlocked right now.
type UIKey struct {
	KeyView
	Code   string    `json:"code"`          // short form of the fingerprint, easy to compare
	Online bool      `json:"online"`        // the agent machine asked the broker moments ago
	Seen   time.Time `json:"seen,omitzero"` // when it last asked
	// Unlocked: the agent machine holds the password. Waiting: the approver unlocked it and the
	// agent machine has not picked it up yet.
	Unlocked bool      `json:"unlocked,omitempty"`
	Waiting  bool      `json:"waiting,omitempty"`
	Grant    string    `json:"grant,omitempty"` // what to revoke to lock it again
	Ends     time.Time `json:"ends,omitzero"`
	Since    time.Time `json:"since,omitzero"`
	By       string    `json:"by,omitempty"`
	ByYou    bool      `json:"by_you,omitempty"` // started from the approver's side
	Note     string    `json:"note,omitempty"`
	Logins   int       `json:"logins,omitempty"` // logins the agent machine reported under this unlock
	// LastUnlocked: when the key was last unlocked, now or before; zero if not known.
	LastUnlocked time.Time `json:"last_unlocked,omitzero"`
	// Limited: the servers this unlock is for, when it is not for all of the key's.
	Limited []string `json:"limited,omitempty"`
	// OpenTTL: the longest unlock opened on these pages, which is for any program: a day at
	// most, even for a key that stays unlocked until it is locked when one program asks.
	OpenTTL string `json:"open_ttl,omitempty"`
	// Programs: for each live unlock, the programs on the Mac it is for ("any program" for one
	// that is not tied to one). Locking the key ends them all.
	Programs []string `json:"programs,omitempty"`
	// Sealed: the broker holds its half only as copies locked to passkeys. CanSeal: the signer
	// keeps its half, and can hand it over to the passkeys. Split: the broker's copy is a half;
	// unset, it is still the whole password, until the key's next unlock. Hold: the passkey of
	// this sign-in has no copy yet and can ask for one.
	Sealed   bool `json:"sealed,omitempty"`
	CanSeal  bool `json:"can_seal,omitempty"`
	Split    bool `json:"split,omitempty"`
	Hold     bool `json:"hold,omitempty"`
	HoldSoon bool `json:"hold_soon,omitempty"` // it asked, and gets its copy at the next unlock
	// LonePasskey: the approver has one passkey, so losing it loses every key kept only with it.
	LonePasskey bool `json:"lone_passkey,omitempty"`
}

// UIHome is the first page: what waits for the approver, each key's state, and other live access.
type UIHome struct {
	Approver string        `json:"approver"`
	Findings []Finding     `json:"findings"` // logins no unlock accounts for, until dismissed
	Pending  []RequestView `json:"pending"`
	Keys     []UIKey       `json:"keys"`
	Grants   []GrantView   `json:"grants"` // live access that is not a key unlock
	Rules    []UIRule      `json:"rules"`
	State    string        `json:"state"` // changes whenever the page would look different
}

// UIHostCheck is what the agent machine found when it asked a host whether it would accept a key.
type UIHostCheck struct {
	Key     string    `json:"key"`
	User    string    `json:"user"`
	State   string    `json:"state"` // installed, refused, unreachable
	Checked time.Time `json:"checked"`
}

// UIHostAs is one key on a server, as one user.
type UIHostAs struct {
	Key  string `json:"key"`
	User string `json:"user"`
}

type UIHost struct {
	Name    string        `json:"name"`
	Address string        `json:"address"`
	Port    int           `json:"port"`
	Keys    []string      `json:"keys"`
	Added   bool          `json:"added,omitempty"` // added on the pages, not in the policy file
	Checks  []UIHostCheck `json:"checks"`
	// As: every key that opens the server and each user it logs in as there, checked or not.
	As        []UIHostAs `json:"as,omitempty"`
	LastLogin time.Time  `json:"last_login,omitzero"`
	LastUser  string     `json:"last_user,omitempty"`
	// Logins with other keys, as the host's log shows them: standing keys that still work there.
	OtherLogins int       `json:"other_logins,omitempty"`
	LastOther   time.Time `json:"last_other,omitzero"`
	LogRead     time.Time `json:"log_read,omitzero"` // when the host's log was last read
	// LogUnreadable: the agent machine logged in and could not read the log of logins.
	LogUnreadable bool `json:"log_unreadable,omitempty"`
}

type UIHosts struct {
	Approver string    `json:"approver"`
	Hosts    []UIHost  `json:"hosts"`
	Keys     []KeyView `json:"keys"`
	Pending  int       `json:"pending"`
	Checking bool      `json:"checking,omitempty"` // a check was asked for and has not come back
	State    string    `json:"state"`
}

type UIPasskey struct {
	Code    string    `json:"code"`
	Name    string    `json:"name,omitempty"`
	Added   time.Time `json:"added"`
	Used    time.Time `json:"used,omitzero"`
	Current bool      `json:"current,omitempty"` // the one this sign-in was made with
	// Holds: the keys whose broker half this passkey has a copy of.
	Holds []string `json:"holds,omitempty"`
	// Phones, Macs: whose Face ID and Touch ID this passkey allowed. They stop with it.
	Phones []string `json:"phones,omitempty"`
	Macs   []string `json:"macs,omitempty"`
	// Accepted: a Mac said it accepts approvals from this passkey. AcceptedBy names the agents
	// on those Macs. Unset means "not yet accepted" only when UIPasskeys.Reported is set: with
	// no report from any Mac, nothing is known either way.
	Accepted   bool     `json:"accepted,omitempty"`
	AcceptedBy []string `json:"accepted_by,omitempty"`
}

type UIPasskeys struct {
	Approver string      `json:"approver"`
	Passkeys []UIPasskey `json:"passkeys"`
	Pending  int         `json:"pending"`
	// Reported: at least one agent's Mac has sent the list of passkeys it accepts since the
	// signer started. ReportedBy names those agents, and ReportedAt is when the latest list
	// came. The list is the Mac's own; the broker shows it and cannot change it.
	Reported   bool      `json:"reported,omitempty"`
	ReportedBy []string  `json:"reported_by,omitempty"`
	ReportedAt time.Time `json:"reported_at,omitzero"`
	// Unknown: codes of passkeys a Mac accepts that this broker has no passkey for, such as one
	// removed on the pages and not yet removed on the Mac.
	Unknown []string `json:"unknown,omitempty"`
	// PushKey: what a browser subscribes with (applicationServerKey, base64url). Pushes: the
	// devices of this approver that get notifications on the home-screen app.
	PushKey string   `json:"push_key,omitempty"`
	Pushes  []UIPush `json:"pushes,omitempty"`
	// TouchID: the Macs whose Touch ID key a passkey may allow, or has allowed, to approve
	// unlocks of keys the broker holds a half of.
	TouchID []UITouchID `json:"touch_id,omitempty"`
	// Phones: the iPhones whose Face ID a passkey may allow, or has allowed, to approve unlocks.
	Phones []UIPhone `json:"phones,omitempty"`
}

// UITouchID is one agent's Touch ID key. Code is what the Mac app shows, to compare.
type UITouchID struct {
	Agent     string    `json:"agent"`
	Code      string    `json:"code"`
	Offered   time.Time `json:"offered"`
	Allowed   bool      `json:"allowed,omitempty"`
	AllowedBy string    `json:"allowed_by,omitempty"`
}

// UIPush is one device that gets notifications, named by its push service and the passkey that
// turned them on.
type UIPush struct {
	ID      string    `json:"id"`
	Added   time.Time `json:"added"`
	Service string    `json:"service"`
	By      string    `json:"by"`
	ByName  string    `json:"by_name,omitempty"`
	// Shown: when it last said it showed a notification. Missed: how many in a row it has not.
	Shown  time.Time `json:"shown,omitzero"`
	Missed int       `json:"missed,omitempty"`
}

// Login is one login the agent machine reported.
type Login struct {
	Time time.Time `json:"time"`
	Host string    `json:"host,omitempty"`
	User string    `json:"user,omitempty"`
}

// ApproverRemoved is what stopped approving with an approver's passkeys: the phones and the Macs
// they had allowed.
type ApproverRemoved struct {
	Phones []string `json:"phones,omitempty"`
	Macs   []string `json:"macs,omitempty"`
}

// ApproverInfo is one approver as shown on the console.
type ApproverInfo struct {
	Name     string   `json:"name"`
	Passkeys []string `json:"passkeys"` // fingerprints
}
