package wire

// What an iPhone reads beside the unlocks that wait: the keys and the Activity, as the approval
// site shows them, so that the app can show them through the relay where the site cannot be
// reached. Reading needs no face: the device key reads, as it reads the list.
//
// Nothing here is part of an approval. The app shows a request it approves from PhoneRequest,
// which the request hash covers, and never from these. Names only: a phone is told no address,
// no host key, no line for authorized_keys, no fingerprint and nothing that unlocks. Of a key
// that waits to be confirmed it is told that it waits and no code to compare, since a phone
// confirms no key.
//
// The broker is not trusted for any of it: a taken-over broker can show the phone a wrong key
// state or a wrong history, as it can on the pages. The Mac's menu bar app and secondkey status
// are the witnesses.

// The states of a key, as the pages name them.
const (
	KeyMissing     = "missing"     // in the settings, not made on the Mac yet
	KeyUnconfirmed = "unconfirmed" // made, and waits for a passkey to confirm it
	KeyReady       = "ready"       // confirmed
)

// PhoneKey is one key as a phone is told of it. Times are seconds since 1970, 0 for none.
type PhoneKey struct {
	// Agent: the Mac that has the key, by its name at the broker. Name: the key.
	Agent string `json:"agent"`
	Name  string `json:"name"`
	// Hosts: the key's servers by name; Users: the users it logs in as on any of them.
	Hosts []string `json:"hosts"`
	Users []string `json:"users"`
	// Status: KeyMissing, KeyUnconfirmed or KeyReady.
	Status string `json:"status"`
	// Kept: who keeps the broker's half, "signer" or "passkeys"; empty for a key not made.
	Kept string `json:"kept,omitempty"`
	// CanApprove: the broker can release the key's half on this phone's Face ID. Always so for
	// a half the signer keeps; for one kept only with passkeys, once this phone holds its copy.
	CanApprove bool `json:"can_approve,omitempty"`
	// Online: the Mac that has the key asked the broker moments ago.
	Online bool `json:"online,omitempty"`
	// Unlocked, and of the unlock that lasts longest: when it ends, who approved it, and its
	// servers when it is not for all of them. Programs: the programs every live unlock is for
	// ("any program" for one tied to none). Locking the key ends them all.
	Unlocked bool     `json:"unlocked,omitempty"`
	Ends     int64    `json:"ends,omitempty"`
	By       string   `json:"by,omitempty"`
	Limited  []string `json:"limited,omitempty"`
	Programs []string `json:"programs,omitempty"`
	// Opened: an unlock was started on the approval site and the Mac has not taken it up yet.
	Opened bool `json:"opened,omitempty"`
	// LastUnlocked: when the key was last unlocked, now or before.
	LastUnlocked int64 `json:"last_unlocked,omitempty"`
}

// ValidPhoneKey says whether a key a phone is told of has the shapes it must: names where names
// go, a state that is one of the three. The app shows no key that fails it. It is a check of
// shape only: a broker can still tell of a wrong state.
func ValidPhoneKey(k *PhoneKey) bool {
	if !ValidName(k.Agent) || !ValidName(k.Name) || (k.Status != KeyMissing && k.Status != KeyUnconfirmed && k.Status != KeyReady) ||
		(k.Kept != "" && k.Kept != "signer" && k.Kept != "passkeys") || k.Ends < 0 || k.LastUnlocked < 0 {
		return false
	}
	for _, list := range [][]string{k.Hosts, k.Limited} {
		for _, h := range list {
			if !ValidName(h) {
				return false
			}
		}
	}
	for _, u := range k.Users {
		if !ValidUser(u) {
			return false
		}
	}
	return true
}

// PhoneKeys answers the phone's "keys": every key of every Mac of this broker. Names: what each
// Mac's person called it, by its agent name, where they did; a label to show beside the name.
// Have names the answer, to wait for a change of it.
type PhoneKeys struct {
	Keys  []PhoneKey        `json:"keys"`
	Names map[string]string `json:"names,omitempty"`
	Have  string            `json:"have"`
}

// PhoneKeysAsk is the body of "keys": answer at once when the keys are not Have, otherwise when
// they change or after Wait seconds (at most 50).
type PhoneKeysAsk struct {
	Have string `json:"have,omitempty"`
	Wait int    `json:"wait,omitempty"`
}

// PhoneActivityAsk is the body of "activity": the stories of one key, or of one Mac, or of all
// when both are empty.
type PhoneActivityAsk struct {
	Key   string `json:"key,omitempty"`
	Agent string `json:"agent,omitempty"`
}

// MaxPhoneActivity is how long the stories a phone is sent may be, as JSON. A sealed frame is
// at most 64 KiB (channel.MaxFrame, and the relay's own limit); this leaves room for the rest.
const MaxPhoneActivity = 48 * 1024

// MaxPhoneLogins is how many logins of one story a phone is sent: the most recent.
const MaxPhoneLogins = 5

// PhoneActivity answers the phone's "activity": the approval site's history, newest first, as
// many whole stories as fit in MaxPhoneActivity. More: older stories were left out, which the
// approval site shows. Keys and Agents: every key and Mac the history names, to filter by.
type PhoneActivity struct {
	Stories []PhoneStory `json:"stories"`
	More    bool         `json:"more,omitempty"`
	Keys    []string     `json:"keys"`
	Agents  []string     `json:"agents"`
}

// PhoneStory is one request from start to finish, as the Activity page tells it (Story), less
// the certificates' serial numbers and the key's fingerprint, with at most MaxPhoneLogins
// logins. Times are seconds since 1970, 0 for none; Requested and Granted are seconds.
type PhoneStory struct {
	ID    string   `json:"id"`
	Time  int64    `json:"time"`
	Agent string   `json:"agent"`
	User  string   `json:"user"`
	Mode  string   `json:"mode"`
	Hosts []string `json:"hosts"`
	// Limited: the servers the unlock was approved for, when fewer than Hosts; empty for all.
	Limited   []string `json:"limited,omitempty"`
	Command   string   `json:"command,omitempty"`
	Repeat    bool     `json:"repeat,omitempty"`
	Reason    string   `json:"reason,omitempty"` // the agent's claim, shown as one
	Requested int64    `json:"requested,omitempty"`
	Scope     string   `json:"scope,omitempty"`
	Program   string   `json:"program,omitempty"`
	// Status: pending, live, ended, released, revoked, denied, expired, cancelled, refused.
	Status   string `json:"status"`
	Approver string `json:"approver,omitempty"`
	// Passkey: the decision carries a signature, a passkey's or Touch ID's or Face ID's as
	// Approver says; the audit log keeps every such signature under one name.
	Passkey bool  `json:"passkey,omitempty"`
	Decided int64 `json:"decided,omitempty"`
	Granted int64 `json:"granted,omitempty"`
	Ends    int64 `json:"ends,omitempty"`
	// Certificates: how many were issued under it.
	Certificates int    `json:"certificates,omitempty"`
	Ended        int64  `json:"ended,omitempty"`
	EndedBy      string `json:"ended_by,omitempty"`
	Why          string `json:"why,omitempty"` // why the policy refused it
	Opened       bool   `json:"opened,omitempty"`
	Parent       string `json:"parent,omitempty"`
	Note         string `json:"note,omitempty"`
	Key          string `json:"key,omitempty"`
	Released     bool   `json:"released,omitempty"`   // the key's half left the signer
	Signatures   int    `json:"signatures,omitempty"` // logins the Mac reported under it
	// SignedHosts: where the logins went, as far as the Mac said; Logins: the last of them,
	// oldest first.
	SignedHosts []string     `json:"signed_hosts,omitempty"`
	Logins      []PhoneLogin `json:"logins,omitempty"`
	// Refused: the Mac would not unlock, as one of RefusedReasons.
	Refused string `json:"refused,omitempty"`
}

// PhoneLogin is one login the Mac reported. Time is seconds since 1970.
type PhoneLogin struct {
	Time int64  `json:"time"`
	Host string `json:"host,omitempty"`
	User string `json:"user,omitempty"`
}
