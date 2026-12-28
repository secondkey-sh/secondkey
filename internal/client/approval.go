package client

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// The local agent does not take the broker's word that somebody approved an unlock. The broker
// hands over the passkey signature itself, and the agent checks it here: that it was made by a
// passkey on this Mac's own list, and that what it signed is this unlock and no other. A broker
// that has been taken over can then refuse to unlock, but it cannot unlock.
//
// The list is approvers.json in the agent's home. Only a person at the Mac changes it
// (secondkey trust add), after comparing each passkey's code with the phone.

const trustFile = "approvers.json"

// ServiceHome is the home of a local agent installed as a service on a Mac.
const ServiceHome = "/var/db/secondkey"

// TrustHome is the home whose list of passkeys the commands read and change: SECONDKEY_HOME if
// set, the service's if one is installed, else the user's own.
func TrustHome() string {
	if os.Getenv("SECONDKEY_HOME") == "" {
		if _, err := os.Stat(SystemSocket); err == nil {
			return ServiceHome
		}
	}
	return Home()
}

// TrustPath is the file that holds the list.
func TrustPath(home string) string { return filepath.Join(home, trustFile) }

// TrustCommand is what a person runs to put a passkey on the list of the agent in home.
func TrustCommand(home string) string {
	if home == ServiceHome {
		return "sudo secondkey trust add"
	}
	return "secondkey trust add"
}

// LoadTrust reads the Mac's list of passkeys. No file means no list: it returns nil and no
// error. Each code is worked out again from the public key, so the file cannot show one code
// and hold another key.
func LoadTrust(home string) (*wire.TrustList, error) {
	b, err := os.ReadFile(TrustPath(home))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var list wire.TrustList
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("%s is not a list of passkeys: %v", TrustPath(home), err)
	}
	for i := range list.Passkeys {
		p := &list.Passkeys[i]
		if len(p.Credential) == 0 || len(p.PublicKey) == 0 {
			return nil, fmt.Errorf("%s: a passkey of %q has no id or no public key", TrustPath(home), p.Approver)
		}
		p.Code = passkey.Fingerprint(&passkey.Credential{PublicKey: p.PublicKey})
	}
	if err := checkMacs(TrustPath(home), &list); err != nil {
		return nil, err
	}
	if err := checkPhones(TrustPath(home), &list); err != nil {
		return nil, err
	}
	return &list, nil
}

// SaveTrust writes the list, readable by its owner only. Run by root for a service's home, the
// file is given to the account that owns the home, which is the agent's: it must read it.
func SaveTrust(home string, list *wire.TrustList) error {
	b, err := json.MarshalIndent(list, "", " ")
	if err != nil {
		return err
	}
	return writeForHome(home, TrustPath(home), append(b, '\n'))
}

// trustStamp changes when the list's file does.
func trustStamp(home string) string {
	st, err := os.Stat(TrustPath(home))
	if err != nil {
		return "none"
	}
	return fmt.Sprintf("%d %d", st.ModTime().UnixNano(), st.Size())
}

// clockSlack is how far the Mac's clock and the signer's may differ for an unlock started from
// the phone.
const clockSlack = 2 * time.Minute

// Asked is what the local agent knows for itself about an unlock the broker offers. Nothing in
// it comes from the reply that carries the approval.
type Asked struct {
	Agent       string // this agent's name
	Key         string
	Fingerprint string // of the agent's own .pub file
	Recipient   []byte // the one-time key this unlock's password must be locked to

	// The agent's own request, if it made one: what it sent, and how the broker described the
	// request when it was made. An approval is for that description, so the servers are the
	// ones named then, never the ones in a later reply.
	Request  string        // the request's id; empty when the agent only looks at an unlock the approver started
	Reason   string        // as sent
	Hosts    []string      // the servers the agent named; none means all of the key's
	Duration time.Duration // the time the agent asked for; 0 means it left that to the broker
	Servers  []string      // the request's servers, as described at creation
	User     string        // the key's users joined by commas, as described at creation
	Granted  time.Duration // the request's time, as described at creation
	Created  time.Time
	// Which programs the agent asked the key be for, as the broker recorded them; empty from a
	// broker that does not know scopes. The agent keeps to its own scope either way.
	Scope   string
	Program string
}

// Approved is what a checked approval allows. The agent takes its limits from here, not from
// the broker.
type Approved struct {
	Approver string
	Code     string // the passkey's code, as on the Mac's list
	// Users: who the unlock is for logging in as, on every server or on each.
	Users *wire.KeyUsers
	For   time.Duration
	// Only: the servers the unlock is for. nil means every server of the key.
	Only []string
	// Servers: every server the signed text names for this unlock, whether or not it is all of
	// the key's. A cloud key hands out credentials only for an account named here.
	Servers []string
	// Opened: the approver started this unlock from their side; the agent did not ask first.
	Opened bool
	// Mac: the approval is by Touch ID on this other Mac, from the list.
	Mac *wire.TrustedMac
	// Phone: the approval is by Face ID on this phone, from the list.
	Phone *wire.TrustedPhone
	// Mark names this one approval: the hash of what the passkey signed. It stays the same
	// whatever id the broker gives the grant, and however the signature is re-encoded.
	Mark string
}

// Refusal is why the agent will not unlock. Code is one of wire.Refused*, for the broker.
type Refusal struct {
	Code string
	Why  string
}

func (r *Refusal) Error() string { return r.Why }

func refusal(code, format string, args ...any) *Refusal {
	return &Refusal{Code: code, Why: fmt.Sprintf(format, args...)}
}

// approvalMark names an approval before it is checked, to remember one that was refused or
// locked by hand. A grant with no signature is known by its id.
func approvalMark(proof *wire.Proof, id string) string {
	if proof == nil {
		return "grant " + id
	}
	return hex.EncodeToString(wire.Challenge(proof.Nonce, proof.Intent))
}

// namedServers sorts out the servers the agent asked for. Asking may use a label, which only
// the broker can turn into names: then the agent cannot tell whether the request's servers are
// what it meant, and relies on the approver, who saw the names and signed them.
func namedServers(k *Asked) (names []string, ok bool) {
	label := false
	for _, raw := range k.Hosts {
		for _, s := range strings.Split(raw, ",") {
			s = strings.TrimSpace(s)
			switch {
			case s == "":
			case strings.HasPrefix(s, "label:"):
				label = true
			case !slices.Contains(names, s):
				names = append(names, s)
			}
		}
	}
	if len(names) == 0 && !label {
		return nil, true
	}
	if !subsetOf(names, k.Servers) {
		return nil, false
	}
	if label {
		return slices.Clone(k.Servers), true
	}
	return names, len(names) == len(slices.Compact(slices.Sorted(slices.Values(k.Servers))))
}

func subsetOf(a, b []string) bool {
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// signedUsers reads who an approval is for logging in as from its signed text.
func signedUsers(text string) (*wire.KeyUsers, error) {
	users, err := wire.ParseKeyUsers(text)
	if err != nil {
		return nil, refusal(wire.RefusedOther, "the approval does not say who to log in as (%v)", err)
	}
	return users, nil
}

// checkPasskey finds the passkey on the list that made proof's assertion and checks it.
func checkPasskey(list *wire.TrustList, proof *wire.Proof) (*wire.TrustedPasskey, *passkey.Credential, error) {
	var by *wire.TrustedPasskey
	for i := range list.Passkeys {
		if bytes.Equal(list.Passkeys[i].Credential, proof.Assertion.CredentialID) {
			by = &list.Passkeys[i]
		}
	}
	if by == nil {
		return nil, nil, refusal(wire.RefusedUnknown, "the approval was signed by a passkey that is not on this Mac's list")
	}
	// The count is left at 0: the agent sees only the signatures that unlock its keys, so it
	// cannot tell a passkey whose counter went back. The signer, which sees them all, does.
	cred := &passkey.Credential{ID: by.Credential, PublicKey: by.PublicKey}
	rp := passkey.RP{ID: list.RPID, Origin: list.Origin}
	if _, err := passkey.VerifyAssertion(rp, wire.Challenge(proof.Nonce, proof.Intent), cred, &proof.Assertion); err != nil {
		return nil, nil, refusal(wire.RefusedSignature, "the passkey signature does not check: %v", err)
	}
	return by, cred, nil
}

// CheckApproval decides whether proof is a passkey's approval of this very unlock. It reads no
// clock and asks nobody: everything it goes by is passed in.
func CheckApproval(list *wire.TrustList, proof *wire.Proof, now time.Time, k *Asked) (*Approved, error) {
	if list == nil || len(list.Passkeys) == 0 || list.RPID == "" || list.Origin == "" {
		return nil, refusal(wire.RefusedNoList, "this Mac has no list of passkeys it accepts approvals from")
	}
	if proof == nil || proof.Intent == "" || (proof.Local == nil && len(proof.Assertion.Signature) == 0) {
		return nil, refusal(wire.RefusedNoProof, "the broker sent no passkey signature for the unlock")
	}
	var out *Approved
	if proof.Local != nil && (list.Local == nil || !bytes.Equal(list.Local.PublicKey, proof.Local.PublicKey)) {
		// Touch ID on another Mac: its keys are on this Mac's list, and a passkey on the list
		// allowed them (see macs.go).
		var mac *wire.TrustedMac
		for i := range list.Macs {
			if bytes.Equal(list.Macs[i].PublicKey, proof.Local.PublicKey) {
				mac = &list.Macs[i]
			}
		}
		phone := phoneWithKey(list, proof.Local.PublicKey)
		switch {
		case mac != nil:
			if err := CheckTouchIDAllowed(list, mac.Agent, mac.PublicKey, mac.BoxKey, mac.Proof); err != nil {
				return nil, refusal(wire.RefusedUnknown, "the approval was signed with Touch ID on the Mac %s, which no passkey on this Mac's list allows any more", mac.Agent)
			}
			if err := wire.VerifyTouchID(mac.PublicKey, proof.Nonce, proof.Intent, proof.Local.Signature); err != nil {
				return nil, refusal(wire.RefusedSignature, "%v", err)
			}
			out = &Approved{Approver: wire.MacApprover(mac.Agent), Code: wire.TouchIDCode(mac.PublicKey, mac.BoxKey), Mark: approvalMark(proof, ""), Mac: mac}
		case phone != nil:
			// Face ID on a phone: its keys are on this Mac's list, and a passkey on the list
			// allowed them (see phones.go).
			if err := CheckPhoneAllowed(list, phone.Name, phone.PublicKey, phone.BoxKey, phone.Proof); err != nil {
				return nil, refusal(wire.RefusedUnknown, "the approval was signed with Face ID on the phone %s, which no passkey on this Mac's list allows any more", phone.Name)
			}
			if err := wire.VerifyTouchID(phone.PublicKey, proof.Nonce, proof.Intent, proof.Local.Signature); err != nil {
				return nil, refusal(wire.RefusedSignature, "the Face ID signature does not check")
			}
			out = &Approved{Approver: wire.PhoneApprover(phone.Name), Code: phone.Code, Mark: approvalMark(proof, ""), Phone: phone}
		default:
			return nil, refusal(wire.RefusedUnknown, "the approval was signed with a Touch ID or Face ID key this Mac has not allowed")
		}
	} else if proof.Local != nil {
		// Touch ID on this Mac, with the key a passkey on the list allowed (see touchid.go).
		if err := wire.VerifyTouchID(list.Local.PublicKey, proof.Nonce, proof.Intent, proof.Local.Signature); err != nil {
			return nil, refusal(wire.RefusedSignature, "%v", err)
		}
		out = &Approved{Approver: TouchIDApprover, Code: list.Local.Code, Mark: approvalMark(proof, "")}
	} else {
		by, cred, err := checkPasskey(list, proof)
		if err != nil {
			return nil, err
		}
		out = &Approved{Approver: by.Approver, Code: passkey.Fingerprint(cred), Mark: approvalMark(proof, "")}
	}
	in, err := wire.ParseIntent(proof.Intent)
	if err != nil {
		return nil, refusal(wire.RefusedOther, "the signature is not for an unlock: %v", err)
	}
	// Touch ID and Face ID approve only what an agent asked for: never an unlock started from
	// the broker's side. They may be for a shorter time, which is checked below as for a
	// passkey: never longer than asked. Face ID on a phone may also approve fewer of the
	// servers asked, which the phone's app lists, and which are checked below as for a
	// passkey: only servers this agent asked for, read from the signed text. Touch ID on a Mac
	// shows no list of servers, so it approves only on all of them.
	if proof.Local != nil && (in.Action != "approve" || (in.Only && out.Phone == nil) || in.UnlockKey != "") {
		return nil, refusal(wire.RefusedOther, "Touch ID can only approve a request this agent made, on the servers it asked for")
	}
	named, namedOK := namedServers(k)
	switch in.Action {
	case "approve":
		granted := k.Granted.Truncate(time.Second) // the hash covers whole seconds
		if k.Request == "" || in.Request != k.Request || !bytes.Equal(in.Hash, wire.RequestHash(askedFacts(k))) {
			return nil, refusal(wire.RefusedOther, "the approval is for another request than the one this agent made")
		}
		if in.Duration > granted || (k.Duration > 0 && in.Duration > k.Duration) {
			return nil, refusal(wire.RefusedMore, "the approval is for longer than was asked for")
		}
		if in.Only && !subsetOf(in.Hosts, k.Servers) {
			return nil, refusal(wire.RefusedMore, "the approval names a server that was not asked for")
		}
		if !namedOK {
			return nil, refusal(wire.RefusedMore, "the request the broker recorded is not for the servers this agent named")
		}
		if out.Users, err = signedUsers(k.User); err != nil {
			return nil, err
		}
		out.For = in.Duration
		out.Servers = slices.Clone(k.Servers)
		switch {
		case in.Only:
			out.Only, out.Servers = in.Hosts, slices.Clone(in.Hosts)
		case named != nil:
			out.Only = slices.Clone(k.Servers)
		}
	case "open-key":
		if in.Agent != k.Agent || in.Key != k.Key || in.Fingerprint != k.Fingerprint {
			return nil, refusal(wire.RefusedOther, "the approval is for another agent or another key")
		}
		// This is the one place the agent goes by the Mac's wall clock. An unlock started from
		// the phone is tied to no request of the agent's, so its own date is all that stops an
		// old signature from being used again. A Mac whose clock is wrong refuses these. The
		// unlock ends when the signed text says, by this clock: a Mac that runs ahead of the
		// signer gets that much less of it, and never more than was signed.
		left := in.Issued.Add(in.Duration).Sub(now)
		if in.Issued.After(now.Add(clockSlack)) || left <= 0 {
			return nil, refusal(wire.RefusedStale, "the unlock was started from the phone at another time than now by this Mac's clock")
		}
		if out.Users, err = signedUsers(in.User); err != nil {
			return nil, err
		}
		out.Opened, out.For = true, min(left, in.Duration)
		out.Servers = slices.Clone(in.Hosts)
		if k.Duration > 0 {
			out.For = min(out.For, k.Duration)
		}
		if !in.All {
			out.Only = in.Hosts
		}
		if k.Request != "" {
			if !namedOK || (named != nil && !in.All && !subsetOf(named, in.Hosts)) {
				return nil, refusal(wire.RefusedMore, "the unlock the approver started is not for the servers this agent named")
			}
			if named != nil {
				out.Only = named
			}
		}
	default:
		return nil, refusal(wire.RefusedOther, "the signature is for a %q, which unlocks nothing", in.Action)
	}
	if in.UnlockKey != "" && (in.UnlockKey != k.Key || len(k.Recipient) == 0 ||
		in.UnlockRecipient != base64.StdEncoding.EncodeToString(k.Recipient)) {
		return nil, refusal(wire.RefusedRecipient, "the password was locked to a one-time key that is not this agent's")
	}
	return out, nil
}

// refusedText is what the person at the keyboard reads when the agent would not unlock: what
// happened, and what to do next.
func refusedText(home string, r *Refusal) string {
	add := TrustCommand(home)
	switch r.Code {
	case wire.RefusedNoList:
		return "this Mac has no list of passkeys it accepts approvals from, so it unlocks nothing. At the Mac, run: " + add + "  and compare each code with the approval site's Passkeys page"
	case wire.RefusedUnknown:
		if strings.Contains(r.Why, "Face ID on the phone") {
			return "the approval was made with Face ID on an iPhone that this Mac no longer accepts, so the key stays locked: the passkey that allowed it is off this Mac's list. If the phone is yours, allow it again on the Passkeys page, then run here: " + add + "  and compare its code with the one its SecondKey app shows"
		}
		if strings.Contains(r.Why, "Touch ID or Face ID") {
			return "the approval was made with Touch ID on a Mac, or Face ID on an iPhone, that this Mac does not accept, so the key stays locked. If it is yours, run here: " + add + "  and compare its code with the one its SecondKey app shows. If it is not, somebody else approved this unlock: look at the Passkeys page"
		}
		if strings.Contains(r.Why, "Touch ID") {
			return "the approval was made with Touch ID on a Mac that this Mac does not accept, so the key stays locked. If that Mac is yours, run here: " + add + "  and compare its code with the one its SecondKey app shows in Settings. If it is not, somebody else approved this unlock: look at the Passkeys page"
		}
		return "the approval was signed by a passkey this Mac does not accept, so the key stays locked. If the passkey is yours, run at the Mac: " + add + "  and compare its code with the approval site's Passkeys page. If it is not, somebody else approved this unlock: look at the Passkeys page"
	case wire.RefusedNoProof:
		return "the approval service said the unlock was approved but sent no passkey signature, and this Mac unlocks only on a signature it can check. Upgrade the approval service to the version on this Mac, then ask again"
	case wire.RefusedSignature:
		return "the passkey signature this Mac was sent does not check, so the key stays locked (" + r.Why + "). If the approval site moved to a new address, the passkeys on this Mac's list no longer fit it: see `secondkey trust list`"
	case wire.RefusedMore:
		return r.Why + ", so the key stays locked. Ask again. If it happens again, something is wrong at the approval service: look at Activity on the approval site"
	case wire.RefusedStale:
		return "the unlock was started from the phone too long ago, or this Mac's clock is wrong, so the key stays locked. Check the Mac's clock and start the unlock again"
	case wire.RefusedRecipient:
		return "the password was locked to a one-time key that is not this agent's, so the key stays locked. Ask again"
	}
	return r.Why + ", so the key stays locked. Ask again"
}

// loginFor says whether data is something the agent may sign under an approval that names
// users: an SSH login request, as one of them on that server. The user is read from the bytes
// the server will check the signature over, so it is the user the server logs in. server is the
// one the agent worked out for itself, and matters only where the users differ by server.
func loginFor(users *wire.KeyUsers, server string, data []byte) (string, error) {
	user := loginUser(data)
	switch {
	case user == "":
		return "", errors.New("this is not an SSH login request, and the key signs nothing else")
	case users.Allows(server, user):
		return user, nil
	case users.PerServer():
		return "", fmt.Errorf("the unlock is not for logging in to %s as %s", server, user)
	}
	return "", fmt.Errorf("the unlock is not for logging in as %s", user)
}

// lockMemory keeps a password out of swap. A variable, so that a test can make it fail.
var lockMemory = unix.Mlock

// pinSecret keeps the password in memory that is never written to disk, or gives it up: a
// password that could reach the swap file is not held at all.
func pinSecret(secret []byte) error {
	if err := lockMemory(secret); err != nil {
		clear(secret)
		return fmt.Errorf("this Mac could not keep the key's password out of its swap file (%v), so the key stays locked. Ask again; if it keeps happening, restart the local agent", err)
	}
	return nil
}

// trusted is the Mac's list of passkeys, read again whenever its file changed.
func (a *KeyAgent) trusted() *wire.TrustList {
	stamp := trustStamp(a.c.Home) + " " + touchIDStamp(a.c.Home)
	a.mu.Lock()
	defer a.mu.Unlock()
	if stamp != a.trustAt {
		list, err := LoadTrust(a.c.Home)
		if err != nil {
			a.logf("the list of passkeys cannot be read, so nothing will be unlocked: %v", err)
			list = nil
		}
		if list != nil {
			list.Local = a.touchIDLocal(list)
		}
		a.trust, a.trustAt = list, stamp
	}
	return a.trust
}

// shareTrust tells the broker which passkeys this Mac accepts, for the Passkeys page to show.
// It is information only. The signer keeps it in memory, so it is told again every few minutes:
// otherwise a signer that restarted would show nothing until the list next changed.
func (a *KeyAgent) shareTrust() {
	list := a.trusted()
	a.mu.Lock()
	stamp := a.trustAt
	if (stamp == a.trustSent && contNow()-a.trustTold < 5*time.Minute) || a.trustSending {
		a.mu.Unlock()
		return
	}
	a.trustSending = true
	a.mu.Unlock()
	report := wire.TrustReport{Codes: []string{}, AnswerKey: true}
	if list != nil {
		for _, p := range list.Passkeys {
			report.Codes = append(report.Codes, p.Code)
		}
	}
	go func() {
		_, err := a.c.call("POST", "/v1/trust", report, nil)
		var api *APIError
		if errors.As(err, &api) && api.Status == 400 {
			// A broker from before knows codes of three groups and nothing else of a report.
			// It only shows them, so the short ones do no harm.
			old := wire.TrustReport{Codes: []string{}}
			for _, code := range report.Codes {
				old.Codes = append(old.Codes, passkey.ShortCode(code))
			}
			_, err = a.c.call("POST", "/v1/trust", old, nil)
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		a.trustSending = false
		if err == nil || errors.As(err, &api) {
			a.trustSent, a.trustTold = stamp, contNow()
		}
		if err != nil && !a.trustWarned {
			a.logf("could not tell the broker which passkeys this Mac accepts: %v", err)
		}
		a.trustWarned = err != nil
	}()
}

// refuse records that the agent would not unlock under a grant, tells the broker why in one
// fixed word, so that the pages do not show a key as unlocked that is not, and returns what
// the person at the keyboard should read.
func (a *KeyAgent) refuse(key, grant string, err error) error {
	r := &Refusal{}
	if !errors.As(err, &r) {
		return err
	}
	a.logf("refused to unlock key %s (grant %s): %s: %s", key, grant, r.Code, r.Why)
	a.reportRefused(key, grant, r.Code)
	return errors.New(refusedText(a.c.Home, r))
}

// reportRefused tells the broker that the agent did not unlock under a grant. The broker ends
// the grant. Not being able to say so changes nothing here: the key is locked either way.
func (a *KeyAgent) reportRefused(key, grant, code string) {
	go func() {
		if _, err := a.c.call("POST", "/v1/keys/"+key+"/refused", wire.KeyRefused{Grant: grant, Reason: code}, nil); err != nil {
			a.logf("could not tell the broker that the unlock of key %s was refused: %v", key, err)
		}
	}()
}

// ownPub is a key's public half from the agent's own .pub file, never from a reply.
func (a *KeyAgent) ownPub(key string) (ssh.PublicKey, error) {
	line, err := os.ReadFile(a.c.keyPath(key, "pub"))
	if err != nil {
		return nil, err
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(line)
	return pub, err
}

// sawRefused remembers an approval the agent refused, so that it is reported once. The list is
// kept short: a broker that makes up approvals without end costs log lines, not memory.
func (a *KeyAgent) sawRefused(mark string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.refused == nil || len(a.refused) >= 512 {
		a.refused = map[string]bool{}
	}
	a.refused[mark] = true
}
