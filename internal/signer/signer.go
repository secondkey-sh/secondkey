// Package signer is the trusted core: it holds the CA key, evaluates the policy, verifies every
// agent request itself, keeps the grant ledger and writes the audit log.
//
// It must stay small and must not serve the network. It has no listener of its own; package
// signerd puts it behind local sockets.
package signer

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/audit"
	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/policy"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

const (
	StatusPending   = "pending"
	StatusApproved  = "approved"
	StatusDenied    = "denied"
	StatusExpired   = "expired"
	StatusCancelled = "cancelled"

	caKeyFile = "ca_key"
	caPubFile = "ca.pub"
	stateFile = "state.json"
	logFile   = "audit.log"
)

type Req struct {
	ID        string        `json:"id"`
	Agent     string        `json:"agent"`
	Hosts     []string      `json:"hosts"`
	User      string        `json:"user"`
	Mode      string        `json:"mode"`
	Command   string        `json:"command,omitempty"`
	Repeat    bool          `json:"repeat,omitempty"`
	Duration  time.Duration `json:"duration"`
	Reason    string        `json:"reason,omitempty"`
	PublicKey string        `json:"public_key"`
	Created   time.Time     `json:"created"`
	Status    string        `json:"status"`
	Decided   time.Time     `json:"decided,omitzero"`
	// Mode "key": the enclave key, its fingerprint when asked, and who may read the secret.
	Key         string `json:"key,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Recipient   []byte `json:"recipient,omitempty"`
	// Scope and Program: which programs on the Mac may use the key, as the local agent asked.
	// Shown to the approver and covered by the request hash; the agent enforces them itself.
	Scope   string `json:"scope,omitempty"`
	Program string `json:"program,omitempty"`
	// sealed: the password as the approver's browser locked it for the agent, on its way from
	// the approval to the grant. Never stored with the request. answerKey: with a copy that
	// another Mac's Touch ID or a phone's Face ID released, what opens it, locked to Recipient;
	// answer: the same from an app or a Mac of before (wire.MacApproval).
	sealed    []byte
	answerKey []byte
	answer    []byte
	// only: fewer servers than asked, as the approval names them, on their way to the grant the
	// same way. The request itself changes only once it is approved.
	only []string
}

type Grant struct {
	ID        string    `json:"id"`
	Agent     string    `json:"agent"`
	Hosts     []string  `json:"hosts"`
	User      string    `json:"user"`
	Mode      string    `json:"mode"`
	Command   string    `json:"command,omitempty"`
	Repeat    bool      `json:"repeat,omitempty"`
	PublicKey string    `json:"public_key"`
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	Approver  string    `json:"approver"`
	// Open: opened by the approver in advance. It carries no key; matching requests from the
	// agent become child grants under it. Parent names that opened grant on a child.
	Open     bool   `json:"open,omitempty"`
	Parent   string `json:"parent,omitempty"`
	Note     string `json:"note,omitempty"`
	Released bool   `json:"released,omitempty"`
	Closed   bool   `json:"closed,omitempty"` // the end has been written to the audit log
	// Ended: when it did end, which may be before End. Zero in a record from before this was kept.
	Ended    time.Time `json:"ended,omitzero"`
	LastCert string    `json:"last_cert,omitempty"`
	Logins   int       `json:"logins,omitempty"` // key grants: logins the agent machine reported
	// Mode "key". Sealed is the unlock secret encrypted to Recipient; nobody else can read it.
	Key         string `json:"key,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Recipient   []byte `json:"recipient,omitempty"`
	Sealed      []byte `json:"sealed,omitempty"`
	// AnswerKey, Answer: see wire.GrantView.
	AnswerKey []byte `json:"answer_key,omitempty"`
	Answer    []byte `json:"answer,omitempty"`
	// Proof: the passkey signature this unlock rests on, kept so the local agent can check it
	// for itself. Set on a key grant an approver signed for: an approved request, or an unlock
	// the approver started. A grant taken under an opened one has none; it shows its parent's.
	Proof *wire.Proof `json:"proof,omitempty"`
	// Refused: the local agent said it would not unlock under this grant, and why (one of
	// wire.RefusedReasons). The grant ended then.
	Refused string `json:"refused,omitempty"`
}

// Passkey is one enrolled approver credential.
type Passkey struct {
	passkey.Credential
	Added time.Time `json:"added"`
	Name  string    `json:"name,omitempty"` // what the approver calls it: "iPhone"
	Used  time.Time `json:"used,omitzero"`  // last signature that verified
	// BoxKeys are public keys derived from a secret only this passkey can produce, one per SSH
	// key (by name). The broker's half of that key's password is locked to it, so only a
	// ceremony with this passkey opens it. BoxKey is the one key of the first version, the same
	// for every SSH key; it only opens copies made before the split.
	BoxKeys map[string][]byte `json:"box_keys,omitempty"`
	BoxKey  []byte            `json:"box_key,omitempty"`
}

type state struct {
	Serial    uint64                `json:"serial"`
	Requests  map[string]*Req       `json:"requests"`
	Grants    map[string]*Grant     `json:"grants"`
	Approvers map[string][]*Passkey `json:"approvers"`
	// Enclave keys by name, and the private key unlock secrets are sent to at enrolment.
	Keys map[string]*EnclaveKey `json:"keys,omitempty"`
	Box  []byte                 `json:"box,omitempty"`
	// View sessions, by the hash of their token, so a restart does not sign approvers out.
	Sessions map[string]*session `json:"sessions,omitempty"`
	// Hosts the approver added to a key on the pages, by key. The policy file's own come first.
	Extra map[string][]policy.Host `json:"extra_hosts,omitempty"`
	// What the agent machine found when it asked each host whether it accepts a key, and the
	// last login it reported per host.
	HostChecks map[string]*HostCheck `json:"host_checks,omitempty"`
	LastLogin  map[string]*LoginMark `json:"last_login,omitempty"`
	// For noticing logins no unlock accounts for: when each key was unlocked, since when its
	// hosts' logs are judged, which log lines were already looked at, and what was found.
	Windows     map[string][]Window   `json:"windows,omitempty"`
	LogsFrom    map[string]int64      `json:"logs_from,omitempty"`
	LogRead     map[string]int64      `json:"log_read,omitempty"`
	SeenLogins  map[string]int64      `json:"seen_logins,omitempty"`
	OtherLogins map[string]*OtherMark `json:"other_logins,omitempty"`
	Findings    []*Found              `json:"findings,omitempty"`
	// Recipients: for each key, the one-time key its local agent says the next password should
	// be locked to. Needed when the approver starts an unlock and the browser does the locking.
	Recipients map[string][]byte `json:"recipients,omitempty"`
	// Push: the key this site signs its push tokens with, and the devices that asked for
	// notifications on the home-screen app.
	Push *pushState `json:"push,omitempty"`
	// TouchID: each agent's Touch ID key, offered by its Mac and allowed with a passkey.
	TouchID map[string]*TouchID `json:"touch_id,omitempty"`
	// Names: what each agent's person called their Mac, to be shown by, by agent. A label for
	// people only: the policy's agent name is what approvals sign and what is looked up.
	Names map[string]string `json:"names,omitempty"`
	// Phones: the paired iPhones, by name, and the key their sealed frames are sealed to
	// (phones.go). The key is made when the first pairing code is asked for.
	Phones   map[string]*Phone `json:"phones,omitempty"`
	PhoneBox []byte            `json:"phone_box,omitempty"`
	// Mailbox is the key this Mac's mailbox at the relay is named after (package mailbox).
	Mailbox []byte `json:"mailbox,omitempty"`
}

type Core struct {
	mu      sync.Mutex
	polPath string
	dir     string
	base    *policy.Policy // the policy file as loaded
	pol     *policy.Policy // base plus the hosts added on the pages
	ca      ssh.Signer
	log     *audit.Log
	st      state
	nonces  map[string]int64
	changed chan struct{}
	now     func() time.Time
	box     *ecdh.PrivateKey
	// When each agent last made an API call, and when a check of the hosts was last asked for
	// and last answered. Not kept across a restart.
	seen        map[string]time.Time
	checkWanted int64
	checkDone   int64
	// What each agent's Mac last said about the passkeys it accepts. For the pages to show, and
	// nothing else: no decision here rests on it. Not kept across a restart.
	trust map[string]*trustReport

	// Passkey ceremonies in progress, view sessions and enrolment links. None of these survive
	// a restart: the approver signs in again.
	challenges map[string]*challenge
	// signins: the challenges of sign-ins, which anybody who reaches the site may ask for, apart
	// from those of people who are signed in.
	signins  map[string]*challenge
	sessions map[string]*session
	enrols   map[string]*enrolment
	// One-time codes from the console for adding a passkey on the pages, by approver.
	codes map[string]*addCode
	// Nonces issued for Touch ID to approve a request, by request. Not kept across a restart.
	touchIDNonces map[string]*touchIDNonce
	// macNonces: the same for Touch ID on another Mac, by request and approving Mac.
	macNonces map[string]*touchIDNonce
	// presence: until when each agent's Mac says the person is at it (presence.go). In memory
	// only: after a restart nobody is at any Mac until the app says so again.
	presence map[string]time.Time
	// notifyTested: when a test notification was last allowed, by channel.
	notifyTested map[string]time.Time
	// refusals and quick: an agent's refused requests, and the ones nobody was asked about, in
	// this hour (limits.go).
	refusals map[string]*hourCount
	quick    map[string]*hourCount
	// Phones: the key their frames are sealed to, the pairing codes the console was given, by
	// the phone's name, and the nonces issued for Face ID, by request and phone. Only the key is
	// kept across a restart.
	phoneBox *ecdh.PrivateKey
	// mailboxSeen: when the front end last said its connection to the relay was up.
	mailboxSeen time.Time
	pairings    map[string]*pairing
	phoneNonces map[string]*touchIDNonce
}

// Init creates the CA key in dir. It refuses to overwrite an existing one.
func Init(dir string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	keyPath := filepath.Join(dir, caKeyFile)
	if _, err := os.Stat(keyPath); err == nil {
		return "", fmt.Errorf("%s already exists; refusing to overwrite the CA key", keyPath)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, "secondkey-ca")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		return "", err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", err
	}
	line := string(ssh.MarshalAuthorizedKey(sshPub))
	line = line[:len(line)-1] + " secondkey-ca\n"
	if err := os.WriteFile(filepath.Join(dir, caPubFile), []byte(line), 0o644); err != nil {
		return "", err
	}
	return line, nil
}

// CAPublicKey returns the CA public key line stored in dir.
func CAPublicKey(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, caPubFile))
	return string(b), err
}

// LogPath is where the audit log lives in dir.
func LogPath(dir string) string { return filepath.Join(dir, logFile) }

// Open loads the policy, the CA key, the ledger and the audit log.
func Open(policyPath, dir string) (*Core, []string, error) {
	pol, warn, err := policy.Load(policyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("policy: %w", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, caKeyFile))
	if err != nil {
		return nil, nil, fmt.Errorf("CA key: %w (run `secondkey admin init` first)", err)
	}
	ca, err := ssh.ParsePrivateKey(keyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("CA key: %w", err)
	}
	lg, err := audit.Open(LogPath(dir))
	if err != nil {
		return nil, nil, err
	}
	if f := lg.SetAside(); f != "" {
		warn = append(warn, "the audit log ended in a line that was never finished, as after a power cut. It was moved to "+f+"; the entries before it are intact, and the log says so")
	}
	c := &Core{
		polPath: policyPath, dir: dir, base: pol, pol: pol, ca: ca, log: lg,
		seen:    map[string]time.Time{},
		trust:   map[string]*trustReport{},
		nonces:  map[string]int64{},
		changed: make(chan struct{}),
		now:     time.Now,

		challenges:    map[string]*challenge{},
		signins:       map[string]*challenge{},
		refusals:      map[string]*hourCount{},
		quick:         map[string]*hourCount{},
		sessions:      map[string]*session{},
		enrols:        map[string]*enrolment{},
		codes:         map[string]*addCode{},
		touchIDNonces: map[string]*touchIDNonce{},
		macNonces:     map[string]*touchIDNonce{},
		presence:      map[string]time.Time{},
		pairings:      map[string]*pairing{},
		phoneNonces:   map[string]*touchIDNonce{},
	}
	c.st.Requests = map[string]*Req{}
	c.st.Grants = map[string]*Grant{}
	if b, err := os.ReadFile(filepath.Join(dir, stateFile)); err == nil {
		if err := json.Unmarshal(b, &c.st); err != nil {
			return nil, nil, fmt.Errorf("state: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, nil, err
	}
	if c.st.Approvers == nil {
		c.st.Approvers = map[string][]*Passkey{}
	}
	if c.st.Keys == nil {
		c.st.Keys = map[string]*EnclaveKey{}
	}
	if c.st.TouchID == nil {
		c.st.TouchID = map[string]*TouchID{}
	}
	if len(c.st.Box) == 0 {
		k, err := sealbox.NewKey()
		if err != nil {
			return nil, nil, err
		}
		c.st.Box = k.Bytes()
		if err := c.saveLocked(); err != nil {
			return nil, nil, err
		}
	}
	if c.box, err = sealbox.ParseKey(c.st.Box); err != nil {
		return nil, nil, fmt.Errorf("state: box key: %w", err)
	}
	if len(c.st.PhoneBox) > 0 {
		if c.phoneBox, err = sealbox.ParseKey(c.st.PhoneBox); err != nil {
			return nil, nil, fmt.Errorf("state: the phones' key: %w", err)
		}
	}
	if c.st.Sessions == nil {
		c.st.Sessions = map[string]*session{}
	}
	c.longerCodes()
	c.sessions = c.st.Sessions
	if c.st.Extra == nil {
		c.st.Extra = map[string][]policy.Host{}
	}
	if c.st.HostChecks == nil {
		c.st.HostChecks = map[string]*HostCheck{}
	}
	if c.st.LastLogin == nil {
		c.st.LastLogin = map[string]*LoginMark{}
	}
	if c.st.Windows == nil {
		c.st.Windows = map[string][]Window{}
	}
	if c.st.LogsFrom == nil {
		c.st.LogsFrom = map[string]int64{}
	}
	if c.st.LogRead == nil {
		c.st.LogRead = map[string]int64{}
	}
	if c.st.SeenLogins == nil {
		c.st.SeenLogins = map[string]int64{}
	}
	if c.st.OtherLogins == nil {
		c.st.OtherLogins = map[string]*OtherMark{}
	}
	if c.st.Recipients == nil {
		c.st.Recipients = map[string][]byte{}
	}
	c.pol = c.base.WithExtra(c.st.Extra)
	if err := c.log.Append("signer_started", map[string]any{"ca": ssh.FingerprintSHA256(ca.PublicKey())}); err != nil {
		return nil, nil, err
	}
	return c, warn, nil
}

// Reload re-reads the policy file. An invalid file is rejected and the old policy stays.
func (c *Core) Reload() ([]string, error) {
	pol, warn, err := policy.Load(c.polPath)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		_ = c.log.Append("policy_rejected", map[string]any{"error": err.Error()})
		return nil, err
	}
	c.base = pol
	c.pol = pol.WithExtra(c.st.Extra)
	c.forgetStaleChecksLocked()
	c.broadcastLocked()
	return warn, c.log.Append("policy_reloaded", nil)
}

// forgetStaleChecksLocked forgets what was found on a server for a key, server or user the
// policy no longer joins: a server taken out of a key, or a user taken out of its users. Kept,
// it would show again as found, from before, if they were joined again.
func (c *Core) forgetStaleChecksLocked() {
	live := map[string]bool{}
	for i := range c.pol.Keys {
		pk := &c.pol.Keys[i]
		for _, h := range pk.HostNames {
			for _, u := range pk.UsersOn(h) {
				live[checkKey(pk.Name, h, u)] = true
			}
		}
	}
	n := len(c.st.HostChecks)
	maps.DeleteFunc(c.st.HostChecks, func(k string, _ *HostCheck) bool { return !live[k] })
	if len(c.st.HostChecks) != n {
		_ = c.saveLocked()
	}
}

func (c *Core) Close() error { return c.log.Close() }

// Tick expires unanswered requests, records ended grants and forgets old records.
func (c *Core) Tick() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	dirty := false
	for _, r := range c.st.Requests {
		switch {
		case r.Status == StatusPending && now.Sub(r.Created) > c.pol.Broker.PendingTTL.Duration:
			r.Status, r.Decided = StatusExpired, now
			_ = c.log.Append("expired", map[string]any{"request": r.ID, "agent": r.Agent})
			dirty = true
		case r.Status != StatusPending && now.Sub(r.Created) > 24*time.Hour:
			if g := c.st.Grants[r.ID]; g == nil || g.Closed {
				delete(c.st.Requests, r.ID)
				dirty = true
			}
		}
	}
	for id, g := range c.st.Grants {
		if !g.Closed && !g.Released && !now.Before(g.End) {
			g.Closed, g.Ended = true, now
			_ = c.log.Append("grant_ended", map[string]any{"grant": g.ID, "agent": g.Agent})
			dirty = true
		}
		if g.Closed && now.Sub(g.End) > 24*time.Hour {
			delete(c.st.Grants, id)
			dirty = true
		}
		// Nobody was asked about these, so there can be many: their records go sooner.
		if ended := g.Ended; g.Closed && (g.Mode == policy.ModeAuto || g.Parent != "") {
			if ended.IsZero() {
				ended = g.End
			}
			if now.Sub(ended) > keepQuick {
				delete(c.st.Grants, id)
				delete(c.st.Requests, id)
				dirty = true
			}
		}
	}
	for k, ts := range c.nonces {
		if now.Unix()-ts > 120 {
			delete(c.nonces, k)
		}
	}
	for k, ch := range c.challenges {
		if now.After(ch.expires) {
			delete(c.challenges, k)
		}
	}
	for k, ch := range c.signins {
		if now.After(ch.expires) {
			delete(c.signins, k)
		}
	}
	for k, n := range c.touchIDNonces {
		if now.After(n.expires) {
			delete(c.touchIDNonces, k)
		}
	}
	for k, n := range c.macNonces {
		if now.After(n.expires) {
			delete(c.macNonces, k)
		}
	}
	for k, n := range c.phoneNonces {
		if now.After(n.expires) {
			delete(c.phoneNonces, k)
		}
	}
	for k, p := range c.pairings {
		if now.After(p.expires) {
			delete(c.pairings, k)
		}
	}
	for k, s := range c.sessions {
		if now.After(s.Expires) {
			delete(c.sessions, k)
			dirty = true
		}
	}
	for k, e := range c.enrols {
		if now.After(e.expires) {
			delete(c.enrols, k)
		}
	}
	if dirty {
		_ = c.saveLocked()
		c.broadcastLocked()
	}
}

func (c *Core) broadcastLocked() {
	close(c.changed)
	c.changed = make(chan struct{})
}

func (c *Core) saveLocked() error {
	b, err := json.MarshalIndent(&c.st, "", " ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(c.dir, stateFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(c.dir, stateFile))
}

func newID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

var errGrantEnded = errors.New("the grant has ended")

func (g *Grant) live(now time.Time) bool { return !g.Released && now.Before(g.End) }

// liveLocked also requires the opened grant a child was issued under to be live.
func (c *Core) liveLocked(g *Grant) bool {
	now := c.now()
	if !g.live(now) {
		return false
	}
	if g.Mode == policy.ModeKey {
		// A key removed from the policy, deleted or replaced ends what was granted for it.
		if _, ek, err := c.readyKeyLocked(g.Key, g.Agent); err != nil || fingerprint(ek.PublicKey) != g.Fingerprint {
			return false
		}
	}
	if g.Parent != "" {
		p := c.st.Grants[g.Parent]
		return p != nil && p.live(now)
	}
	return true
}
