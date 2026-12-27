package client

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/sys/unix"

	"github.com/secondkey-sh/secondkey/internal/enclave"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// The local agent. It speaks the ssh-agent protocol on a Unix socket and signs with enclave
// keys, but only with the ones whose password it holds right now. The broker's half of a
// password arrives after a passkey approval, encrypted to a one-time key that exists only in
// this process; with the agent's own half it makes the password, which is forgotten when the
// grant ends, is given back, or is revoked.
//
// The chip enforces that the key cannot leave this machine and cannot be used without the
// secret. That the secret is forgotten on time is this program's doing, not the chip's.

const controlExt = "secondkey"

type heldKey struct {
	name   string
	grant  string
	blob   []byte
	pub    ssh.PublicKey
	secret []byte
	until  time.Duration // reading of the continuous clock at which the grant ends
	// opened: the unlock is one the approver started from their side; this is its approval's
	// mark. Locked by hand, that approval is not picked up again.
	opened string
	// only: the hosts this unlock is for, when it is for some of the key's and not all. A login
	// is then signed only if it is provably to one of them.
	only map[string]bool
	// users: the users the approval names, on every server or on each. A login as anyone
	// else is not signed.
	users *wire.KeyUsers
	// who: the process the unlock is for (see scope.go). Only it and what runs under it may
	// sign; nil is any program. The key locks when it quits.
	who *anchor
	// servers: every server the signed text names for this unlock. cloud: which cloud that text
	// is for, if any; such an unlock signs no login. signs: that text is for signing files, in
	// the namespaces its servers name; such an unlock signs no login either, and no other
	// unlock signs a file. session: the credentials the cloud gave
	// for this unlock, kept to hand out again until sessionEnds, and forgotten with the key.
	servers     []string
	cloud       string
	signs       bool
	session     *wire.CloudCredentials
	sessionEnds time.Duration
	// tokens: what Microsoft gave for this unlock of a key for an Azure tenant, by resource,
	// kept to hand out again while they have a while to go, and forgotten with the key.
	tokens map[string]*wire.CloudToken
	// apiToken: the API token a key for a DigitalOcean team keeps, opened at the first call of
	// this unlock and forgotten with it. toldAt: when the broker was last told the key is in use.
	apiToken []byte
	toldAt   time.Duration
	// calls ends when the unlock does: a call to DigitalOcean that is on its way is cut off
	// then. Made at the first call.
	calls    context.Context
	endCalls context.CancelFunc
}

type pendingUnlock struct {
	id   string
	key  string
	priv *ecdh.PrivateKey
	done chan struct{}
	err  error
	// since: when the agent asked, on the clock that runs through sleep.
	since time.Duration
	// asked: what this agent sent, and how the broker described the request when it was made.
	// An approval is checked against this, never against a later reply.
	asked Asked
	// who: the process the unlock will be for, picked when it was asked for.
	who *anchor
	// withdrawn: the person took the request back here. Set and read under the agent's lock,
	// so an approval that arrives afterwards, or is being opened at that moment, unlocks
	// nothing.
	withdrawn bool
	// touchShared: from a Touch ID approval of a key kept with passkeys, the chip's answer
	// that opens the copy the broker releases (touchid.go). Under the agent's lock.
	touchShared []byte
}

// KeyAgent is the running local agent.
type KeyAgent struct {
	c  *Client
	mu sync.Mutex
	// held: the unlocks, by grant id. A key may be unlocked several times at once, each time for
	// another program, servers and length.
	held map[string]*heldKey
	pend map[string]*pendingUnlock // by request id
	// Unlocks the approver started that the user locked by hand: not picked up again by
	// themselves. Kept by the approval's mark, not the grant's id, so that a broker which gives
	// the same approval a new id does not get it picked up again.
	declined map[string]bool
	lastOK   time.Duration // last time the broker answered
	grace    time.Duration // how long a secret may be kept with the broker out of reach; 0 = to the grant's end
	allowed  map[uint32]bool
	// Host keys this agent has pinned, by key: which host a login is for. Kept in step with pins.
	hostKeys map[string]string
	pins     *hostPins // see hostpins.go
	scanned  time.Duration
	scanning chan struct{} // closed when the look under way is done
	// gitAccounts: the account a key is on a git host, by fingerprint and server name, as the
	// host said (see learnGitAccount). Only in memory.
	gitAccounts map[string]string
	// asks: unlocks asked for because a locked git key was used, by key and app (askonuse.go).
	asks map[string]*useAsk
	// touchTest: the Touch ID test the app started, until its signature comes.
	touchTest *touchTest
	checked   int64 // the last request to check the hosts that was acted on
	// standing: for each key, the one-time key the next password should be locked to. The broker
	// is told its public half, so that an approver who starts an unlock from their side, with a
	// password only their browser can open, knows where to send it.
	standing map[string]*ecdh.PrivateKey
	// splitting: one change of halves at a time.
	splitting sync.Mutex

	// pendGen counts changes to the requests that wait, and pendCh is closed at each, for the
	// app's watch to hear of a new one at once (see watch).
	pendGen int64
	pendCh  chan struct{}
	// others: the requests of other Macs that wait, which Touch ID here may approve, as the
	// broker last listed them (macs.go). approver: the broker says a passkey allowed this
	// Mac's Touch ID keys; touchWarned: what was last logged about that, to say it once.
	others map[string]otherRequest
	// otherEph: for each of those, the ephemeral key of this Mac's copy that the last prompt
	// named: the chip answered for that one.
	otherEph map[string][]byte
	// approved: what this Mac's Touch ID approved for other Macs since the agent started,
	// newest first, for the app to show.
	approved    []AgentApproved
	links       []*link
	linksBusy   bool
	linksAt     time.Duration
	approver    bool
	touchWarned string

	// refused: approvals this agent would not unlock under, by mark, so each is reported once.
	refused map[string]bool
	// opening: approvals this agent is opening right now, by grant. unheld: key grants the
	// broker listed as live at the last sync that this agent neither held nor was opening
	// (see sync).
	opening map[string]bool
	unheld  map[string]bool
	// trust: the Mac's own list of passkeys, as last read (trustAt), and what the broker was
	// last told of it (trustSent).
	trust        *wire.TrustList
	trustAt      string
	trustSent    string
	trustSending bool
	trustWarned  bool
	trustTold    time.Duration // when the broker was last told
	// copiesFor: the box keys of the iPhones and other Macs on the list at the last sync, so
	// that one that came since gets its copies of the keys unlocked now (newCopies).
	copiesFor map[string]bool
}

// pendingMax is how long the agent waits for an answer to a request of its own. An approval
// carries no time, so without this a broker could keep a real one back and hand it over much
// later, when nobody expects the key to unlock. The signer gives up on a request far sooner
// (pending_ttl, ten minutes unless the policy says otherwise).
const pendingMax = time.Hour

// statusBrokerWait is how long a status waits for the broker's word on the keys before it
// answers with what this Mac knows itself. Under the 30 seconds the app waits for a status.
var statusBrokerWait = 15 * time.Second

func (a *KeyAgent) logf(format string, args ...any) {
	fmt.Printf("%s "+format+"\n", append([]any{time.Now().Format(time.RFC3339)}, args...)...)
}

// StartAgent launches the local agent in the background unless one is already running.
func (c *Client) StartAgent() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	logf, err := os.OpenFile(filepath.Join(c.Home, "agent.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	cmd := exec.Command(self, "agent")
	cmd.Env = append(os.Environ(), "SECONDKEY_HOME="+c.Home)
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// RunAgent serves until ctx is cancelled. It returns at once if another agent holds the lock.
func (c *Client) RunAgent(ctx context.Context) error {
	lock, err := os.OpenFile(filepath.Join(c.Home, "agent.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil
	}
	if err := enclave.Available(); err != nil {
		return err
	}
	a := &KeyAgent{c: c, held: map[string]*heldKey{}, pend: map[string]*pendingUnlock{}, declined: map[string]bool{}, lastOK: contNow(), hostKeys: map[string]string{}, standing: map[string]*ecdh.PrivateKey{}}
	if c.Cfg.OfflineGrace != "" {
		if a.grace, err = time.ParseDuration(c.Cfg.OfflineGrace); err != nil {
			return fmt.Errorf("config.toml: offline_grace: %v", err)
		}
	}
	// Who may talk to this agent. Run from a user's own home, that is the user and nobody else:
	// the socket file is closed to others. Run as a service under its own account, the socket
	// must be open to other accounts, so every connection is checked against allow_users.
	if err := a.makeLinks(); err != nil {
		return err
	}
	a.allowed = map[uint32]bool{uint32(os.Getuid()): true}
	mode := 0o177
	for _, name := range c.Cfg.AllowUsers {
		u, err := user.Lookup(name)
		if err != nil {
			return fmt.Errorf("config.toml: allow_users: %v", err)
		}
		uid, _ := strconv.Atoi(u.Uid)
		a.allowed[uint32(uid)] = true
		mode = 0o111
	}
	sock := c.AgentSocket()
	_ = os.Remove(sock)
	old := syscall.Umask(mode)
	l, err := net.Listen("unix", sock)
	syscall.Umask(old)
	if err != nil {
		return err
	}
	defer os.Remove(sock)
	a.logf("local agent ready on %s", sock)
	go func() {
		<-ctx.Done()
		l.Close()
	}()
	go a.loop(ctx)
	for _, l := range a.allLinks() {
		go a.watchOthers(ctx, l)
	}
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				a.stop()
				return nil
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go func() {
			defer conn.Close()
			uc, ok := conn.(*net.UnixConn)
			if !ok {
				return
			}
			uid, pid, err := peerCred(uc)
			var side agent.ExtendedAgent
			if err == nil {
				side = a.connFor(uid, pid, peerTokenOf(uc))
			}
			if side == nil {
				a.logf("refused a connection from user id %d", uid)
				return
			}
			_ = agent.ServeAgent(side, conn)
		}()
	}
}

// loop ends grants on time and keeps in step with the broker.
func (a *KeyAgent) loop(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	n := 0
	_, _ = a.c.BrokerKeys()
	for _, m := range a.c.LocalKeys() {
		a.publishStanding(m.Name)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		a.mu.Lock()
		now := contNow()
		var quit []string
		for _, h := range a.held {
			switch {
			case now >= h.until:
				a.forgetLocked(h, "the grant reached its end")
			case !h.who.alive():
				a.forgetLocked(h, h.who.describe()+" has quit")
				quit = append(quit, h.grant)
			}
		}
		a.mu.Unlock()
		// The broker still counts the grant as live: give it back, so the pages show the key
		// locked.
		for _, g := range quit {
			go func() { _, _ = a.c.call("DELETE", "/v1/requests/"+g, nil, nil) }()
		}
		if n++; n%5 == 0 {
			a.sync()
		}
	}
}

// sync asks the broker which grants are live. A key whose grant is gone (revoked, locked down,
// key removed from the policy) is forgotten. A key grant the approver opened is picked up.
func (a *KeyAgent) sync() {
	a.shareTrust()
	a.newCopies()
	a.syncTouchID()
	a.syncLinksSoon(false)
	if len(a.c.LocalKeys()) == 0 {
		return
	}
	st, err := a.c.Status()
	a.mu.Lock()
	if err != nil {
		if a.grace > 0 && contNow()-a.lastOK > a.grace {
			for _, h := range a.held {
				a.forgetLocked(h, "the broker has been out of reach for longer than offline_grace")
			}
		}
		a.mu.Unlock()
		return
	}
	a.lastOK = contNow()
	if st.CheckHosts > a.checked {
		a.checked = st.CheckHosts
		go a.checkHosts(st.CheckHosts)
	}
	live := map[string]bool{}
	for _, g := range st.Grants {
		live[g.ID] = true
	}
	for _, h := range a.held {
		if !live[h.grant] {
			a.forgetLocked(h, "the broker no longer lists the grant (revoked or ended)")
		}
	}
	// A key grant the broker counts as live and this agent does not hold. The password went
	// with the process that held it: the agent was restarted, by an upgrade or by hand, or it
	// crashed. Nothing here can use the grant any more, so it is given back, and the pages
	// stop showing the key unlocked. Only at the second sync in a row that finds it so: an
	// approval that arrived a moment ago is not held yet either.
	var stale []wire.GrantView
	unheld := map[string]bool{}
	for _, g := range st.Grants {
		if g.Mode != "key" || g.Open || (g.Agent != "" && g.Agent != a.c.Cfg.Agent) || a.held[g.ID] != nil || a.opening[g.ID] {
			continue
		}
		if p := a.pend[g.ID]; p != nil {
			select {
			case <-p.done:
			default:
				continue // still being answered
			}
		}
		unheld[g.ID] = true
		if a.unheld[g.ID] {
			stale = append(stale, g)
		}
	}
	a.unheld = unheld
	for _, g := range stale {
		a.logf("gave back the grant %s for key %s: the broker counts it as live and this agent does not hold it (it was unlocked before the agent last started)", g.ID, g.Key)
		go func() { _, _ = a.c.call("DELETE", "/v1/requests/"+g.ID, nil, nil) }()
	}
	var pick []wire.GrantView
	for _, g := range st.Grants {
		if !g.Open || g.Mode != "key" || a.heldOpenedLocked(&g) || a.pendingForLocked(g.Key) {
			continue
		}
		if mark := approvalMark(g.Proof, g.ID); a.declined[mark] || a.refused[mark] {
			continue
		}
		if _, err := os.Stat(a.c.keyPath(g.Key, "blob")); err == nil {
			pick = append(pick, g)
		}
	}
	a.mu.Unlock()
	for _, g := range pick {
		// Check the approval before asking for anything, so that no password is released for
		// one this Mac does not accept.
		if ok, err := a.checkOpened(&g); err != nil {
			a.sawRefused(approvalMark(g.Proof, g.ID))
			_ = a.refuse(g.Key, g.ID, err)
			continue
		} else if !ok {
			continue
		}
		// Started from the phone, with no program asking: any program, as the approver saw.
		if _, _, err := a.begin(g.Key, "", "", nil, nil, nil); err != nil {
			a.logf("could not pick up the opened grant %s for key %s: %v", g.ID, g.Key, err)
		} else {
			a.logf("picked up the grant %s opened by %s for key %s", g.ID, g.Approver, g.Key)
		}
	}
}

// publishStanding makes a fresh one-time key for a key's next password and tells the broker
// its public half. The private half stays in this process.
func (a *KeyAgent) publishStanding(key string) {
	priv, err := sealbox.NewKey()
	if err != nil {
		return
	}
	a.mu.Lock()
	a.standing[key] = priv
	a.mu.Unlock()
	body := map[string]string{"recipient": base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())}
	if _, err := a.c.call("POST", "/v1/keys/"+key+"/recipient", body, nil); err != nil {
		var api *APIError
		if !errors.As(err, &api) {
			a.logf("could not tell the broker where to send the password of key %s: %v", key, err)
		}
	}
}

// heldOpenedLocked says whether an unlock the approver opened is in use already: picked up
// before, or needless because the key is unlocked for any program.
func (a *KeyAgent) heldOpenedLocked(g *wire.GrantView) bool {
	mark := approvalMark(g.Proof, g.ID)
	for _, h := range a.held {
		if h.name == g.Key && (h.who == nil || h.opened == mark) {
			return true
		}
	}
	return false
}

func (a *KeyAgent) pendingForLocked(key string) bool {
	for _, p := range a.pend {
		select {
		case <-p.done:
		default:
			if p.key == key && !p.withdrawn {
				return true
			}
		}
	}
	return false
}

func (a *KeyAgent) forgetLocked(h *heldKey, why string) {
	h.session, h.tokens = nil, nil
	clear(h.apiToken)
	h.apiToken = nil
	if h.endCalls != nil {
		h.endCalls()
	}
	clear(h.secret)
	_ = unix.Munlock(h.secret)
	delete(a.held, h.grant)
	a.logf("forgot the unlock secret of key %s (grant %s): %s", h.name, h.grant, why)
}

// stop forgets every key as the agent stops, and gives the grants back so the pages show the
// keys locked at once. It waits a few seconds for the broker at most: on an upgrade the broker
// stops at the same moment, and then the agent that starts next gives them back (see sync).
func (a *KeyAgent) stop() {
	a.mu.Lock()
	var grants []string
	for _, h := range a.held {
		grants = append(grants, h.grant)
		a.forgetLocked(h, "the agent is stopping")
	}
	a.mu.Unlock()
	if len(grants) == 0 {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		for _, g := range grants {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = a.c.call("DELETE", "/v1/requests/"+g, nil, nil)
			}()
		}
		wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
}

// begin asks the broker to unlock a key. If the answer comes at once (a grant the approver
// opened) the key is unlocked on return; otherwise the request waits under the returned id.
//
// who is the process the unlock is to be for (nil: any program), and from is the asker's
// ancestry: a key already unlocked counts as unlocked for it only if it may use the key.
func (a *KeyAgent) begin(key, duration, reason string, hosts []string, who *anchor, from []proc) (id string, unlocked bool, err error) {
	blob, err := os.ReadFile(a.c.keyPath(key, "blob"))
	if err != nil {
		return "", false, fmt.Errorf("no enclave key %q on this machine", key)
	}
	// Before it is sent and remembered: the approval signs the reason, the signer takes none
	// with hidden characters, and an emoji's joiner is no reason to refuse a request.
	reason = wire.PlainText(reason)
	var want time.Duration
	if duration != "" {
		if want, err = time.ParseDuration(duration); err != nil || want < time.Second {
			return "", false, fmt.Errorf("%q is not a length of time; write it like 30m or 2h", duration)
		}
	}
	// An unlock already made for this program, or for one it runs under, and for these servers,
	// does. One for another program does not: this one gets its own.
	a.mu.Lock()
	for _, h := range a.held {
		if h.name == key && contNow() < h.until && h.serves(who, from, hosts) {
			a.mu.Unlock()
			return h.grant, true, nil
		}
	}
	a.mu.Unlock()
	// The one-time key the secret will be encrypted to. It never leaves this process. It is the
	// one the broker was told about, so an unlock the approver already started fits; a new one
	// is announced for next time.
	a.mu.Lock()
	priv := a.standing[key]
	delete(a.standing, key)
	a.mu.Unlock()
	if priv == nil {
		if priv, err = sealbox.NewKey(); err != nil {
			return "", false, err
		}
	}
	defer func() { go a.publishStanding(key) }()
	scope, program := ScopeAny, ""
	if who != nil {
		scope, program = who.scope, who.label
	}
	var v wire.RequestView
	if _, err := a.c.call("POST", "/v1/requests", wire.RequestCreate{
		Mode: "key", Key: key, Duration: duration, Reason: reason, Hosts: hosts,
		Recipient: base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
		Scope:     scope, Program: program,
	}, &v); err != nil {
		return "", false, err
	}
	if err := checkRequestView(&v); err != nil {
		return "", false, err
	}
	// A broker from before scopes leaves them out: then the approver was not shown them and the
	// hash does not cover them, but this agent still keeps to the scope it asked for. A broker
	// that changed them is not believed.
	if v.Scope != "" && (v.Scope != scope || v.Program != program) {
		_, _ = a.c.call("DELETE", "/v1/requests/"+v.ID, nil, nil)
		return "", false, fmt.Errorf("%w: the broker recorded request %s as for other programs than this agent asked", ErrBadReply, v.ID)
	}
	// What the broker says the request is, now. An approval signs this description, and the
	// broker may change the request's servers afterwards, so it is kept from here.
	granted, _ := time.ParseDuration(v.Duration)
	p := &pendingUnlock{id: v.ID, key: key, priv: priv, done: make(chan struct{}), since: contNow(), asked: Asked{
		Agent: a.c.Cfg.Agent, Key: key, Recipient: priv.PublicKey().Bytes(),
		Request: v.ID, Reason: reason, Hosts: hosts, Duration: want,
		Servers: v.Hosts, User: v.User, Granted: granted, Created: v.Created,
		Scope: v.Scope, Program: v.Program,
	}, who: who}
	if v.Repeated {
		// The broker answered with a request that was already waiting. Its password will be
		// locked to that request's one-time key, and its approval will be for what that request
		// said. Both are this agent's only if it made that request, still waits for it, and
		// asked the same then as now.
		a.mu.Lock()
		old := a.pend[v.ID]
		a.mu.Unlock()
		if old != nil {
			select {
			case <-old.done:
				old = nil
			default:
			}
		}
		if old != nil && old.asked.Reason == reason && old.asked.Duration == want && slices.Equal(old.asked.Hosts, hosts) && old.who.same(who) {
			return v.ID, false, nil
		}
		if old != nil {
			return "", false, fmt.Errorf("request %s for key %s is already waiting, with another reason, time, servers or program. To replace it, run: secondkey lock %s  and ask again", v.ID, key, key)
		}
		_, _ = a.c.call("DELETE", "/v1/requests/"+v.ID, nil, nil)
		return "", false, fmt.Errorf("the broker answered with an older request (%s) that this agent no longer waits for, so an approval of it could not be checked here. It was cancelled; ask again", v.ID)
	}
	if v.Status != "pending" {
		p.err = a.accept(&v, p, blob)
		close(p.done)
		return v.ID, p.err == nil, p.err
	}
	a.mu.Lock()
	a.pend[v.ID] = p
	a.pendChangedLocked()
	a.mu.Unlock()
	go func() {
		defer func() {
			close(p.done)
			a.mu.Lock()
			a.pendChangedLocked()
			a.mu.Unlock()
		}()
		for {
			a.mu.Lock()
			gone := p.withdrawn
			a.mu.Unlock()
			if gone {
				p.err = fmt.Errorf("%w: request %s for key %s was withdrawn on this Mac", ErrDenied, p.id, p.key)
				return
			}
			if contNow()-p.since > pendingMax {
				_, _ = a.c.call("DELETE", "/v1/requests/"+p.id, nil, nil)
				p.err = fmt.Errorf("request %s for key %s got no answer within %s, so this agent gave up on it. Ask again", p.id, p.key, pendingMax)
				a.logf("%v", p.err)
				return
			}
			var v wire.RequestView
			if _, err := a.c.call("GET", "/v1/requests/"+p.id+"?wait=30", nil, &v); err != nil {
				var api *APIError
				if errors.As(err, &api) {
					p.err = err
					return
				}
				time.Sleep(2 * time.Second) // the broker is out of reach; the request may still be answered
				continue
			}
			if err := checkRequestView(&v); err != nil {
				p.err = err
				a.logf("request %s for key %s: %v", p.id, p.key, err)
				return
			}
			if v.ID != p.id {
				p.err = fmt.Errorf("%w: asked about request %s and was told about %s", ErrBadReply, p.id, v.ID)
				a.logf("%v", p.err)
				return
			}
			if v.Status != "pending" {
				p.err = a.accept(&v, p, blob)
				if p.err != nil {
					a.logf("request %s for key %s: %v", p.id, p.key, p.err)
				}
				return
			}
		}
	}()
	return v.ID, false, nil
}

// accept checks the approval, opens the released secret and starts holding the key.
func (a *KeyAgent) accept(v *wire.RequestView, p *pendingUnlock, blob []byte) error {
	if v.Status != "approved" || v.Grant == nil {
		return fmt.Errorf("%w: %s", ErrDenied, v.Status)
	}
	if v.Grant.Proof == nil && v.Grant.Sealed == "" && v.Grant.Left == 0 {
		// Nothing to check and nothing to refuse: it ended while this Mac was away, and the
		// signer gives a half only for an unlock that is live.
		return fmt.Errorf("%w: the unlock was approved and ended before this Mac fetched it; ask again", ErrDenied)
	}
	// Until this returns the grant is live at the broker and not yet held here; sync must not
	// take that for a grant left over from before.
	a.mu.Lock()
	if a.opening == nil {
		a.opening = map[string]bool{}
	}
	a.opening[v.ID] = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.opening, v.ID)
		a.mu.Unlock()
	}()
	pub, err := a.ownPub(p.key)
	if err != nil {
		return err
	}
	// First the passkey's signature, checked here against this Mac's own list and against what
	// this agent asked for. Until it holds, nothing the broker sent is opened or believed.
	asked := p.asked
	asked.Fingerprint = ssh.FingerprintSHA256(pub)
	ok, err := CheckApproval(a.trusted(), v.Grant.Proof, time.Now(), &asked)
	if err != nil {
		return a.refuse(p.key, v.ID, err)
	}
	box, err := base64.StdEncoding.DecodeString(v.Grant.Sealed)
	if err != nil || len(box) == 0 {
		a.reportRefused(p.key, v.ID, wire.RefusedPassword)
		return errors.New("the broker approved the request but sent no unlock secret")
	}
	got, err := sealbox.Open(p.priv, wire.UnlockInfo(p.priv.PublicKey().Bytes(), p.key), box)
	if err != nil && ok.Mac != nil {
		// A key kept with passkeys, approved on another Mac: the copy this agent locked to
		// that Mac's Touch ID, opened with what its chip answered.
		got, err = a.openMacCopy(p, ok.Mac.BoxKey, v.Grant, box)
	}
	if err != nil && ok.Phone != nil {
		// The same, approved with Face ID on a phone: the copy locked to the phone's box key.
		got, err = a.openMacCopy(p, ok.Phone.BoxKey, v.Grant, box)
	}
	if err != nil && ok.Approver == TouchIDApprover {
		// A key kept with passkeys: the copy this agent locked to the Mac's Touch ID, opened
		// with what the chip answered under the touch.
		a.mu.Lock()
		shared := p.touchShared
		p.touchShared = nil
		a.mu.Unlock()
		if list := a.trusted(); len(shared) > 0 && list != nil && list.Local != nil {
			got, err = sealbox.OpenP256Shared(shared, list.Local.BoxKey, wire.TouchIDHalfInfo(a.c.Cfg.Agent, p.key), box)
		}
		clear(shared)
	}
	if err != nil {
		a.reportRefused(p.key, v.ID, wire.RefusedRecipient)
		return fmt.Errorf("the unlock secret was not made for this request: %v", err)
	}
	defer clear(got)
	// With this machine's half, make the password, and prove it opens this key before saying
	// it is unlocked. The chip has no lockout, so trying the candidates costs nothing.
	halves := a.c.readHalves(p.key)
	secret, which, err := whole(got, halves, func(candidate []byte) bool {
		probe := make([]byte, 32)
		rand.Read(probe)
		sig, err := enclave.Sign(blob, candidate, probe)
		return err == nil && pub.Verify(probe, sig) == nil
	})
	for _, h := range halves {
		clear(h)
	}
	if err != nil {
		a.reportRefused(p.key, v.ID, wire.RefusedPassword)
		return err
	}
	if err := pinSecret(secret); err != nil {
		a.logf("key %s stays locked (grant %s): %v", p.key, v.ID, err)
		a.reportRefused(p.key, v.ID, wire.RefusedMemory)
		return err
	}
	if err := a.c.settleHalves(p.key, which); err != nil {
		a.logf("key %s: could not tidy its half on disk: %v", p.key, err)
	}
	// It opened on an approval checked here: from now on it counts as in use, whatever the
	// broker says (destroy.go).
	a.c.keyInUse(p.key)
	// How long, for which servers and for which users come from the signed text. The broker
	// can only make the time shorter.
	left := unlockLeft(time.Duration(v.Grant.Left)*time.Second, ok.For)
	h := &heldKey{
		name: p.key, grant: v.ID, blob: blob, pub: pub, secret: secret,
		until: contNow() + left, users: ok.Users, who: p.who, servers: ok.Servers,
	}
	if !ok.Users.PerServer() {
		h.cloud = wire.CloudOf(ok.Users.All, ok.Servers)
		h.signs = wire.SignOf(ok.Users.All, ok.Servers)
	}
	if ok.Opened {
		h.opened = ok.Mark
	}
	limit := ""
	if ok.Only != nil {
		h.only = map[string]bool{}
		for _, host := range ok.Only {
			h.only[host] = true
		}
		limit = ", only for " + strings.Join(ok.Only, ", ")
	}
	// With the key unlocked, read what the hosts' logs say about logins since last time, and
	// pick new halves, so a broker half that leaked before this unlock is worth nothing.
	if h.cloud == "" && !h.signs {
		defer func() { go a.readLogs(h) }()
	}
	defer func() { go a.resplit(h) }()
	a.mu.Lock()
	defer a.mu.Unlock()
	if p.withdrawn {
		clear(secret)
		_ = unix.Munlock(secret)
		a.logf("key %s stays locked: request %s was withdrawn on this Mac before its approval was opened", p.key, v.ID)
		return fmt.Errorf("%w: request %s for key %s was withdrawn on this Mac", ErrDenied, v.ID, p.key)
	}
	a.held[v.ID] = h
	a.logf("key %s is unlocked for %s (grant %s, approved by %s with passkey %s, to log in as %s, for %s)%s",
		p.key, left, v.ID, ok.Approver, ok.Code, ok.Users.Words(), p.who.describe(), limit)
	return nil
}

// unlockLeft is how long an unlock lasts here: what the signed text says, or less if the broker
// says less, and seven days at most whatever was signed, for one program or for any. Whether a
// key may stay unlocked that long is the policy's to say, which this Mac does not hold: the
// time it goes by is the one a passkey signed.
func unlockLeft(broker, signed time.Duration) time.Duration {
	return min(broker, signed, wire.UntilLockedLongest)
}

// checkOpened looks at an unlock the approver started, before the agent asks for anything under
// it. ok is false with no error when there is nothing to decide yet.
func (a *KeyAgent) checkOpened(g *wire.GrantView) (ok bool, err error) {
	pub, err := a.ownPub(g.Key)
	if err != nil {
		return false, nil
	}
	a.mu.Lock()
	next := a.standing[g.Key]
	a.mu.Unlock()
	if next == nil {
		return false, nil // the one-time key for this key's next password is being made
	}
	_, err = CheckApproval(a.trusted(), g.Proof, time.Now(), &Asked{
		Agent: a.c.Cfg.Agent, Key: g.Key, Fingerprint: ssh.FingerprintSHA256(pub), Recipient: next.PublicKey().Bytes(),
	})
	return err == nil, err
}

// newCopies gives the keys that are unlocked now their copies for an iPhone or another Mac
// that came onto the list since the last look. The agent holds their passwords, so it picks
// new halves as at an unlock, and nobody has to approve anything for it. A key that is locked
// gets the copy at its next unlock.
func (a *KeyAgent) newCopies() {
	list := a.trusted()
	now := map[string]bool{}
	for _, m := range usableMacs(list) {
		now[string(m.BoxKey)] = true
	}
	for _, p := range usablePhones(list) {
		now[string(p.BoxKey)] = true
	}
	a.mu.Lock()
	had := a.copiesFor
	a.copiesFor = now
	var held []*heldKey
	if had != nil {
		for k := range now {
			if had[k] {
				continue
			}
			// One unlock of each key: they share its password.
			for _, h := range a.held {
				if !slices.ContainsFunc(held, func(o *heldKey) bool { return o.name == h.name }) {
					held = append(held, h)
				}
			}
			break
		}
	}
	a.mu.Unlock()
	for _, h := range held {
		go a.resplit(h)
	}
}

// resplit picks new halves for a key while it is unlocked. A failure leaves the old halves,
// which still work; the next unlock tries again.
func (a *KeyAgent) resplit(h *heldKey) {
	a.splitting.Lock()
	defer a.splitting.Unlock()
	a.mu.Lock()
	if a.held[h.grant] != h {
		a.mu.Unlock()
		return
	}
	password := append([]byte(nil), h.secret...)
	a.mu.Unlock()
	defer clear(password)
	var touch *wire.TrustedLocal
	list := a.trusted()
	if list != nil {
		touch = list.Local
	}
	if err := a.c.Resplit(h.name, h.grant, password, touch, usableMacs(list), usablePhones(list)); err != nil {
		a.logf("key %s: kept its halves as they were: %v", h.name, err)
		return
	}
	a.logf("key %s: picked new halves of its password; the broker holds one, this machine the other", h.name)
}

// ---- the ssh-agent side ----

// agentConn is one connection to the socket. ssh tells the agent which host the connection is
// for before it asks for a signature; that is kept per connection.
type agentConn struct {
	a    *KeyAgent
	host string
	// What ssh said this connection is for, once the agent has checked it: the host's key and
	// the session that host signed. A login can only be for that session.
	hostKey []byte
	session []byte
	// peer: the process that connected, and when it started. 0 when it could not be read.
	peer      int
	peerStart int64
	// token: the kernel's name for the program that connected, which a process loses when it
	// becomes another program. Its process id and start time it keeps (appid_darwin.go).
	token peerToken
	// root: the kernel says the caller is root (destroy.go).
	root bool
}

// peerToken is the kernel's audit token of the process that connected: eight numbers, of which
// one is the process id and one counts the programs that process has been. All zero where the
// system has none, or it could not be read.
type peerToken [8]uint32

// chain is the caller's ancestry, or nil if the process that connected is gone.
func (ac *agentConn) chain() []proc {
	if ac.peer == 0 {
		return nil
	}
	c := ancestry(ac.peer)
	if len(c) == 0 || c[0].start != ac.peerStart {
		return nil
	}
	return c
}

var errNotSupported = errors.New("secondkey: this agent only signs with unlocked enclave keys")

func (ac *agentConn) List() ([]*agent.Key, error) {
	from := ac.chain()
	ac.a.mu.Lock()
	defer ac.a.mu.Unlock()
	var out []*agent.Key
	listed := map[string]bool{}
	for _, h := range ac.a.held {
		// Neither a key for a cloud account nor one that signs files is offered to ssh, which
		// would try each on every server.
		if listed[h.name] || h.cloud != "" || h.signs {
			continue
		}
		listed[h.name] = true
		comment := ""
		var others []string
		for _, o := range ac.a.held {
			if o.name != h.name {
				continue
			}
			if o.who.covers(from) {
				comment = "secondkey-key-" + h.name
				break
			}
			others = append(others, o.who.describe())
		}
		if comment == "" {
			// ssh prints the comment when the agent will not sign.
			sort.Strings(others)
			comment = fmt.Sprintf("key %s is unlocked only for %s, not for this program; run: secondkey unlock %s", h.name, strings.Join(others, ", "), h.name)
		}
		out = append(out, &agent.Key{Format: h.pub.Type(), Blob: h.pub.Marshal(), Comment: comment})
	}
	// Locked keys are listed too, so that ssh asks this agent to sign and prints its refusal with
	// the comment, which says what to do. Unlisted, ssh tries the .pub file as a private key and
	// says only "invalid format".
	for _, m := range ac.a.c.LocalKeys() {
		if listed[m.Name] || m.PublicKey == "" || m.NoServers() {
			continue
		}
		if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(m.PublicKey)); err == nil {
			comment := fmt.Sprintf("key %s is locked; run: secondkey unlock %s", m.Name, m.Name)
			if wire.GitUsers(m.Users) {
				// askonuse.go: a git key asks for itself when ssh uses it.
				comment = fmt.Sprintf("key %s is locked; using it asks you to approve an unlock", m.Name)
			}
			out = append(out, &agent.Key{Format: pub.Type(), Blob: pub.Marshal(), Comment: comment})
		}
	}
	return out, nil
}

func (ac *agentConn) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return ac.SignWithFlags(key, data, 0)
}

func (ac *agentConn) SignWithFlags(key ssh.PublicKey, data []byte, _ agent.SignatureFlags) (*ssh.Signature, error) {
	return ac.sign(key, data, true)
}

// sign signs a login. mayAsk: a locked key for git hosts may be asked for first (askonuse.go).
func (ac *agentConn) sign(key ssh.PublicKey, data []byte, mayAsk bool) (*ssh.Signature, error) {
	a := ac.a
	from := ac.chain()
	a.mu.Lock()
	var live, mine []*heldKey
	for _, k := range a.held {
		if bytes.Equal(k.pub.Marshal(), key.Marshal()) && contNow() < k.until {
			live = append(live, k)
			// Only the programs an unlock is for. Another program of the same account reaches
			// this socket as easily, and must not ride on an approval it did not ask for.
			if k.who.covers(from) {
				mine = append(mine, k)
			}
		}
	}
	if len(mine) == 0 && mayAsk {
		// Locked for this program. A key for git hosts is asked for here, as 1Password asks:
		// the approval still decides, and the signature waits for it.
		a.mu.Unlock()
		if m := a.askable(key, data); m != nil {
			if err := a.askOnUse(m, from); err != nil {
				return nil, err
			}
			return ac.sign(key, data, false)
		}
		a.mu.Lock()
	}
	if len(live) == 0 {
		a.mu.Unlock()
		return nil, errors.New("secondkey: this key is locked; ask for it to be unlocked first")
	}
	if len(mine) == 0 {
		name := live[0].name
		var who []string
		for _, k := range live {
			who = append(who, k.who.describe())
		}
		sort.Strings(who)
		a.mu.Unlock()
		a.logf("refused to sign with key %s: the login comes from a program outside %s", name, strings.Join(who, ", "))
		return nil, fmt.Errorf("secondkey: key %s is unlocked only for %s", name, strings.Join(who, ", "))
	}
	// Of this program's unlocks, the first that allows this login. Each is checked whole: its
	// users, and its servers.
	var h *heldKey
	why := ""
	for _, k := range mine {
		w := ac.refusal(k, data)
		if w == "" {
			h = k
			break
		}
		if why == "" {
			why = w
		}
	}
	if h == nil {
		name := mine[0].name
		a.mu.Unlock()
		a.logf("refused to sign with key %s: %s", name, why)
		return nil, errors.New("secondkey: " + why)
	}
	// Sign under the lock: the secret must not be forgotten halfway, and must not be used after.
	sig, err := enclave.Sign(h.blob, h.secret, data)
	name, grant := h.name, h.grant
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	report := wire.KeySigned{Grant: grant, Host: ac.host, User: loginUser(data)}
	if ns, ok := wire.FileSignature(data); ok {
		// A file signed: the broker's log has it under the namespace, as it has a login under
		// its server. Which file is not something the agent is told; it sees only a hash.
		report = wire.KeySigned{Grant: grant, Host: wire.SignServer(ns), User: wire.SignUser}
		a.logf("signed a file as %s with key %s (grant %s)", ns, name, grant)
	} else {
		a.logf("signed a login with key %s (grant %s) host=%q user=%q", name, grant, report.Host, report.User)
	}
	go func() { _, _ = a.c.call("POST", "/v1/keys/"+name+"/signed", report, nil) }()
	return sig, nil
}

// refusal says why one unlock does not allow signing data on this connection, or "".
func (ac *agentConn) refusal(h *heldKey, data []byte) string {
	if h.signs {
		// What the approver was shown is "sign files as <namespace>". The namespace is inside
		// what the chip signs, so it is read from there and not from what the program says.
		ns, ok := wire.FileSignature(data)
		if !ok {
			return "key " + h.name + " signs files (ssh-keygen -Y sign, or secondkey sign file), and signs no login"
		}
		server := wire.SignServer(ns)
		if !slices.Contains(h.servers, server) || (h.only != nil && !h.only[server]) {
			return "the unlock of key " + h.name + " is not for signing files as " + ns
		}
		return ""
	}
	if h.cloud != "" {
		// What the approver was shown is a cloud account, not a login to a server.
		return "key " + h.name + " is for a cloud account and signs no login"
	}
	// Only a login, and only as a user the approval names. Without this the key would sign as
	// any user its servers accept it for, whatever the approver was shown.
	perServer := h.users.PerServer()
	if !perServer {
		if _, err := loginFor(h.users, "", data); err != nil {
			return err.Error()
		}
		if h.only == nil {
			return ""
		}
	} else if loginUser(data) == "" {
		_, err := loginFor(h.users, "", data)
		return err.Error()
	}
	// An unlock for some servers only, or for users that differ by server. ssh must have said
	// which server this login is for, with that server's own signature on the session, and the
	// login must be for that session. Then nothing can turn a login to one server into a login
	// to another, where it would be for another user.
	switch {
	case ac.session == nil:
		return "ssh did not say which server the login is for (this needs OpenSSH 8.9 or later)"
	case !bytes.Equal(loginSession(data), ac.session):
		return "the login is not for the session ssh named"
	case ac.host == "":
		return "the server's host key is not one of this key's servers"
	case h.only != nil && !h.only[ac.host]:
		return ac.host + " is not one of the servers this unlock is for"
	}
	if perServer {
		if _, err := loginFor(h.users, ac.host, data); err != nil {
			return err.Error()
		}
	}
	return ""
}

// loginSession reads the session id out of the SSH authentication request being signed.
func loginSession(data []byte) []byte {
	var m struct {
		Session []byte
		Rest    []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(data, &m) != nil {
		return nil
	}
	return m.Session
}

// loginUser reads the user name out of the SSH authentication request being signed.
func loginUser(data []byte) string {
	var m struct {
		Session []byte
		Type    byte
		User    string
		Rest    []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(data, &m) != nil || m.Type != 50 {
		return ""
	}
	return m.User
}

// hostFor names the host a host key belongs to. The agent does not take anyone's word for it:
// it connects to the hosts its keys are installed on and writes down the host keys they present
// the first time (see hostpins.go). After that only a written-down key names a host, so a new
// address from the broker cannot move a name to another server.
// A key it does not know sends it to look again, at most once a minute.
func (a *KeyAgent) hostFor(hostKey []byte) string {
	id := string(hostKey)
	a.mu.Lock()
	a.pinsLocked()
	if name, ok := a.hostKeys[id]; ok {
		a.mu.Unlock()
		return name
	}
	// A look already under way (the agent reads the hosts' logs right after an unlock, while
	// ssh may be connecting) answers this one too: wait for it rather than say "unknown".
	if wait := a.scanning; wait != nil {
		a.mu.Unlock()
		<-wait
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.hostKeys[id]
	}
	if a.scanned != 0 && contNow()-a.scanned < time.Minute {
		a.mu.Unlock()
		return ""
	}
	a.scanned = contNow()
	done := make(chan struct{})
	a.scanning = done
	a.mu.Unlock()
	seen := a.scanHosts()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pinRoundLocked(seen)
	a.scanning = nil
	close(done)
	return a.hostKeys[id]
}

// scanHosts asks every host of every key held here for its host keys, without logging in. It
// returns what each name's address showed. That is not yet who the host is: the pins decide.
func (a *KeyAgent) scanHosts() map[string][]string {
	type result struct {
		key, host string
		// unpublished: a git host whose host keys are published showed one that is not.
		unpublished bool
	}
	ch := make(chan result, 64)
	var wg sync.WaitGroup
	seen := map[string]bool{}
	for _, m := range a.c.LocalKeys() {
		if m.NoServers() {
			continue // an account at a cloud, or a namespace, has no host key to learn
		}
		for _, h := range m.Hosts {
			if seen[h.Name] {
				continue
			}
			seen[h.Name] = true
			for _, algos := range [][]string{{ssh.KeyAlgoED25519}, {ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521}, {ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}} {
				wg.Add(1)
				go func(h wire.HostAddr, algos []string) {
					defer wg.Done()
					cfg := &ssh.ClientConfig{
						User: "secondkey-hostkey-check", Timeout: 4 * time.Second, HostKeyAlgorithms: algos,
						// Called only after the host proved it holds the key, by its signature on
						// the key exchange.
						HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
							// GitHub and GitLab publish their host keys: only those count, even
							// the first time, so nobody on the way can become github.com here.
							site := wire.GitSiteAt(h.Address, h.Port)
							ch <- result{string(key.Marshal()), h.Name, site != nil && !site.Publishes(key.Marshal())}
							return errors.New("host key noted")
						},
					}
					if conn, err := ssh.Dial("tcp", net.JoinHostPort(h.Address, strconv.Itoa(h.Port)), cfg); err == nil {
						conn.Close()
					}
				}(h, algos)
			}
		}
	}
	go func() { wg.Wait(); close(ch) }()
	out := map[string][]string{}
	for r := range ch {
		if r.unpublished {
			a.logOnce(fmt.Sprintf("the address given for %s showed a host key that %s does not publish (%s); it does not count for %s. Someone on the network may be in the way",
				r.host, gitSiteOf(a.c.LocalKeys(), r.host), keyPrint(r.key), r.host))
			continue
		}
		out[r.host] = append(out[r.host], r.key)
	}
	return out
}

// gitSiteOf names the git site a server of these keys is, for a message.
func gitSiteOf(keys []*KeyMeta, server string) string {
	for _, m := range keys {
		for _, h := range m.Hosts {
			if h.Name == server {
				return wire.GitSiteName(h.Address, h.Port)
			}
		}
	}
	return server
}

func (ac *agentConn) Extension(kind string, contents []byte) ([]byte, error) {
	switch kind {
	case "session-bind@openssh.com":
		var m struct {
			HostKey    []byte
			Session    []byte
			Signature  []byte
			Forwarding bool
		}
		if ssh.Unmarshal(contents, &m) != nil || m.Forwarding {
			return nil, nil
		}
		// The host signed the session id during key exchange. Checking that here means the
		// claim "this connection is to that host" does not rest on ssh's word alone.
		hk, err := ssh.ParsePublicKey(m.HostKey)
		sig := new(ssh.Signature)
		if err != nil || ssh.Unmarshal(m.Signature, sig) != nil || hk.Verify(m.Session, sig) != nil {
			return nil, nil
		}
		ac.hostKey, ac.session = m.HostKey, m.Session
		ac.host = ac.a.hostFor(m.HostKey)
		return nil, nil
	case controlExt:
		var in AgentRequest
		out := AgentReply{}
		if err := json.Unmarshal(contents, &in); err != nil {
			out.Error = "bad request"
		} else {
			out = ac.a.control(&in, ac)
		}
		return json.Marshal(&out)
	}
	return nil, agent.ErrExtensionUnsupported
}

func (ac *agentConn) Add(agent.AddedKey) error       { return errNotSupported }
func (ac *agentConn) Remove(ssh.PublicKey) error     { return errNotSupported }
func (ac *agentConn) RemoveAll() error               { return errNotSupported }
func (ac *agentConn) Lock([]byte) error              { return errNotSupported }
func (ac *agentConn) Unlock([]byte) error            { return errNotSupported }
func (ac *agentConn) Signers() ([]ssh.Signer, error) { return nil, errNotSupported }

// ---- control: what the secondkey commands ask of the running agent ----

type AgentRequest struct {
	Op string `json:"op"` // unlock, wait, lock, lock.all, status, info, key.create, key.rotate, key.delete, name.set, activity
	// Key: the key an op is about. activity: only that key's stories; empty for all.
	Key string `json:"key,omitempty"`
	// Name: name.set, what to call this Mac on the person's other Macs and in its app; empty
	// takes the name away.
	Name string `json:"name,omitempty"`
	ID   string `json:"id,omitempty"`
	// Duration: unlock, the time asked for. touchid.prompt: a shorter time to approve for, one
	// of the prompt's Times; none is the time asked.
	Duration string `json:"duration,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Wait     int    `json:"wait,omitempty"` // seconds
	// unlock: ask for only these of the key's hosts.
	Hosts []string `json:"hosts,omitempty"`
	// unlock: which programs may use the key: session (the default), app or any. See scope.go.
	Scope string `json:"scope,omitempty"`
	// touchid.offer: the app's new Touch ID keys, their public halves and the chip's wrapped
	// keys. touchid.approve: Touch ID's signature over the prompt's intent and nonce, and for a
	// key kept with passkeys the chip's shared secret with the prompt's ephemeral key.
	PublicKey []byte `json:"public_key,omitempty"`
	Blob      []byte `json:"blob,omitempty"`
	BoxKey    []byte `json:"box_key,omitempty"`
	BoxBlob   []byte `json:"box_blob,omitempty"`
	Intent    string `json:"intent,omitempty"`
	Nonce     []byte `json:"nonce,omitempty"`
	Signature []byte `json:"signature,omitempty"`
	Shared    []byte `json:"shared,omitempty"`
	// presence: the person is at this Mac, as the app sees it.
	Here bool `json:"here,omitempty"`
	// watch: the change last seen; the answer comes when there is a later one.
	Since int64 `json:"since,omitempty"`
	// notify.test: phone, backup, or empty for both.
	Channel string `json:"channel,omitempty"`
	// cloud.add: the access key to keep under Key, and how to use it. Secret travels on this
	// socket only, from the command that read it on its standard input.
	AccessKey string `json:"access_key,omitempty"`
	Secret    []byte `json:"secret,omitempty"`
	Region    string `json:"region,omitempty"`
	Role      string `json:"role,omitempty"`
	// azure.signin: the port on this Mac the browser comes back to, and the tenant to sign in
	// to, if one is named. azure.code: the sign-in it belongs to (State) and the code the browser
	// came back with. cloud.add, for a key for an Azure tenant: the sign-in to keep (State).
	// cloud.token: what the token is for.
	Port     int    `json:"port,omitempty"`
	Tenant   string `json:"tenant,omitempty"`
	State    string `json:"state,omitempty"`
	Code     string `json:"code,omitempty"`
	Resource string `json:"resource,omitempty"`
	// cloud.who: which cloud Secret is for; empty is AWS. cloud.call: the call to make to
	// DigitalOcean's API with the token Key keeps.
	Cloud string          `json:"cloud,omitempty"`
	Call  *wire.CloudCall `json:"call,omitempty"`
}

type AgentKey struct {
	KeyMeta
	// State at the broker: missing (declared, not made on this Mac), unconfirmed, ready, or
	// mismatch (this Mac has a key the broker does not have under this name). Empty if the
	// broker could not be asked.
	Status string `json:"status,omitempty"`
	MaxTTL string `json:"max_ttl,omitempty"`
	// DefaultTTL: how long an unlock lasts when nobody asks for a time, if the policy says.
	DefaultTTL string `json:"default_ttl,omitempty"`
	// OpenOnly: the key is unlocked only from the approval pages; this Mac cannot ask. ByLabel:
	// the policy names its servers by label. Added: its servers given to it on the approval
	// pages. All three are the broker's word, for what the app and the commands offer; nothing
	// is unlocked or signed by them.
	OpenOnly bool     `json:"open_only,omitempty"`
	ByLabel  bool     `json:"by_label,omitempty"`
	Added    []string `json:"added,omitempty"`
	// UntilLocked: an unlock a program asks for lasts until it is locked, at most a week. The
	// broker's word, for what the app and the commands offer and say; how long an unlock lasts
	// still comes from the signed text.
	UntilLocked bool     `json:"until_locked,omitempty"`
	Unlocked    bool     `json:"unlocked"`
	Only        []string `json:"only,omitempty"` // the unlock is for these hosts and no others
	Left        int64    `json:"left,omitempty"` // seconds
	Grant       string   `json:"grant,omitempty"`
	Pending     string   `json:"pending,omitempty"` // request waiting for approval
	// For: which programs may use the unlock above, in words. Elsewhere: the key is unlocked,
	// but for none of them is the program that asked for the status.
	For       string `json:"for,omitempty"`
	Elsewhere bool   `json:"elsewhere,omitempty"`
	// Unlocks: every unlock of the key, the asker's own first; the fields above are the first.
	// Waiting: every request for it that waits for the phone; Pending is the first.
	Unlocks []AgentUnlock  `json:"unlocks,omitempty"`
	Waiting []AgentPending `json:"waiting,omitempty"`
	// Authorized: the line for the servers' authorized_keys, from the broker, once confirmed.
	Authorized string `json:"authorized,omitempty"`
	// BrokerFingerprint: with status mismatch, the key the broker has under this name, if any.
	// "missing" is only ever a key this Mac has not made.
	BrokerFingerprint string `json:"broker_fingerprint,omitempty"`
	// Where the two halves of the key's password are, for the Mac's displays. Half: this Mac
	// holds its half, which it sees for itself. Kept: who keeps the other, "signer" or
	// "passkeys", and Split: that copy is a half and not yet the whole password of a key from
	// before the split. Both are the broker's word; nothing is decided by them.
	Half  bool   `json:"half,omitempty"`
	Kept  string `json:"kept,omitempty"`
	Split bool   `json:"split,omitempty"`
	// TouchID, while Touch ID is on: "ready" (it can approve an unlock of this key now) or
	// "next" (a key kept with passkeys, which gets the copy Touch ID needs at its next unlock
	// approved on the phone). Partly the broker's word, for what the app and the commands say;
	// an approval is checked here as any other.
	TouchID string `json:"touch_id,omitempty"`
	// PhonesNext: the iPhones on this Mac's list that cannot approve this key yet: a key kept
	// with passkeys, of which each gets its copy at the key's next unlock. The broker's word,
	// for what the app and the commands say.
	PhonesNext []string `json:"phones_next,omitempty"`
	// Accounts: for a key of git hosts, the account it is on each, by server name, as the host
	// itself greeted the agent's own login after an unlock. The host's word; shown, not relied on.
	Accounts map[string]string `json:"accounts,omitempty"`
	// Cloud: for a key for a cloud account, which, and what this Mac keeps under it.
	Cloud *AgentCloud `json:"cloud,omitempty"`
	// NeedsAdmin: deleting or replacing the key, or the access key it keeps, is for an
	// administrator (destroy.go).
	NeedsAdmin bool `json:"needs_admin,omitempty"`
}

// policyFrom copies how the policy has the key from the broker's view of it: open only, by
// label, and the servers added on the pages, of those it has.
func (k *AgentKey) policyFrom(b *wire.KeyView) {
	k.OpenOnly, k.ByLabel, k.UntilLocked, k.Added = b.OpenOnly, b.ByLabel, b.UntilLocked, nil
	for _, name := range b.Added {
		if wire.ValidName(name) && slices.ContainsFunc(k.Hosts, func(h wire.HostAddr) bool { return h.Name == name }) {
			k.Added = append(k.Added, name)
		}
	}
}

// AgentUnlock is one unlock of a key.
type AgentUnlock struct {
	Grant string   `json:"grant"`
	Left  int64    `json:"left"` // seconds
	Only  []string `json:"only,omitempty"`
	For   string   `json:"for"`
	// Here: the program that asked for the status may use it.
	Here bool `json:"here,omitempty"`
}

// AgentPending is one request for a key that waits for the phone.
type AgentPending struct {
	ID   string `json:"id"`
	For  string `json:"for"`
	Here bool   `json:"here,omitempty"`
}

type AgentReply struct {
	Error string `json:"error,omitempty"`
	// NeedsAdmin, with an error: nothing was done, and root may have it done (destroy.go).
	NeedsAdmin bool `json:"needs_admin,omitempty"`
	// Warning: the operation was done, with something the person should know.
	Warning string     `json:"warning,omitempty"`
	ID      string     `json:"id,omitempty"`
	Status  string     `json:"status,omitempty"` // unlocked, pending, denied
	Left    int64      `json:"left,omitempty"`
	Keys    []AgentKey `json:"keys,omitempty"`
	// info: who this agent is to the broker. The public key goes into the policy file.
	Agent  string `json:"agent,omitempty"`
	Broker string `json:"broker,omitempty"`
	Pubkey string `json:"pubkey,omitempty"`
	// key.create and key.rotate
	Fingerprint string `json:"fingerprint,omitempty"`
	// status: the passkeys this Mac accepts approvals from, and the address of the approval page
	// they sign for. None means the agent unlocks nothing until `secondkey trust add` is run.
	Accepts []AcceptedPasskey `json:"accepts,omitempty"`
	Site    string            `json:"site,omitempty"`
	// status: what the person called this Mac, as its broker keeps it; none if not named.
	Name string `json:"name,omitempty"`
	// status: Touch ID on this Mac, if the app has set it up. touchid.prompt: what to show and
	// sign. See touchid.go.
	TouchID *AgentTouchID  `json:"touch_id,omitempty"`
	Prompt  *TouchIDPrompt `json:"prompt,omitempty"`
	// unlock, while it waits: whether Touch ID can approve it, as AgentKey.TouchID says it.
	KeyTouchID string `json:"key_touch_id,omitempty"`
	// watch: the requests that wait, and the number of the change that made them so.
	Gen     int64          `json:"gen,omitempty"`
	Waiting []AgentWaiting `json:"waiting,omitempty"`
	// status: requests of other Macs that wait, which Touch ID here may approve; those Macs,
	// with their keys as their broker tells them; and what this Mac approved for them since the
	// agent started.
	Others   []AgentOther    `json:"others,omitempty"`
	Macs     []AgentMac      `json:"macs,omitempty"`
	Approved []AgentApproved `json:"approved,omitempty"`
	// cloud.creds: the credentials for the program that asked. cloud.add: what was stored.
	Credentials *wire.CloudCredentials `json:"credentials,omitempty"`
	Cloud       *AgentCloud            `json:"cloud,omitempty"`
	// azure.signin: the link to open in a browser, and the name of this sign-in for the steps
	// that follow. cloud.token: the token for the program that asked.
	URL   string           `json:"url,omitempty"`
	State string           `json:"state,omitempty"`
	Token *wire.CloudToken `json:"token,omitempty"`
	// cloud.call: DigitalOcean's answer to the call.
	Answer *wire.CloudAnswer `json:"answer,omitempty"`
	// notify.status: how the person hears of a request. notify.test: how each test went.
	Notify *wire.NotifyStatus `json:"notify,omitempty"`
	Sent   []wire.NotifySent  `json:"sent,omitempty"`
	// activity: this Mac's own history, as the broker recorded it (activity.go).
	Activity *wire.AgentActivity `json:"activity,omitempty"`
}

// AgentWaiting is one request that waits, as watch names it.
type AgentWaiting struct {
	ID  string `json:"id"`
	Key string `json:"key"`
	// Mac: the request is another Mac's, which Touch ID here may approve; Ready: now.
	Mac   string `json:"mac,omitempty"`
	Ready bool   `json:"ready,omitempty"`
}

// pendChangedLocked tells the watchers that the requests that wait have changed.
func (a *KeyAgent) pendChangedLocked() {
	a.pendGen++
	if a.pendCh != nil {
		close(a.pendCh)
	}
	a.pendCh = make(chan struct{})
}

// watch answers when the requests that wait have changed since change number since, or after
// wait. It reads this agent's own memory and asks the broker nothing, so the app can keep one
// open all the time and show a new request's Touch ID window at once.
func (a *KeyAgent) watch(since int64, wait time.Duration) AgentReply {
	a.mu.Lock()
	if a.pendCh == nil {
		a.pendCh = make(chan struct{})
	}
	gen, ch := a.pendGen, a.pendCh
	a.mu.Unlock()
	if since == gen {
		select {
		case <-ch:
		case <-time.After(wait):
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	out := AgentReply{Status: "ok", Gen: a.pendGen, Waiting: []AgentWaiting{}}
	for _, p := range a.pend {
		select {
		case <-p.done:
			continue
		default:
		}
		if !p.withdrawn {
			out.Waiting = append(out.Waiting, AgentWaiting{ID: p.id, Key: p.key})
		}
	}
	for _, o := range a.othersLocked() {
		out.Waiting = append(out.Waiting, AgentWaiting{ID: o.ID, Key: o.Key, Mac: o.Mac, Ready: o.Ready})
	}
	slices.SortFunc(out.Waiting, func(x, y AgentWaiting) int { return strings.Compare(x.ID, y.ID) })
	return out
}

// AcceptedPasskey is one passkey on the Mac's list, as the commands show it.
type AcceptedPasskey struct {
	Approver string `json:"approver"`
	Code     string `json:"code"`
}

func (a *KeyAgent) control(in *AgentRequest, ac *agentConn) AgentReply {
	switch in.Op {
	case "notify.status":
		return a.notifyStatus()
	case "activity":
		return a.activity(in.Key)
	case "notify.test":
		// Anyone at this Mac may ask: the text is the broker's fixed test text, and the broker
		// limits how often.
		return a.notifyTest(in.Channel)
	case "touchid.offer", "touchid.remove", "touchid.prompt", "touchid.approve", "touchid.test", "presence":
		if err := a.fromApp(ac); err != nil {
			return AgentReply{Error: err.Error()}
		}
		switch in.Op {
		case "touchid.test":
			return a.touchIDTest(in.Nonce, in.Signature)
		case "presence":
			return a.presence(in.Here)
		case "touchid.offer":
			return a.touchIDOffer(in.PublicKey, in.Blob, in.BoxKey, in.BoxBlob)
		case "touchid.remove":
			return a.touchIDRemove()
		case "touchid.prompt":
			if o, ok := a.other(in.ID); ok {
				return a.otherChallenge(o, in.Duration)
			}
			return a.touchIDChallenge(in.ID, in.Duration)
		}
		if o, ok := a.other(in.ID); ok {
			return a.otherApprove(o, in.Intent, in.Nonce, in.Signature, in.Shared)
		}
		return a.touchIDApprove(in.ID, in.Intent, in.Nonce, in.Signature, in.Shared)
	case "unlock":
		from := ac.chain()
		who, err := findAnchor(from, in.Scope)
		if err != nil {
			return AgentReply{Error: err.Error()}
		}
		id, unlocked, err := a.begin(in.Key, in.Duration, in.Reason, in.Hosts, who, from)
		if err != nil {
			return AgentReply{ID: id, Error: err.Error(), Status: deniedIf(err)}
		}
		if unlocked {
			return a.unlockedReply(in.Key, id)
		}
		return AgentReply{ID: id, Status: "pending", KeyTouchID: a.keyTouchID(in.Key)}
	case "watch":
		return a.watch(in.Since, time.Duration(min(max(in.Wait, 0), 60))*time.Second)
	case "wait":
		a.mu.Lock()
		p := a.pend[in.ID]
		a.mu.Unlock()
		if p == nil {
			return AgentReply{Error: "no request " + in.ID + " is waiting in this agent"}
		}
		select {
		case <-p.done:
		case <-time.After(time.Duration(min(max(in.Wait, 0), 60)) * time.Second):
			return AgentReply{ID: p.id, Status: "pending"}
		}
		a.mu.Lock()
		delete(a.pend, p.id)
		a.pendChangedLocked()
		a.mu.Unlock()
		if p.err != nil {
			return AgentReply{ID: p.id, Error: p.err.Error(), Status: deniedIf(p.err)}
		}
		return a.unlockedReply(p.key, p.id)
	case "lock", "lock.all":
		// Everything is decided under the lock: a key forgotten here, or a request marked
		// withdrawn, cannot be unlocked by an approval that is being opened at the same moment.
		// Telling the broker comes after, and its failure does not undo the lock.
		all := in.Op == "lock.all"
		a.mu.Lock()
		var grants []string
		var done []AgentKey
		for _, h := range a.held {
			if all || h.name == in.Key || h.grant == in.ID {
				grants = append(grants, h.grant)
				if !slices.ContainsFunc(done, func(k AgentKey) bool { return k.Name == h.name && k.Unlocked }) {
					done = append(done, AgentKey{KeyMeta: KeyMeta{Name: h.name}, Unlocked: true, Grant: h.grant})
				}
				if h.opened != "" {
					a.declined[h.opened] = true
				}
				a.forgetLocked(h, "locked on this machine")
			}
		}
		for _, p := range a.pend {
			select {
			case <-p.done:
				continue
			default:
			}
			if p.withdrawn {
				continue
			}
			if all || p.key == in.Key || p.id == in.ID {
				p.withdrawn = true
				a.pendChangedLocked()
				grants = append(grants, p.id)
				done = append(done, AgentKey{KeyMeta: KeyMeta{Name: p.key}, Pending: p.id})
			}
		}
		a.mu.Unlock()
		var failed []string
		for _, g := range grants {
			if _, err := a.c.call("DELETE", "/v1/requests/"+g, nil, nil); err != nil {
				failed = append(failed, g)
			}
		}
		out := AgentReply{Status: "locked", Keys: done}
		if len(failed) > 0 {
			out.Warning = "locked on this Mac, but the broker could not be told about " + strings.Join(failed, ", ") +
				"; it may still list them until they run out"
		}
		if len(grants) == 0 && !all {
			out.Error = "that key was not unlocked"
		}
		return out
	case "info":
		return AgentReply{
			Agent: a.c.Cfg.Agent, Broker: a.c.Cfg.Broker,
			Pubkey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(a.c.signer.PublicKey()))),
		}
	case "key.create", "key.rotate":
		// The key is made here, by the agent, because the chip ties a key to where it was made:
		// one made from a login session is refused inside a service, and the other way round.
		if in.Op == "key.rotate" {
			if no := a.refuseDestroy(in.Op, in.Key, ac); no != nil {
				return *no
			}
		}
		v, err := a.c.KeyCreate(in.Key, in.Op == "key.rotate")
		if err != nil {
			return AgentReply{Error: err.Error()}
		}
		if in.Op == "key.rotate" {
			a.mu.Lock()
			for _, h := range a.held {
				if h.name == in.Key {
					a.forgetLocked(h, "the key was replaced")
				}
			}
			a.mu.Unlock()
		}
		a.logf("created key %s (%s); it waits for an approver", in.Key, v.Fingerprint)
		go a.publishStanding(in.Key)
		return AgentReply{Status: v.Status, Fingerprint: v.Fingerprint, Pubkey: v.PublicKey}
	case "cloud.add":
		return a.cloudAdd(in)
	case "cloud.who":
		if in.Cloud == wire.CloudDigitalOcean {
			return a.doWho(in)
		}
		return a.cloudWho(in)
	case "cloud.remove":
		if no := a.refuseDestroy(in.Op, in.Key, ac); no != nil {
			return *no
		}
		return a.cloudRemove(in.Key)
	case "cloud.creds":
		return a.cloudCreds(in.Key, ac, true)
	case "cloud.token":
		return a.cloudToken(in.Key, in.Resource, ac, true)
	case "cloud.call":
		return a.cloudCall(in.Key, in.Call, ac, true)
	case "azure.signin":
		return a.azureSignInStart(in)
	case "azure.code":
		return a.azureSignInCode(in)
	case "name.set":
		if in.Name != "" && !wire.ValidDisplayName(in.Name) {
			return AgentReply{Error: fmt.Sprintf("a Mac's name is one line of at most %d characters, with no space at either end", wire.MaxDisplayName)}
		}
		if err := a.c.SetName(in.Name); err != nil {
			return AgentReply{Error: err.Error()}
		}
		a.logf("this Mac is now called %q on the person's other Macs", in.Name)
		return AgentReply{Status: "named"}
	case "key.delete":
		if no := a.refuseDestroy(in.Op, in.Key, ac); no != nil {
			return *no
		}
		a.mu.Lock()
		for _, h := range a.held {
			if h.name == in.Key {
				a.forgetLocked(h, "the key was deleted")
			}
		}
		a.mu.Unlock()
		if err := a.c.KeyDelete(in.Key); err != nil {
			return AgentReply{Error: err.Error()}
		}
		a.logf("deleted key %s", in.Key)
		return AgentReply{Status: "deleted"}
	case "status":
		from := ac.chain()
		out := AgentReply{}
		if list := a.trusted(); list != nil {
			out.Site = list.Origin
			for _, p := range list.Passkeys {
				out.Accepts = append(out.Accepts, AcceptedPasskey{Approver: p.Approver, Code: p.Code})
			}
			for _, m := range usableMacs(list) {
				out.Accepts = append(out.Accepts, AcceptedPasskey{Approver: wire.MacApprover(m.Agent), Code: m.Code})
			}
			for _, p := range usablePhones(list) {
				out.Accepts = append(out.Accepts, AcceptedPasskey{Approver: wire.PhoneApprover(p.Name), Code: p.Code})
			}
		}
		out.TouchID = a.touchIDStatus()
		a.mu.Lock()
		out.Others = a.othersLocked()
		if out.TouchID != nil {
			out.Macs = a.macsLocked(out.TouchID.State != "offered", out.Site)
			out.Approved = slices.Clone(a.approved)
		}
		a.mu.Unlock()
		touchOn := out.TouchID != nil && out.TouchID.State == "allowed"
		phones := usablePhones(a.trusted())
		// What the broker says about this agent's keys, if it can be reached. Not for as long
		// as a held call may take: the app waits 30 seconds for this answer, and a broker that
		// is slow must leave it with what this Mac knows itself, as one out of reach does.
		atBroker := map[string]wire.KeyView{}
		if list, err := a.c.brokerKeysWithin(statusBrokerWait); err == nil {
			if wire.ValidDisplayName(list.Name) {
				out.Name = list.Name
			}
			for _, k := range list.Keys {
				atBroker[k.Name] = k
				if _, err := os.Stat(a.c.keyPath(k.Name, "blob")); err != nil {
					// Declared in the policy, not made yet.
					missing := AgentKey{KeyMeta: KeyMeta{Name: k.Name, Hosts: k.Hosts, Users: k.Users}, Status: "missing", MaxTTL: k.MaxTTL, DefaultTTL: k.DefaultTTL}
					missing.policyFrom(&k)
					missing.Cloud = a.c.agentCloud(&missing.KeyMeta)
					out.Keys = append(out.Keys, missing)
				}
			}
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		for _, m := range a.c.LocalKeys() {
			k := AgentKey{KeyMeta: *m, Accounts: a.gitAccountsLocked(m), Cloud: a.c.agentCloud(m), NeedsAdmin: a.needsAdmin(m.Name)}
			if _, err := os.Stat(a.c.keyPath(m.Name, "half")); err == nil {
				k.Half = true
			}
			if b, ok := atBroker[m.Name]; ok {
				k.Status, k.MaxTTL, k.DefaultTTL, k.Authorized = b.Status, b.MaxTTL, b.DefaultTTL, b.Authorized
				k.policyFrom(&b)
				if b.Kept == "signer" || b.Kept == "passkeys" {
					k.Kept, k.Split = b.Kept, b.Split
					k.TouchID = touchIDFor(touchOn, &b)
					k.PhonesNext = phonesNext(phones, &b)
				}
				switch {
				case b.Fingerprint != "" && m.PublicKey != "" && !strings.HasPrefix(m.PublicKey, b.PublicKey):
					// The broker has another key under this name.
					// What the broker keeps is for its key, not this one.
					k.Status, k.BrokerFingerprint, k.Authorized, k.Kept, k.Split = "mismatch", b.Fingerprint, "", "", false
				case b.Status == "missing":
					// This Mac has the key; the broker has no record of it.
					k.Status, k.Authorized, k.Kept, k.Split = "mismatch", "", "", false
				}
			}
			for _, h := range a.held {
				if h.name != m.Name {
					continue
				}
				u := AgentUnlock{Grant: h.grant, Left: int64((h.until - contNow()) / time.Second), For: h.who.describe(), Here: h.who.covers(from)}
				for name := range h.only {
					u.Only = append(u.Only, name)
				}
				sort.Strings(u.Only)
				k.Unlocks = append(k.Unlocks, u)
			}
			// The asker's own first, then the longest.
			sort.Slice(k.Unlocks, func(i, j int) bool {
				a, b := k.Unlocks[i], k.Unlocks[j]
				if a.Here != b.Here {
					return a.Here
				}
				if a.Left != b.Left {
					return a.Left > b.Left
				}
				return a.Grant < b.Grant
			})
			if len(k.Unlocks) > 0 {
				u := k.Unlocks[0]
				k.Unlocked, k.Grant, k.Left, k.Only, k.For, k.Elsewhere = true, u.Grant, u.Left, u.Only, u.For, !u.Here
			}
			for _, p := range a.pend {
				select {
				case <-p.done:
				default:
					// A withdrawn request waits no more, though its check may not have ended yet.
					if p.key == m.Name && !p.withdrawn {
						k.Waiting = append(k.Waiting, AgentPending{ID: p.id, For: p.who.describe(), Here: p.who.covers(from)})
					}
				}
			}
			sort.Slice(k.Waiting, func(i, j int) bool { return k.Waiting[i].ID < k.Waiting[j].ID })
			if len(k.Waiting) > 0 {
				k.Pending = k.Waiting[0].ID
			}
			out.Keys = append(out.Keys, k)
		}
		return out
	}
	return AgentReply{Error: "unknown operation"}
}

func deniedIf(err error) string {
	if errors.Is(err, ErrDenied) {
		return "denied"
	}
	return ""
}

func (a *KeyAgent) unlockedReply(key, id string) AgentReply {
	a.mu.Lock()
	defer a.mu.Unlock()
	h := a.held[id]
	if h == nil || h.name != key {
		return AgentReply{ID: id, Error: "the grant ended before it could be used"}
	}
	return AgentReply{ID: h.grant, Status: "unlocked", Left: int64((h.until - contNow()) / time.Second)}
}

// Front is the user's side of the local agent: the commands and ssh. It holds no key of any
// kind. Everything it can do, it does by asking the agent through the socket.
type Front struct {
	Home string
	Sock string
}

func NewFront(home string) *Front { return &Front{Home: home, Sock: ResolveSocket(home)} }

// Call sends one control request to the local agent. With start, an agent that runs from this
// same home (not a service) is started if it is not running.
func (f *Front) Call(in *AgentRequest, start bool) (*AgentReply, error) {
	conn, err := net.Dial("unix", f.Sock)
	if err != nil && start && f.Sock == filepath.Join(f.Home, "agent.sock") {
		c, oerr := Open(f.Home)
		if oerr != nil {
			return nil, fmt.Errorf("no local agent is running and none can be started from %s: %w", f.Home, oerr)
		}
		if err := c.StartAgent(); err != nil {
			return nil, err
		}
		for i := 0; i < 50 && err != nil; i++ {
			time.Sleep(100 * time.Millisecond)
			conn, err = net.Dial("unix", f.Sock)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("the local agent is not reachable at %s: %w", f.Sock, err)
	}
	defer conn.Close()
	body, _ := json.Marshal(in)
	raw, err := agent.NewClient(conn).Extension(controlExt, body)
	if err != nil {
		return nil, fmt.Errorf("the local agent refused the connection (is this account in its allow_users?): %w", err)
	}
	var out AgentReply
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("bad reply from the local agent")
	}
	return &out, nil
}

// Sync asks the agent which keys it has and writes what ssh needs into this home: each key's
// public half and the ssh_config fragment that sends its hosts to the agent's socket.
func (f *Front) Sync() ([]AgentKey, error) {
	rep, err := f.Call(&AgentRequest{Op: "status"}, false)
	if err != nil {
		return nil, err
	}
	if err := checkAgentKeys(rep.Keys); err != nil {
		return nil, err
	}
	dir := filepath.Join(f.Home, "keys")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, k := range rep.Keys {
		if k.PublicKey == "" {
			continue
		}
		have[k.Name] = true
		pub := strings.Fields(k.PublicKey)
		if len(pub) < 2 {
			continue
		}
		line := pub[0] + " " + pub[1] + " secondkey-key-" + k.Name + "\n"
		if old, _ := os.ReadFile(filepath.Join(dir, k.Name+".pub")); string(old) != line {
			_ = writeAtomic(filepath.Join(dir, k.Name+".pub"), []byte(line))
		}
		k.PublicKey = pub[0] + " " + pub[1]
		b, _ := json.MarshalIndent(&k.KeyMeta, "", " ")
		if old, _ := os.ReadFile(filepath.Join(dir, k.Name+".json")); string(old) != string(b) {
			_ = writeAtomic(filepath.Join(dir, k.Name+".json"), b)
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		for _, ext := range []string{".pub", ".json"} {
			if name, ok := strings.CutSuffix(e.Name(), ext); ok && !have[name] {
				if _, err := os.Stat(filepath.Join(dir, name+".blob")); err != nil {
					_ = os.Remove(filepath.Join(dir, e.Name()))
				}
			}
		}
	}
	return rep.Keys, writeSSHConfig(f.Home)
}
