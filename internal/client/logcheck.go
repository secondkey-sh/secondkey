package client

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/enclave"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Reading the hosts' own logs of logins, to notice use of a key that no unlock accounts for.
//
// The local agent can only do this while the key is unlocked, since reading a host's log means
// logging in to it. So each unlock begins with one login to every host it covers that runs one
// fixed command and sends what it prints to the broker, which holds the record of when the key
// was unlocked and does the comparing.

// logCommand prints the recent accepted public-key logins from a host's log: the journal where
// there is one, and the usual files. It waits a second first so that this very login is in it.
const logCommand = `sleep 1; ( journalctl -q -u ssh -u sshd -o short-iso --since "-2d" --no-pager 2>/dev/null; ` +
	`for f in /var/log/auth.log /var/log/secure; do [ -r "$f" ] && tail -n 20000 "$f"; done ) 2>/dev/null | ` +
	`grep -a 'Accepted publickey' | tail -n 3000`

var loginLine = regexp.MustCompile(`^(\S+)\s.*Accepted publickey for (\S+) from (\S+) port \d+ ssh2: \S+ (SHA256:[A-Za-z0-9+/]+)`)

var logTimes = []string{"2006-01-02T15:04:05-0700", time.RFC3339Nano, time.RFC3339}

// parseLogins reads log lines. A line whose time has no date and zone (the old syslog format)
// cannot be placed and is left out.
func parseLogins(out string) []wire.HostLogin {
	var list []wire.HostLogin
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		m := loginLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		var at time.Time
		for _, layout := range logTimes {
			if t, err := time.Parse(layout, m[1]); err == nil {
				at = t
				break
			}
		}
		if at.IsZero() {
			continue
		}
		e := wire.HostLogin{Time: at.Truncate(time.Second), User: m[2], From: m[3], Fingerprint: m[4]}
		id := fmt.Sprintf("%d %s %s %s", e.Time.Unix(), e.User, e.From, e.Fingerprint)
		if !seen[id] {
			seen[id] = true
			list = append(list, e)
		}
	}
	return list
}

// chipSigner signs with a key the agent holds unlocked, for the agent's own logins.
type chipSigner struct {
	a *KeyAgent
	h *heldKey
}

func (s chipSigner) PublicKey() ssh.PublicKey { return s.h.pub }
func (s chipSigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	s.a.mu.Lock()
	defer s.a.mu.Unlock()
	if s.a.held[s.h.grant] != s.h || contNow() >= s.h.until {
		return nil, errors.New("the key is locked")
	}
	return enclave.Sign(s.h.blob, s.h.secret, data)
}

// errNoHost marks a try that ended before any login: the host did not answer, or it is not the
// host the agent knows under that name. Another user would fare no better.
var errNoHost = errors.New("no login was tried")

// readHostLog logs in to one host and returns what its log says about recent logins.
func (a *KeyAgent) readHostLog(h *heldKey, host wire.HostAddr, user, command string) (string, error) {
	return a.loginRun(h, host, user, func(sess *ssh.Session) (string, error) { return runLimited(sess, command, maxLog) })
}

// The most the agent takes from a server before it stops reading. What a server prints is kept in
// memory until it is read through, and a server that never stopped printing would otherwise end
// the agent, and every unlock with it. logCommand prints at most 3000 lines, well under a megabyte.
const (
	maxLog      = 4 << 20
	maxGreeting = 64 << 10
)

// errTooMuch: the server printed more than the agent reads.
var errTooMuch = errors.New("it printed more than SecondKey reads")

// limitedOutput keeps what a session prints, both streams in the order they come, up to max
// bytes. Past that it keeps nothing more and takes nothing more from the server.
type limitedOutput struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	max  int
	full func() // called once when the limit is passed, to end the session
	over bool
}

func (w *limitedOutput) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.over {
		return 0, errTooMuch
	}
	if room := w.max - w.buf.Len(); len(b) > room {
		w.buf.Write(b[:room])
		w.over = true
		go w.full()
		return room, errTooMuch
	}
	return w.buf.Write(b)
}

// text is what was kept: if the output was cut, only its whole lines, and errTooMuch.
func (w *limitedOutput) text() (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := w.buf.String()
	if w.over {
		return out[:strings.LastIndexByte(out, '\n')+1], errTooMuch
	}
	return out, nil
}

// runLimited runs a command on a server and returns what it prints, up to max bytes. A log that
// was cut comes with an error, so that it counts as one that could not be read: the part that
// is missing may be the part that matters.
func runLimited(sess *ssh.Session, command string, max int) (string, error) {
	out := &limitedOutput{max: max, full: func() { sess.Close() }}
	sess.Stdout = out
	err := sess.Run(command)
	text, cut := out.text()
	if cut != nil {
		err = cut
	}
	return text, err
}

// gitGreeting logs in to a git host with no command, the way `ssh -T git@github.com` does,
// and returns what the host prints back, which names the account the key belongs to.
func (a *KeyAgent) gitGreeting(h *heldKey, host wire.HostAddr) (string, error) {
	return a.loginRun(h, host, wire.GitUser, readGreeting)
}

func readGreeting(sess *ssh.Session) (string, error) {
	out := &limitedOutput{max: maxGreeting, full: func() { sess.Close() }}
	sess.Stdout, sess.Stderr = out, out
	if err := sess.Shell(); err != nil {
		return "", err
	}
	// The host ends the session after its greeting, with a non-zero status.
	_ = sess.Wait()
	return out.text()
}

// loginRun logs in to one host with an unlocked key, as the agent itself, and runs one session.
func (a *KeyAgent) loginRun(h *heldKey, host wire.HostAddr, user string, run func(*ssh.Session) (string, error)) (string, error) {
	addr := net.JoinHostPort(host.Address, strconv.Itoa(host.Port))
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return "", fmt.Errorf("%w: %v", errNoHost, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(25 * time.Second))
	var asked atomic.Bool // whether the host got as far as being offered the key
	cfg := &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(chipSigner{a, h})},
		// Only the host the agent itself knows under this name.
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if got := a.hostFor(key.Marshal()); got != host.Name {
				return fmt.Errorf("the host key is not %s's", host.Name)
			}
			asked.Store(true)
			return nil
		},
		Timeout: 5 * time.Second,
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		if !asked.Load() {
			return "", fmt.Errorf("%w: %v", errNoHost, err)
		}
		return "", err
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	return run(sess)
}

// logReaders remembers, for each key and host, the user whose login last read the log, so the
// next unlock starts with that one. Only in memory: after a restart the agent finds out again.
var logReaders = struct {
	sync.Mutex
	last map[string]string
}{last: map[string]string{}}

// readerOrder is the order to try a key's users in: the one that worked last time, then the
// rest as the key lists them. Only the key's own users, each once. A user that worked before
// and is no longer the key's is not tried.
func readerOrder(users []string, last string) []string {
	var order []string
	if last != "" && slices.Contains(users, last) {
		order = append(order, last)
	}
	for _, u := range users {
		if u != "" && !slices.Contains(order, u) {
			order = append(order, u)
		}
	}
	return order
}

// readLogAs reads one host's log as each user in turn until one works, and says which. A user
// works if the log it reads shows a login since the round began: a log that does not show the
// login that just read it was not really read. Every try is a login in the host's own log and a
// use of the key, so it stops at the first that works, and at once when a try shows that no
// other could do better (the host is not there, or the key has been locked since).
//
// When no user works, user is "" and entries holds whatever was read all the same: the broker
// still looks through a log it is told is unreadable.
func readLogAs(order []string, since time.Time, read func(user string) (string, error), goOn func() bool) (user string, entries []wire.HostLogin) {
	var all []string
	for _, u := range order {
		if !goOn() {
			break
		}
		out, err := read(u)
		if errors.Is(err, errNoHost) {
			break
		}
		got := parseLogins(out)
		if err == nil {
			for _, e := range got {
				if !e.Time.Before(since) {
					return u, got
				}
			}
		}
		all = append(all, out)
	}
	return "", parseLogins(strings.Join(all, "\n"))
}

// readLogs reads the log of every host an unlock covers and reports each to the broker.
func (a *KeyAgent) readLogs(h *heldKey) {
	command := logCommand
	if a.c.Cfg.LogCommand != "" {
		command = a.c.Cfg.LogCommand
	}
	var meta *KeyMeta
	for _, m := range a.c.LocalKeys() {
		if m.Name == h.name {
			meta = m
		}
	}
	if meta == nil {
		return
	}
	// The agent's own logins keep to the approval too: only as a user it names for that
	// server. The key's users come from the broker; the approval's are what the passkey signed.
	usersOn := func(host wire.HostAddr) []string {
		var users []string
		for _, u := range meta.UsersOn(host) {
			if h.users.Allows(host.Name, u) {
				users = append(users, u)
			}
		}
		return users
	}
	started := time.Now()
	held := func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.held[h.grant] == h && contNow() < h.until
	}
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for _, host := range meta.Hosts {
		if h.only != nil && !h.only[host.Name] {
			continue
		}
		users := usersOn(host)
		if len(users) == 0 {
			continue
		}
		if wire.GitUsers(users) {
			// A git host has no log to read; it says which account the key is, once per key.
			wg.Add(1)
			go func(host wire.HostAddr) {
				defer wg.Done()
				a.learnGitAccount(h, meta.Fingerprint, host)
			}(host)
			continue
		}
		wg.Add(1)
		go func(host wire.HostAddr) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			id := h.name + "\x00" + host.Name
			logReaders.Lock()
			last := logReaders.last[id]
			logReaders.Unlock()
			// The account that can read the log need not be the key's first: try them in turn.
			user, entries := readLogAs(readerOrder(users, last), started.Add(-2*time.Minute), func(user string) (string, error) {
				return a.readHostLog(h, host, user, command)
			}, held)
			logReaders.Lock()
			if user != "" {
				logReaders.last[id] = user
			}
			logReaders.Unlock()
			for _, report := range loginReports(host.Name, entries, user == "") {
				if _, err := a.c.call("POST", "/v1/keys/"+h.name+"/logins", report, nil); err != nil {
					a.logf("could not report the log of %s: %v", host.Name, err)
					break
				}
			}
		}(host)
	}
	wg.Wait()
}

// loginReports is what the broker is told of one host's log, in parts it takes: its front end
// refuses a call of more than 64 KB, and a busy server's log refused whole would read on the pages
// as if nobody had looked. The newest logins come first, and a word too long to be a name or an
// address is not sent.
func loginReports(host string, entries []wire.HostLogin, unreadable bool) []wire.HostLogins {
	const part, most = 150, 3000
	entries = slices.DeleteFunc(slices.Clone(entries), func(e wire.HostLogin) bool {
		return len(e.User) > 64 || len(e.From) > 64 || len(e.Fingerprint) > 64
	})
	entries = entries[max(0, len(entries)-most):]
	out := []wire.HostLogins{}
	for first := true; first || len(entries) > 0; first = false {
		from := max(0, len(entries)-part)
		out = append(out, wire.HostLogins{Host: host, Entries: entries[from:], Unreadable: unreadable})
		entries = entries[:from]
	}
	return out
}

// learnGitAccount asks a git host which account the key is, the first time this agent holds the
// key unlocked, and keeps the answer for the Mac's displays. The host's word, checked only for
// its shape; nothing is decided by it.
func (a *KeyAgent) learnGitAccount(h *heldKey, fingerprint string, host wire.HostAddr) {
	id := fingerprint + "\x00" + host.Name
	a.mu.Lock()
	_, known := a.gitAccounts[id]
	a.mu.Unlock()
	if known {
		return
	}
	out, err := a.gitGreeting(h, host)
	account := wire.GitAccount(out)
	if err != nil || account == "" {
		if err == nil {
			err = errors.New("its greeting names no account")
		}
		a.logf("could not learn which account key %s is on %s: %v", h.name, host.Name, err)
		return
	}
	a.mu.Lock()
	if a.gitAccounts == nil {
		a.gitAccounts = map[string]string{}
	}
	a.gitAccounts[id] = account
	a.mu.Unlock()
	a.logf("key %s is the account %s on %s", h.name, account, host.Name)
}

// gitAccountsLocked is, for one key, the account it is on each git host, as far as known.
func (a *KeyAgent) gitAccountsLocked(m *KeyMeta) map[string]string {
	var out map[string]string
	for _, host := range m.Hosts {
		if acc := a.gitAccounts[m.Fingerprint+"\x00"+host.Name]; acc != "" {
			if out == nil {
				out = map[string]string{}
			}
			out[host.Name] = acc
		}
	}
	return out
}
