// Package client is the agent-side half: it can ask the broker for access and use what it is
// given. It holds an enrolment key (which can only ask) and short-lived per-grant keys.
package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"
	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/ownfile"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

type Config struct {
	Broker string `toml:"broker"`
	Agent  string `toml:"agent"`
	// SignerBox pins the signer's key for unlock secrets (enclave keys). Written on first use.
	SignerBox string `toml:"signer_box,omitempty"`
	// OfflineGrace is how long the local agent keeps an unlock secret while the broker cannot be
	// reached. Empty means until the grant's own end.
	OfflineGrace string `toml:"offline_grace,omitempty"`
	// Socket is where the local agent listens. Empty means agent.sock in the home directory.
	Socket string `toml:"socket,omitempty"`
	// AllowUsers names the accounts whose programs may talk to the local agent, when it runs as
	// a service under its own account. Empty means only the agent's own account.
	AllowUsers []string `toml:"allow_users,omitempty"`
	// LogCommand replaces the command the local agent runs on a host to read its log of logins.
	// For hosts that keep it somewhere unusual, and for tests.
	LogCommand string `toml:"log_command,omitempty"`
	// ApproveFor: other brokers at which this Mac's Touch ID may approve the requests of their
	// Macs. This Mac is only an approver there: it has no key of theirs (see macs.go).
	ApproveFor []ApproveFor `toml:"approve_for,omitempty"`
}

type Client struct {
	Home   string
	Cfg    Config
	signer ssh.Signer
	http   *http.Client
	// said: lines already written to the log, for things worth saying once and not at every look.
	sayMu sync.Mutex
	said  map[string]bool
}

// firstTime says whether a line is being said for the first time in this process.
func (c *Client) firstTime(line string) bool {
	c.sayMu.Lock()
	defer c.sayMu.Unlock()
	if c.said[line] {
		return false
	}
	if c.said == nil {
		c.said = map[string]bool{}
	}
	c.said[line] = true
	return true
}

// sayOnce writes a line to standard error, which for the local agent is its log, the first time
// it is given that line.
func (c *Client) sayOnce(format string, a ...any) {
	if line := fmt.Sprintf(format, a...); c.firstTime(line) {
		fmt.Fprintf(os.Stderr, "secondkey: %s\n", line)
	}
}

// Local is what the client remembers about a grant it holds.
type Local struct {
	ID      string          `json:"id"`
	Hosts   []wire.HostAddr `json:"hosts"`
	User    string          `json:"user"`
	Mode    string          `json:"mode"`
	Command string          `json:"command,omitempty"`
	Repeat  bool            `json:"repeat,omitempty"`
	Ends    time.Time       `json:"ends"`
	Granted time.Time       `json:"granted"`
}

// APIError is a refusal from the broker.
type APIError struct {
	Status int
	Msg    string
}

func (e *APIError) Error() string { return e.Msg }

func Home() string {
	if h := os.Getenv("SECONDKEY_HOME"); h != "" {
		return h
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".secondkey")
}

// Init creates the enrolment key and the config, and returns the public key line.
func Init(home, broker, agent string) (string, error) {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return "", err
	}
	keyPath := filepath.Join(home, "enrol_key")
	if _, err := os.Stat(keyPath); err == nil {
		return "", fmt.Errorf("%s already exists", keyPath)
	}
	pubLine, err := writeKey(keyPath, "secondkey-agent-"+agent)
	if err != nil {
		return "", err
	}
	cfg := fmt.Sprintf("broker = %q\nagent  = %q\n", strings.TrimRight(broker, "/"), agent)
	if err := os.WriteFile(filepath.Join(home, "config.toml"), []byte(cfg), 0o600); err != nil {
		return "", err
	}
	return pubLine, nil
}

func writeKey(path, comment string) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		return "", err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))), nil
}

// PubkeyLine is the agent's enrolment key as a broker's policy file names it.
func (c *Client) PubkeyLine() string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c.signer.PublicKey())))
}

func Open(home string) (*Client, error) {
	c := &Client{Home: home, http: &http.Client{Timeout: 80 * time.Second}}
	if _, err := toml.DecodeFile(filepath.Join(home, "config.toml"), &c.Cfg); err != nil {
		return nil, fmt.Errorf("%w (run `secondkey agent-init` first)", err)
	}
	b, err := os.ReadFile(filepath.Join(home, "enrol_key"))
	if err != nil {
		return nil, err
	}
	if c.signer, err = ssh.ParsePrivateKey(b); err != nil {
		return nil, err
	}
	return c, nil
}

// call makes one signed API call. out may be nil.
func (c *Client) call(method, path string, in, out any) (int, error) {
	return c.callWithin(0, method, path, in, out)
}

// callWithin is call that gives up after wait, where a caller cannot wait as long as a held
// call may take. No wait: the client's own time.
func (c *Client) callWithin(wait time.Duration, method, path string, in, out any) (int, error) {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return 0, err
		}
	}
	nb := make([]byte, 16)
	if _, err := rand.Read(nb); err != nil {
		return 0, err
	}
	env := wire.Envelope{
		Agent: c.Cfg.Agent, Method: method, Path: path, Body: body,
		Timestamp: time.Now().Unix(), Nonce: hex.EncodeToString(nb),
	}
	sig, err := c.signer.Sign(rand.Reader, env.SigningBytes())
	if err != nil {
		return 0, err
	}
	ctx := context.Background()
	if wait > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, wait)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Cfg.Broker+path, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set(wire.HeaderAgent, env.Agent)
	req.Header.Set(wire.HeaderTimestamp, strconv.FormatInt(env.Timestamp, 10))
	req.Header.Set(wire.HeaderNonce, env.Nonce)
	req.Header.Set(wire.HeaderSignature, base64.StdEncoding.EncodeToString(ssh.Marshal(sig)))
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, fmt.Errorf("broker not reachable: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode >= 400 {
		var eb wire.ErrorBody
		_ = json.Unmarshal(raw, &eb)
		if eb.Error == "" {
			eb.Error = resp.Status
		}
		// One line with nothing hidden in it: the words are the broker's, and they end up in a
		// person's terminal and in the agent's log.
		msg := strings.Join(strings.Fields(wire.PlainText(eb.Error)), " ")
		return resp.StatusCode, &APIError{Status: resp.StatusCode, Msg: msg}
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

// ErrDenied is returned when a request ends without a grant.
var ErrDenied = errors.New("request was not approved")

// What the broker sends is checked here before any of it is stored or acted on. The replies
// come through the front end, which is not trusted, and the names in them end up in ssh's
// configuration and in paths on this machine. So each name, address, port, user and id must
// have the shape the policy file allows, and a reply with one that does not is refused whole.

// ErrBadReply is a reply from the broker that this machine refused.
var ErrBadReply = errors.New("the broker's reply was refused")

func badReply(format string, a ...any) error {
	return fmt.Errorf("%w: %s. Nothing from it was kept. If the broker's policy file has this value, correct it there; if it does not, the reply was changed on its way here, so look at the broker",
		ErrBadReply, fmt.Sprintf(format, a...))
}

// ErrBadID is an id that does not look like one, so it is never sent anywhere or used as a path.
var ErrBadID = errors.New("not a request or grant id")

func badID(id string) error {
	return fmt.Errorf("%q is %w: an id is 12 characters, each 0-9 or a-f, as `secondkey status` shows them", id, ErrBadID)
}

// checkHostAddrs checks the servers in a reply. With gone, a server by name alone is let
// through: that is how the broker lists a grant for a server since taken out of its policy file.
func checkHostAddrs(hosts []wire.HostAddr, gone bool) error {
	for _, h := range hosts {
		if gone && wire.ValidName(h.Name) && h.Address == "" && h.Port == 0 && len(h.Users) == 0 {
			continue
		}
		if err := wire.ValidHostAddr(h); err != nil {
			return err
		}
	}
	return nil
}

// checkUser checks the one user field of a request or grant. For an enclave key it lists the
// key's users, as wire.KeyUsers writes them.
func checkUser(mode, user string) error {
	if mode == "key" {
		// The shape only: what a login may be as is decided from the signed text, elsewhere.
		for _, part := range strings.Split(user, ",") {
			name, server, at := strings.Cut(part, "@")
			if !wire.ValidUser(name) || (at && !wire.ValidName(server)) {
				return fmt.Errorf("%q is not a user name, or a user and a server", part)
			}
		}
		return nil
	}
	if !wire.ValidUser(user) {
		return fmt.Errorf("user name %q is not letters, digits, dot, dash and underscore", user)
	}
	return nil
}

// checkGrantView checks a grant as the broker describes it. held says this machine is about to
// keep it and use it, so every server needs an address; a grant that is only listed need not.
func checkGrantView(g *wire.GrantView, held bool) error {
	switch {
	case !wire.ValidID(g.ID):
		return badReply("grant id %q is not 12 characters of 0-9 and a-f", g.ID)
	case g.Parent != "" && !wire.ValidID(g.Parent):
		return badReply("grant %s names a grant it came under, %q, which is not an id", g.ID, g.Parent)
	case !wire.ValidName(g.Mode):
		return badReply("grant %s has mode %q", g.ID, g.Mode)
	case g.Agent != "" && !wire.ValidName(g.Agent):
		return badReply("grant %s has agent name %q", g.ID, g.Agent)
	case g.Key != "" && !wire.ValidName(g.Key):
		return badReply("grant %s has key name %q, which is not letters, digits, dot, dash and underscore", g.ID, g.Key)
	}
	if held || g.User != "" {
		if err := checkUser(g.Mode, g.User); err != nil {
			return badReply("grant %s: %v", g.ID, err)
		}
	}
	if err := checkHostAddrs(g.Hosts, !held); err != nil {
		return badReply("grant %s: %v", g.ID, err)
	}
	return nil
}

// checkRequestView checks a request as the broker reports it, and the grant inside it.
func checkRequestView(v *wire.RequestView) error {
	switch {
	case !wire.ValidID(v.ID):
		return badReply("request id %q is not 12 characters of 0-9 and a-f", v.ID)
	case !wire.ValidName(v.Status):
		return badReply("request %s has status %q", v.ID, v.Status)
	case v.Mode != "" && !wire.ValidName(v.Mode):
		return badReply("request %s has mode %q", v.ID, v.Mode)
	case v.Agent != "" && !wire.ValidName(v.Agent):
		return badReply("request %s has agent name %q", v.ID, v.Agent)
	case v.Key != "" && !wire.ValidName(v.Key):
		return badReply("request %s has key name %q, which is not letters, digits, dot, dash and underscore", v.ID, v.Key)
	}
	for _, h := range v.Hosts {
		if !wire.ValidName(strings.TrimPrefix(h, "label:")) {
			return badReply("request %s: server name %q is not letters, digits, dot, dash and underscore", v.ID, h)
		}
	}
	if v.User != "" {
		if err := checkUser(v.Mode, v.User); err != nil {
			return badReply("request %s: %v", v.ID, err)
		}
	}
	if v.Grant == nil {
		return nil
	}
	if v.Grant.ID != v.ID {
		return badReply("request %s came with grant %q, which is not its own", v.ID, v.Grant.ID)
	}
	return checkGrantView(v.Grant, true)
}

// pendingDir is where the key of a request waits for its answer. Like grantDir, it cannot name
// a place outside its folder.
func (c *Client) pendingDir(id string) (string, error) {
	if !wire.ValidID(id) {
		return "", badID(id)
	}
	return filepath.Join(c.Home, "pending", id), nil
}

// Begin sends a request. If it is answered at once (read access, or a grant the approver
// opened in advance) it returns the grant; otherwise the grant is nil and the request is
// pending under the returned ID. The private key stays on disk under pending/<id> until the
// request is answered, so a later Await, even from another process, can finish it.
func (c *Client) Begin(in wire.RequestCreate) (string, *Local, error) {
	tmp, err := os.MkdirTemp(c.Home, "new-")
	if err != nil {
		return "", nil, err
	}
	if in.PublicKey, err = writeKey(filepath.Join(tmp, "key"), "secondkey-grant"); err != nil {
		os.RemoveAll(tmp)
		return "", nil, err
	}
	var v wire.RequestView
	if _, err := c.call("POST", "/v1/requests", in, &v); err != nil {
		os.RemoveAll(tmp)
		return "", nil, err
	}
	// Before the id in the reply names a folder for the key.
	if err := checkRequestView(&v); err != nil {
		os.RemoveAll(tmp)
		return "", nil, err
	}
	dir, err := c.pendingDir(v.ID)
	if err != nil {
		os.RemoveAll(tmp)
		return "", nil, err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		os.RemoveAll(tmp)
		return v.ID, nil, err
	}
	if v.Repeated {
		// The broker answered with a request already waiting; its key is the one made then.
		os.RemoveAll(tmp)
		if _, err := os.Stat(filepath.Join(dir, "key")); err != nil {
			return v.ID, nil, fmt.Errorf("request %s is already waiting, but its key is not on this machine; cancel it with release and ask again", v.ID)
		}
		return v.ID, nil, nil
	}
	if err := os.Rename(tmp, dir); err != nil {
		os.RemoveAll(tmp)
		return v.ID, nil, err
	}
	if v.Status == "pending" {
		return v.ID, nil, nil
	}
	l, err := c.finish(&v)
	return v.ID, l, err
}

// Await waits up to wait for a pending request. It returns the grant once approved, nil while
// the request is still pending, and ErrDenied if it ended without a grant.
func (c *Client) Await(id string, wait time.Duration) (*Local, error) {
	pend, err := c.pendingDir(id)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(pend, "key")); err != nil {
		if l := c.byID(id); l != nil {
			return l, nil
		}
		return nil, fmt.Errorf("no pending request %s on this machine", id)
	}
	deadline := time.Now().Add(wait)
	for {
		secs := int(min(time.Until(deadline), 30*time.Second) / time.Second)
		var v wire.RequestView
		if _, err := c.call("GET", fmt.Sprintf("/v1/requests/%s?wait=%d", id, max(secs, 0)), nil, &v); err != nil {
			return nil, err
		}
		if err := checkRequestView(&v); err != nil {
			return nil, err
		}
		if v.ID != id {
			return nil, badReply("it is about request %s, and the question was about %s", v.ID, id)
		}
		if v.Status != "pending" {
			return c.finish(&v)
		}
		if !time.Now().Before(deadline) {
			return nil, nil
		}
	}
}

// finish turns an answered request into a held grant, or cleans up after a refusal.
func (c *Client) finish(v *wire.RequestView) (*Local, error) {
	// The callers have checked the reply. The two folders are worked out before anything is
	// removed or written, so an id can do neither outside them.
	pend, err := c.pendingDir(v.ID)
	if err != nil {
		return nil, err
	}
	dir, err := c.grantDir(v.ID)
	if err != nil {
		return nil, err
	}
	if v.Status != "approved" || v.Grant == nil {
		os.RemoveAll(pend)
		return nil, fmt.Errorf("%w: %s", ErrDenied, v.Status)
	}
	if v.Grant.Certificate == "" {
		os.RemoveAll(pend)
		return nil, fmt.Errorf("%w: it was approved and has ended since; ask again", ErrDenied)
	}
	// What is kept is used for ssh as it stands: one user, and an address for every server.
	if !wire.ValidUser(v.Grant.User) {
		return nil, badReply("grant %s is for user %q, which is not one user name", v.ID, v.Grant.User)
	}
	if err := checkHostAddrs(v.Grant.Hosts, false); err != nil {
		return nil, badReply("grant %s: %v", v.ID, err)
	}
	// Complete the directory before it appears under grants/, so the renewal loop never sees a
	// half-written grant.
	l := &Local{ID: v.ID, Hosts: v.Grant.Hosts, User: v.Grant.User, Mode: v.Grant.Mode, Command: v.Grant.Command, Repeat: v.Grant.Repeat, Ends: v.Grant.Ends, Granted: time.Now()}
	b, _ := json.MarshalIndent(l, "", " ")
	if err := os.WriteFile(filepath.Join(pend, "grant.json"), b, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(pend, "key-cert.pub"), []byte(v.Grant.Certificate), 0o600); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return nil, err
	}
	if err := os.Rename(pend, dir); err != nil {
		return nil, err
	}
	return l, c.WriteSSHConfig()
}

// Request asks for access and blocks until the request is answered. progress is called once if
// the request has to wait for a human.
func (c *Client) Request(in wire.RequestCreate, progress func(id string)) (*Local, error) {
	id, l, err := c.Begin(in)
	if err != nil || l != nil {
		return l, err
	}
	if progress != nil {
		progress(id)
	}
	for {
		if l, err := c.Await(id, 30*time.Second); err != nil || l != nil {
			return l, err
		}
	}
}

func (c *Client) byID(id string) *Local {
	for _, l := range c.Grants() {
		if l.ID == id {
			return l
		}
	}
	return nil
}

// Pick chooses the held grant to use for a host. With a user it must match. The mode decides
// the rest: to run a command of the caller's choosing, a session grant is best and read access
// next, because a command grant would run its own command instead; with no command to run, a
// command grant is what the caller means. Among equals the newest wins.
func (c *Client) Pick(host, user string, ownCommand bool) *Local {
	rank := map[string]int{"command": 0, "session": 1, "auto": 2}
	if ownCommand {
		rank = map[string]int{"session": 0, "auto": 1, "command": 2}
	}
	var best *Local
	for _, l := range c.Grants() {
		if user != "" && l.User != user {
			continue
		}
		for _, h := range l.Hosts {
			if h.Name != host {
				continue
			}
			if best == nil || rank[l.Mode] < rank[best.Mode] || (rank[l.Mode] == rank[best.Mode] && l.Granted.After(best.Granted)) {
				best = l
			}
		}
	}
	return best
}

// Ensure returns the grant to use for a host. grantID names one explicitly. Otherwise a held
// grant is picked, and if none fits, automatic read access is asked for where the policy has
// such a rule. ownCommand says the caller wants to run a command of its own choosing.
func (c *Client) Ensure(host, user, grantID string, ownCommand bool) (*Local, error) {
	if grantID != "" {
		l := c.byID(grantID)
		if l == nil {
			return nil, fmt.Errorf("grant %s is not held on this machine (it may have ended)", grantID)
		}
		return l, c.Fresh(l.ID, 10*time.Second)
	}
	held := c.Pick(host, user, ownCommand)
	// A command grant cannot run the caller's own command, so read access is tried first.
	if held != nil && !(ownCommand && held.Mode == "command" && user == "") {
		return held, c.Fresh(held.ID, 10*time.Second)
	}
	scopes, err := c.Scopes()
	if err != nil {
		return nil, err
	}
	for _, s := range scopes {
		if slices.Contains(s.Modes, "auto") && slices.Contains(s.Hosts, host) && (user == "" || user == s.User) {
			_, l, err := c.Begin(wire.RequestCreate{Hosts: []string{host}, User: s.User, Mode: "auto"})
			if err == nil {
				_ = c.StartDaemon()
			}
			return l, err
		}
	}
	if held != nil {
		return held, c.Fresh(held.ID, 10*time.Second)
	}
	if user == "" {
		return nil, fmt.Errorf("no grant is held for %s and no automatic read access applies; request access first", host)
	}
	return nil, fmt.Errorf("no grant is held for %s as %s; request access first", host, user)
}

// SSHArgs is the ssh command line that uses exactly one grant for one of its hosts, whatever
// other certificates are held for that host.
func (c *Client) SSHArgs(l *Local, host string) ([]string, error) {
	for _, h := range l.Hosts {
		if h.Name == host {
			// Checked again here: the grant was read from a file, which may be older than the
			// checks on what the broker sends, and these become arguments to ssh.
			dir, err := c.grantDir(l.ID)
			if err != nil {
				return nil, err
			}
			if err := wire.ValidHostAddr(h); err != nil {
				return nil, fmt.Errorf("grant %s is not used: %v. Give it back with `secondkey release %s` and ask again", l.ID, err, l.ID)
			}
			if !wire.ValidUser(l.User) {
				return nil, fmt.Errorf("grant %s is not used: its user %q is not a user name. Give it back with `secondkey release %s` and ask again", l.ID, l.User, l.ID)
			}
			return []string{
				"-F", "/dev/null",
				"-i", filepath.Join(dir, "key"),
				"-o", "CertificateFile=" + filepath.Join(dir, "key-cert.pub"),
				"-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
				"-o", "UserKnownHostsFile=" + filepath.Join(c.Home, "known_hosts"),
				"-o", "StrictHostKeyChecking=accept-new",
				"-o", "HostKeyAlias=" + h.Name,
				"-p", strconv.Itoa(h.Port), "-l", l.User, h.Address,
			}, nil
		}
	}
	return nil, fmt.Errorf("grant %s does not cover %s", l.ID, host)
}

// grantDir is the folder of one grant's key and certificate. An id that is not one the signer
// could have made is refused, so the folder is always directly inside grants/, whoever names
// the id: the person at the keyboard, a file, or the broker.
func (c *Client) grantDir(id string) (string, error) {
	if !wire.ValidID(id) {
		return "", badID(id)
	}
	return filepath.Join(c.Home, "grants", id), nil
}

func writeAtomic(path string, b []byte) error {
	return ownfile.Replace(path, b, 0o600, nil, nil)
}

// writeForHome replaces a file in home, readable by its owner only, and gives it to the account
// home belongs to: root runs this for the local agent, whose folder it is and who must read it.
func writeForHome(home, path string, b []byte) error {
	owner, err := os.Stat(home)
	if err != nil {
		return err
	}
	return ownfile.Replace(path, b, 0o600, owner, nil)
}

// Grants lists the grants held locally that have not reached their end time.
func (c *Client) Grants() []*Local { return grantsIn(c.Home) }

func grantsIn(home string) []*Local {
	entries, _ := os.ReadDir(filepath.Join(home, "grants"))
	var out []*Local
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(home, "grants", e.Name(), "grant.json"))
		if err != nil {
			continue
		}
		var l Local
		if json.Unmarshal(b, &l) == nil && l.ID == e.Name() && wire.ValidID(l.ID) && time.Now().Before(l.Ends) {
			out = append(out, &l)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ends.Before(out[j].Ends) })
	return out
}

// certWindow returns when the stored certificate for a grant was issued and when it expires.
func (c *Client) certWindow(id string) (time.Time, time.Time, error) {
	dir, err := c.grantDir(id)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	b, err := os.ReadFile(filepath.Join(dir, "key-cert.pub"))
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	cert, ok := pk.(*ssh.Certificate)
	if !ok {
		return time.Time{}, time.Time{}, errors.New("not a certificate")
	}
	// The signer backdates ValidAfter by 30 s to tolerate clock skew.
	return time.Unix(int64(cert.ValidAfter)+30, 0), time.Unix(int64(cert.ValidBefore), 0), nil
}

// Renew fetches a fresh certificate for a grant. If the broker says the grant is over, the
// local key and certificate are deleted.
func (c *Client) Renew(id string) error {
	dir, err := c.grantDir(id)
	if err != nil {
		return err
	}
	var g wire.GrantView
	status, err := c.call("POST", "/v1/grants/"+id+"/renew", nil, &g)
	if err != nil {
		if status == 410 || status == 403 || status == 404 {
			c.Forget(id)
		}
		return err
	}
	if err := checkGrantView(&g, false); err != nil {
		return err
	}
	if g.ID != id {
		return badReply("it renews grant %s, and the question was about %s", g.ID, id)
	}
	return writeAtomic(filepath.Join(dir, "key-cert.pub"), []byte(g.Certificate))
}

// Fresh makes sure the certificate for a grant has at least spare left, renewing if not.
func (c *Client) Fresh(id string, spare time.Duration) error {
	_, exp, err := c.certWindow(id)
	if err == nil && time.Until(exp) > spare {
		return nil
	}
	return c.Renew(id)
}

// Forget deletes the local key and certificate of a grant. Something that is not an id names no
// grant, and nothing is deleted for it.
func (c *Client) Forget(id string) {
	dir, err := c.grantDir(id)
	if err != nil {
		return
	}
	_ = os.RemoveAll(dir)
	_ = c.WriteSSHConfig()
}

// Release gives a grant back, or cancels a pending request. The id is checked before the broker
// is asked and before anything is deleted here.
func (c *Client) Release(id string) error {
	if !wire.ValidID(id) {
		return badID(id)
	}
	_, err := c.call("DELETE", "/v1/requests/"+id, nil, nil)
	c.Forget(id)
	return err
}

func (c *Client) Status() (*wire.GrantList, error) {
	var out wire.GrantList
	if _, err := c.call("GET", "/v1/grants", nil, &out); err != nil {
		return &out, err
	}
	for i := range out.Grants {
		if err := checkGrantView(&out.Grants[i], false); err != nil {
			return &wire.GrantList{}, err
		}
	}
	for i := range out.Pending {
		if err := checkRequestView(&out.Pending[i]); err != nil {
			return &wire.GrantList{}, err
		}
	}
	return &out, nil
}

func (c *Client) Scopes() ([]wire.Scope, error) {
	var out []wire.Scope
	if _, err := c.call("GET", "/v1/scopes", nil, &out); err != nil {
		return out, err
	}
	for _, s := range out {
		if !wire.ValidUser(s.User) {
			return nil, badReply("user name %q is not letters, digits, dot, dash and underscore", s.User)
		}
		for _, h := range s.Hosts {
			if !wire.ValidName(h) {
				return nil, badReply("server name %q is not letters, digits, dot, dash and underscore", h)
			}
		}
		for _, m := range s.Modes {
			if !wire.ValidName(m) {
				return nil, badReply("mode %q is not a mode", m)
			}
		}
	}
	return out, nil
}

// SSHConfigPath is the fragment to pass to `ssh -F` or to Include from ~/.ssh/config.
func (c *Client) SSHConfigPath() string { return filepath.Join(c.Home, "ssh_config") }

// WriteSSHConfig regenerates the fragment from the grants currently held.
func (c *Client) WriteSSHConfig() error { return writeSSHConfig(c.Home) }

// writeSSHConfig writes home/ssh_config from the certificate grants held in home and the enclave
// keys home knows about. It needs no enrolment key, so it also serves an account that only
// talks to a local agent running as a service.
//
// Every name, address, port, user and id it writes is checked here, just before it is written,
// whatever was checked when it arrived: the files it reads may be older than those checks, and
// a line break or a space in one of them would be a line of ssh's configuration. A server, user
// or key that fails is left out, and so is a server whose name the person uses for another place.
func writeSSHConfig(home string) error {
	sock := ResolveSocket(home)
	if strings.ContainsAny(home+sock, "\r\n") {
		return fmt.Errorf("the folder %q or the socket %q has a line break in its name; ssh's configuration cannot name it", home, sock)
	}
	type entry struct {
		addr  wire.HostAddr
		ids   []string
		pubs  []string // enclave keys installed on this host
		keys  []string // and their names
		users map[string]bool
	}
	hosts := map[string]*entry{}
	// at returns the entry for a server, or nil for one that must not be written.
	at := func(h wire.HostAddr) *entry {
		if wire.ValidHostAddr(h) != nil {
			return nil
		}
		e := hosts[h.Name]
		if e == nil {
			e = &entry{addr: h, users: map[string]bool{}}
			hosts[h.Name] = e
		}
		return e
	}
	for _, l := range grantsIn(home) {
		if !wire.ValidID(l.ID) || !wire.ValidUser(l.User) {
			continue
		}
		for _, h := range l.Hosts {
			if e := at(h); e != nil {
				e.ids = append(e.ids, l.ID)
				e.users[l.User] = true
			}
		}
	}
	// Hosts an enclave key is installed on are always listed: the key is offered through the
	// local agent, which has it only while a grant is live, so outside one the login just fails.
	for _, m := range knownKeys(home) {
		if !wire.ValidName(m.Name) || m.NoServers() {
			continue // a key for a cloud account, or one that signs files, is nothing ssh connects with
		}
		for _, h := range m.Hosts {
			e := at(h)
			if e == nil {
				continue
			}
			e.pubs = append(e.pubs, filepath.Join(home, "keys", m.Name+".pub"))
			e.keys = append(e.keys, m.Name)
			for _, u := range m.UsersOn(h) {
				if wire.ValidUser(u) {
					e.users[u] = true
				}
			}
		}
	}
	names := make([]string, 0, len(hosts))
	for n := range hosts {
		names = append(names, n)
	}
	sort.Strings(names)
	// A name that means another place on this Mac waits for a person's yes: see sshnames.go.
	addrs := make([]wire.HostAddr, 0, len(names))
	for _, n := range names {
		addrs = append(addrs, hosts[n].addr)
	}
	for _, h := range holdNames(home, addrs) {
		names = slices.DeleteFunc(names, func(n string) bool { return n == h.Name })
	}
	var b strings.Builder
	b.WriteString("# Generated by secondkey. Do not edit: it is rewritten as grants come and go.\n")
	for _, n := range names {
		e := hosts[n]
		fmt.Fprintf(&b, "\nHost %s\n  HostName %s\n  Port %d\n", n, e.addr.Address, e.addr.Port)
		if len(e.users) == 1 {
			for u := range e.users {
				fmt.Fprintf(&b, "  User %s\n", u)
			}
		}
		identityAgent := "none"
		if len(e.pubs) > 0 {
			identityAgent = sock
		}
		fmt.Fprintf(&b, "  HostKeyAlias %s\n  IdentitiesOnly yes\n  IdentityAgent %s\n", n, identityAgent)
		for _, p := range e.pubs {
			fmt.Fprintf(&b, "  IdentityFile %s\n", p)
		}
		for _, id := range e.ids {
			dir := filepath.Join(home, "grants", id)
			fmt.Fprintf(&b, "  IdentityFile %s\n  CertificateFile %s\n",
				filepath.Join(dir, "key"), filepath.Join(dir, "key-cert.pub"))
		}
		fmt.Fprintf(&b, "  UserKnownHostsFile %s\n  StrictHostKeyChecking accept-new\n", filepath.Join(home, "known_hosts"))
		// First in ~/.ssh/config, these win over any entry of the same name further down. With
		// the key locked, the login then ends with SecondKey's message, not a password prompt
		// or a key file from that other entry (IdentityFile lines add up across entries).
		b.WriteString("  PasswordAuthentication no\n  KbdInteractiveAuthentication no\n")
	}
	// With its keys locked, ssh to a host would say only that the agent refused. These lines run
	// a quick look at the local agent before each such ssh, which says which key is locked and
	// how to unlock it. They set nothing: the command always fails, so the block never applies.
	// Last in the file, since a Match block runs to the next Host or Match.
	if self, err := os.Executable(); err == nil && !strings.ContainsAny(self, "'\"%\r\n") {
		for _, n := range names {
			if e := hosts[n]; len(e.keys) > 0 && !strings.ContainsAny(sock, "'\"%\r\n") {
				fmt.Fprintf(&b, "\nMatch originalhost %s exec \"'%s' ssh-note --socket '%s' --host %s %s\"\n", n, self, sock, n, strings.Join(e.keys, " "))
			}
		}
	}
	return writeAtomic(filepath.Join(home, "ssh_config"), []byte(b.String()))
}

// For finds a held grant that covers a host, optionally for one user.
func (c *Client) For(host, user string) *Local {
	for _, l := range c.Grants() {
		if user != "" && l.User != user {
			continue
		}
		for _, h := range l.Hosts {
			if h.Name == host {
				return l
			}
		}
	}
	return nil
}
