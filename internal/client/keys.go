package client

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/BurntSushi/toml"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/secondkey-sh/secondkey/internal/enclave"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Enclave keys on the agent machine.
//
// keys/<name>.blob is the key as wrapped by this machine's chip: useless elsewhere, and useless
// here without the chip's password, which this machine keeps only half of (keys/<name>.half; see
// halves.go). keys/<name>.pub is the SSH public key, and keys/<name>.json is what the broker
// says the key opens.

// KeyMeta is what the client remembers about an enclave key it holds.
type KeyMeta struct {
	Name        string          `json:"name"`
	PublicKey   string          `json:"public_key"`
	Fingerprint string          `json:"fingerprint"`
	Hosts       []wire.HostAddr `json:"hosts"`
	// Users: every user the key logs in as. A server where it logs in as others names them.
	Users []string `json:"users"`
}

// UsersOn is the users the key logs in as on one of its servers.
func (m *KeyMeta) UsersOn(h wire.HostAddr) []string {
	if len(h.Users) > 0 {
		return h.Users
	}
	return m.Users
}

// UsersOnName is UsersOn for a server given by name; nil for a server the key does not have.
func (m *KeyMeta) UsersOnName(server string) []string {
	for _, h := range m.Hosts {
		if h.Name == server {
			return m.UsersOn(h)
		}
	}
	return nil
}

// Cloud says which cloud the key is for, as the broker describes it; "" for a key that logs in
// to servers (see wire/cloud.go).
func (m *KeyMeta) Cloud() string { return wire.CloudOfKey(m.Users, m.Hosts) }

// Signs is the namespaces the key signs files for, as the broker describes it; nil for a key
// that does anything else (see wire/signing.go).
func (m *KeyMeta) Signs() []string {
	if !wire.SignOfKey(m.Users, m.Hosts) {
		return nil
	}
	names := make([]string, len(m.Hosts))
	for i, h := range m.Hosts {
		names[i] = h.Name
	}
	return wire.SignNamespaces(names)
}

// NoServers says the key logs in nowhere: it is for a cloud account, or it signs files. Such a
// key has no place in ssh's files, and its "servers" are not asked or learned as servers are.
func (m *KeyMeta) NoServers() bool { return m.Cloud() != "" || m.Signs() != nil }

// keyPath is one of a key's files. A name that is not a key name gets a path in a folder that
// is never made, so nothing can be read, written or removed through it: the files of a key are
// always directly inside keys/, whoever names the key.
func (c *Client) keyPath(name, ext string) string {
	if !wire.ValidName(name) {
		return filepath.Join(c.Home, "keys", ".refused", "name."+ext)
	}
	return filepath.Join(c.Home, "keys", name+"."+ext)
}

func badKeyName(name string) error {
	return fmt.Errorf("%q is not a key name: use letters, digits, dot, dash and underscore, starting with a letter or a digit", name)
}

// ownKey reads the public key this machine wrote down when it made the key: the parsed key, its
// line without the comment, and its fingerprint. Whatever the broker says about a key held
// here, these are what the agent machine goes by.
func (c *Client) ownKey(name string) (pub ssh.PublicKey, line, fingerprint string, err error) {
	b, err := os.ReadFile(c.keyPath(name, "pub"))
	if err != nil {
		return nil, "", "", err
	}
	if pub, _, _, _, err = ssh.ParseAuthorizedKey(b); err != nil {
		return nil, "", "", err
	}
	return pub, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), ssh.FingerprintSHA256(pub), nil
}

// onePublicKey parses a line that must be one SSH public key and nothing else.
func onePublicKey(line string) (ssh.PublicKey, error) {
	if strings.ContainsAny(line, "\r\n") {
		return nil, errors.New("it is more than one line")
	}
	pub, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, errors.New("it is not an SSH public key")
	}
	if len(opts) > 0 || len(rest) > 0 {
		return nil, errors.New("it has more in it than a public key")
	}
	return pub, nil
}

// lineOptionsRE is the options a line for the servers may start with. Each only says what a login
// may do once it is in. The others can do more: command= runs a program of the broker's choice on
// the server at every login, environment= sets what a program there obeys, cert-authority lets in
// other keys. So the list is what may stand there, not what may not. The addresses are from
// brokers before 0.7.22, which named the Mac's own.
var lineOptionsRE = func() *regexp.Regexp {
	one := `(?:from="[0-9A-Fa-f.:/,]+"|(?i:restrict|verify-required|(?:no-)?(?:pty|user-rc|agent-forwarding|port-forwarding|x11-forwarding)))`
	return regexp.MustCompile(`^` + one + `(?:,` + one + `)*$`)
}()

// authorizedFor says whether an authorized_keys line lets in the key own and no other, and does
// nothing else on a server: one line, with no options but plain ones, whose key is own. It is
// compared as text, so that sshd cannot read in it what was not seen here.
func authorizedFor(line string, own ssh.PublicKey) bool {
	if own == nil || strings.ContainsFunc(line, unicode.IsControl) {
		return false
	}
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(own)))
	rest := line
	if !strings.HasPrefix(line, key) {
		var options string
		options, rest, _ = strings.Cut(line, " ")
		if !lineOptionsRE.MatchString(options) {
			return false
		}
	}
	after, ok := strings.CutPrefix(rest, key)
	return ok && (after == "" || after[0] == ' ')
}

// checkKeyList checks the broker's list of this agent's keys before any of it is used.
func checkKeyList(list *wire.KeyList) error {
	seen := map[string]bool{}
	for i := range list.Keys {
		k := &list.Keys[i]
		if !wire.ValidName(k.Name) {
			return badReply("key name %q is not letters, digits, dot, dash and underscore", k.Name)
		}
		if seen[k.Name] {
			return badReply("key %s is listed twice", k.Name)
		}
		seen[k.Name] = true
		if err := checkHostAddrs(k.Hosts, false); err != nil {
			return badReply("key %s: %v", k.Name, err)
		}
		for _, u := range k.Users {
			if !wire.ValidUser(u) {
				return badReply("key %s: user name %q is not letters, digits, dot, dash and underscore", k.Name, u)
			}
		}
		if k.PublicKey != "" {
			if _, err := onePublicKey(k.PublicKey); err != nil {
				return badReply("key %s: the public key is not usable: %v", k.Name, err)
			}
		}
	}
	return nil
}

// checkAgentKeys checks what the local agent says about its keys, before the user's side writes
// ssh's configuration from it. It is the broker's list one step later, and the agent may be
// older than these checks. A name, address, port, user or id of the wrong shape refuses the
// whole answer. A line for the servers' authorized_keys that is for another key, or would do
// more there than let this one in, is dropped from it, as the agent itself drops it.
func checkAgentKeys(keys []AgentKey) error {
	refused := func(format string, a ...any) error {
		return fmt.Errorf("the local agent's answer was refused: %s. Nothing was written from it. If the broker's policy file has this value, correct it there", fmt.Sprintf(format, a...))
	}
	for i := range keys {
		k := &keys[i]
		if !wire.ValidName(k.Name) {
			return refused("key name %q is not letters, digits, dot, dash and underscore", k.Name)
		}
		if err := checkHostAddrs(k.Hosts, false); err != nil {
			return refused("key %s: %v", k.Name, err)
		}
		for _, u := range k.Users {
			if !wire.ValidUser(u) {
				return refused("key %s: user name %q is not letters, digits, dot, dash and underscore", k.Name, u)
			}
		}
		for _, n := range k.Only {
			if !wire.ValidName(n) {
				return refused("key %s: server name %q is not letters, digits, dot, dash and underscore", k.Name, n)
			}
		}
		for _, id := range []string{k.Grant, k.Pending} {
			if id != "" && !wire.ValidID(id) {
				return refused("key %s: %q is not a request or grant id", k.Name, id)
			}
		}
		var pub ssh.PublicKey
		if k.PublicKey != "" {
			var err error
			if pub, err = onePublicKey(k.PublicKey); err != nil {
				return refused("key %s: the public key is not usable: %v", k.Name, err)
			}
		}
		// The line for the servers must let in this key and do nothing else.
		if k.Authorized != "" && !authorizedFor(k.Authorized, pub) {
			k.Authorized = ""
		}
	}
	return nil
}

// SystemSocket is where a local agent installed as a service listens.
const SystemSocket = "/Library/SecondKey/run/agent.sock"

// AgentSocket is where this local agent serves the ssh-agent protocol.
func (c *Client) AgentSocket() string {
	if c.Cfg.Socket != "" {
		return c.Cfg.Socket
	}
	return filepath.Join(c.Home, "agent.sock")
}

// ResolveSocket is where the commands and ssh find the local agent: SECONDKEY_AGENT_SOCK, then
// the service's socket if one is installed, then an agent run from home.
func ResolveSocket(home string) string {
	if s := os.Getenv("SECONDKEY_AGENT_SOCK"); s != "" {
		return s
	}
	if _, err := os.Stat(SystemSocket); err == nil {
		return SystemSocket
	}
	return filepath.Join(home, "agent.sock")
}

// knownKeys lists the enclave keys home has a description of: what the local agent last said
// they open. The keys themselves may live with an agent under another account.
func knownKeys(home string) []*KeyMeta {
	entries, _ := os.ReadDir(filepath.Join(home, "keys"))
	var out []*KeyMeta
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !wire.ValidName(name) {
			continue
		}
		var m KeyMeta
		if b, err := os.ReadFile(filepath.Join(home, "keys", e.Name())); err != nil || json.Unmarshal(b, &m) != nil || m.Name != name {
			continue
		}
		if _, err := os.Stat(filepath.Join(home, "keys", name+".pub")); err == nil {
			out = append(out, &m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// LocalKeys lists the enclave keys whose wrapped key is on this machine.
func (c *Client) LocalKeys() []*KeyMeta {
	entries, _ := os.ReadDir(filepath.Join(c.Home, "keys"))
	var out []*KeyMeta
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".blob")
		if !ok || !wire.ValidName(name) {
			continue
		}
		m := &KeyMeta{Name: name}
		if b, err := os.ReadFile(c.keyPath(name, "json")); err == nil {
			_ = json.Unmarshal(b, m)
		}
		m.Name = name
		// The description may have been written before what the broker sends was checked.
		m.Hosts = slices.DeleteFunc(m.Hosts, func(h wire.HostAddr) bool { return wire.ValidHostAddr(h) != nil })
		m.Users = slices.DeleteFunc(m.Users, func(u string) bool { return !wire.ValidUser(u) })
		if pub, err := os.ReadFile(c.keyPath(name, "pub")); err == nil {
			m.PublicKey = strings.TrimSpace(string(pub))
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// box returns the signer's key for unlock secrets. It is pinned: the first one seen is written
// to the config, and a different one later is refused, because the front end relays it and must
// not be able to swap in its own.
func (c *Client) box(list *wire.KeyList) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(list.Box)
	if err != nil || len(b) != sealbox.PublicKeySize {
		return nil, errors.New("the broker sent no usable box key")
	}
	switch c.Cfg.SignerBox {
	case list.Box:
	case "":
		c.Cfg.SignerBox = list.Box
		var cfg bytes.Buffer
		if err := toml.NewEncoder(&cfg).Encode(&c.Cfg); err != nil {
			return nil, err
		}
		if err := writeAtomic(filepath.Join(c.Home, "config.toml"), cfg.Bytes()); err != nil {
			return nil, err
		}
		fmt.Fprintf(os.Stderr, "secondkey: pinned the signer's box key %s (compare with `secondkey admin box-pub` on the broker)\n", list.Box)
	default:
		return nil, fmt.Errorf("the broker's box key (%s) is not the one pinned in config.toml (%s); refusing to send a secret to it", list.Box, c.Cfg.SignerBox)
	}
	return b, nil
}

// BrokerKeys asks the broker which enclave keys this agent has, and refreshes what the client
// remembers about the ones held here: which servers and users they are for. A reply with a
// name, address, port or user of the wrong shape is refused whole.
//
// Which key it is, the broker does not get to say. The public key and fingerprint remembered
// for a key held here are read from this machine's own .pub file; and the line for the
// servers' authorized_keys is dropped from the list unless it lets in exactly that key, so
// `secondkey key install` cannot be handed somebody else's.
// SetName tells the broker what the person calls this Mac, for their other Macs and this Mac's
// app to show. Empty takes the name away.
func (c *Client) SetName(name string) error {
	_, err := c.call("PUT", "/v1/name", wire.AgentName{Name: name}, nil)
	return err
}

func (c *Client) BrokerKeys() (*wire.KeyList, error) {
	return c.brokerKeysWithin(0)
}

// brokerKeysWithin is BrokerKeys for a caller that answers somebody who will not wait: after
// wait it is as if the broker were out of reach.
func (c *Client) brokerKeysWithin(wait time.Duration) (*wire.KeyList, error) {
	var list wire.KeyList
	if _, err := c.callWithin(wait, "GET", "/v1/keys", nil, &list); err != nil {
		return nil, err
	}
	if err := checkKeyList(&list); err != nil {
		return nil, err
	}
	changed := false
	for i := range list.Keys {
		k := &list.Keys[i]
		own, line, fp, ownErr := c.ownKey(k.Name)
		if k.Authorized != "" && !authorizedFor(k.Authorized, own) {
			if ownErr == nil {
				c.sayOnce("the broker's line for the servers' authorized_keys for key %s is not for this machine's key (%s) alone, or asks the servers for more than a login; it is not used. If the options of this key in the broker's policy were changed by hand, use only plain ones such as restrict,pty", k.Name, fp)
			}
			k.Authorized = ""
		}
		if _, err := os.Stat(c.keyPath(k.Name, "blob")); err != nil {
			continue
		}
		if k.Status != "unconfirmed" && k.Status != "missing" {
			c.keyInUse(k.Name)
		}
		if ownErr != nil {
			// A key with no readable .pub here: there is nothing of this machine's own to go by.
			line, fp = "", ""
		} else if theirs, err := onePublicKey(k.PublicKey); k.PublicKey != "" && (err != nil || !bytes.Equal(theirs.Marshal(), own.Marshal())) {
			c.sayOnce("the broker has another public key for key %s (%s) than the one made here (%s); this machine keeps its own", k.Name, k.Fingerprint, fp)
		}
		m := KeyMeta{Name: k.Name, PublicKey: line, Fingerprint: fp, Hosts: k.Hosts, Users: k.Users}
		b, _ := json.MarshalIndent(&m, "", " ")
		if old, _ := os.ReadFile(c.keyPath(k.Name, "json")); string(old) != string(b) {
			_ = writeAtomic(c.keyPath(k.Name, "json"), b)
			changed = true
		}
	}
	if changed {
		_ = c.WriteSSHConfig()
	}
	return &list, nil
}

// KeyCreate makes a key in this machine's Secure Enclave with a fresh password, splits it, hands
// the broker its half and keeps the other, and forgets the password. From then on this machine
// cannot use the key by itself.
func (c *Client) KeyCreate(name string, rotate bool) (*wire.KeyView, error) {
	if !wire.ValidName(name) {
		return nil, badKeyName(name)
	}
	if _, err := os.Stat(c.keyPath(name, "blob")); err == nil && !rotate {
		return nil, fmt.Errorf("key %q already exists here; use `secondkey key rotate %s` to replace it", name, name)
	}
	list, err := c.BrokerKeys()
	if err != nil {
		return nil, err
	}
	declared := false
	for _, k := range list.Keys {
		declared = declared || k.Name == name
	}
	if !declared {
		return nil, fmt.Errorf("no key %q is declared for this agent in the broker's policy file", name)
	}
	box, err := c.box(list)
	if err != nil {
		return nil, err
	}
	secret := make([]byte, enclave.SecretSize)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	defer clear(secret)
	blob, pub, err := enclave.Create(secret)
	if err != nil {
		return nil, err
	}
	// A second key under the same password, which never signs: what a cloud key keeps is
	// encrypted to it (cloud.go).
	boxBlob, boxPub, err := enclave.CreateBox(secret)
	if err != nil {
		return nil, err
	}
	brokerHalf, agentHalf, err := newHalves(secret)
	if err != nil {
		return nil, err
	}
	defer clear(brokerHalf)
	defer clear(agentHalf)
	sealed, err := sealbox.Seal(box, wire.EnrolInfo(c.Cfg.Agent, name), brokerHalf)
	if err != nil {
		return nil, err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	var v wire.KeyView
	if _, err := c.call("POST", "/v1/keys", wire.KeyCreate{
		Name: name, PublicKey: line, Sealed: base64.StdEncoding.EncodeToString(sealed), Rotate: rotate, Split: true,
	}, &v); err != nil {
		return nil, err
	}
	// Only now replace what is on disk: a refused upload must not destroy a working key.
	if err := os.MkdirAll(filepath.Join(c.Home, "keys"), 0o700); err != nil {
		return nil, err
	}
	if err := writeAtomic(c.keyPath(name, "blob"), blob); err != nil {
		return nil, err
	}
	// What was kept under the old key opened with the old key's password only.
	for _, ext := range []string{"sealed", "cloud"} {
		_ = os.Remove(c.keyPath(name, ext))
	}
	if err := writeAtomic(c.keyPath(name, "box"), boxBlob); err != nil {
		return nil, err
	}
	if err := writeAtomic(c.keyPath(name, "boxpub"), boxPub); err != nil {
		return nil, err
	}
	_ = os.Remove(c.keyPath(name, "half.new"))
	if err := writeAtomic(c.keyPath(name, "half"), agentHalf); err != nil {
		return nil, err
	}
	if err := writeAtomic(c.keyPath(name, "pub"), []byte(line+" secondkey-key-"+name+"\n")); err != nil {
		return nil, err
	}
	c.markKeyNew(name)
	_, _ = c.BrokerKeys()
	_ = c.WriteSSHConfig()
	// The person compares the code of this key with what the approval page shows. It is taken
	// from the key that was just made, not from the reply.
	status := v.Status
	if !wire.ValidName(status) {
		status = ""
	}
	return &wire.KeyView{Name: name, Agent: c.Cfg.Agent, Status: status, PublicKey: line, Fingerprint: ssh.FingerprintSHA256(pub)}, nil
}

// KeyDelete removes a key from this machine and from the broker. The wrapped key is the only
// copy, so deleting it destroys the key.
func (c *Client) KeyDelete(name string) error {
	if !wire.ValidName(name) {
		return badKeyName(name)
	}
	_, err := c.call("DELETE", "/v1/keys/"+name, nil, nil)
	var api *APIError
	if err != nil && !(errors.As(err, &api) && api.Status == 404) {
		return err
	}
	for _, ext := range []string{"blob", "half", "half.new", "pub", "json", "box", "boxpub", "sealed", "cloud", newKeyMark} {
		_ = os.Remove(c.keyPath(name, ext))
	}
	return c.WriteSSHConfig()
}

// NoteLocked is for ssh_config, before ssh uses one of keys: if the local agent at sock has none
// of them unlocked, it says so on stderr, with what to do. It never blocks ssh for long, and
// says nothing when the agent cannot be asked.
func NoteLocked(sock, host string, keys []string) {
	conn, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	list, err := agent.NewClient(conn).List()
	if err != nil {
		return
	}
	for _, k := range list {
		for _, n := range keys {
			if k.Comment == "secondkey-key-"+n {
				return
			}
		}
	}
	for _, m := range knownKeys(Home()) {
		if m.Name == keys[0] && wire.GitUsers(m.Users) {
			// The local agent asks by itself when git uses it (askonuse.go).
			fmt.Fprintf(os.Stderr, "secondkey: the key %s is locked. SecondKey asks you to unlock it for this app: "+
				"approve with Touch ID on this Mac, on the approval site or in the iPhone app. git waits up to two minutes.\n", keys[0])
			return
		}
	}
	if host != "" {
		fmt.Fprintf(os.Stderr, "secondkey: the key %s is locked. To unlock it for %s and connect, run this and approve:\n"+
			"  secondkey ssh %s\n", keys[0], host, host)
		return
	}
	fmt.Fprintf(os.Stderr, "secondkey: the key %s is locked. Unlock it first: run this, then approve:\n"+
		"  secondkey unlock %s --for 30m --reason \"what it is for\"\n", keys[0], keys[0])
}

// KeyServers is the names of the servers the key opens, as home last heard from the local agent.
func KeyServers(home, key string) []string {
	var out []string
	for _, m := range knownKeys(home) {
		if m.Name == key {
			for _, h := range m.Hosts {
				out = append(out, h.Name)
			}
		}
	}
	return out
}

// userSSHConfig is the person's own ~/.ssh/config.
func userSSHConfig() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(h, ".ssh", "config")
}

// includesUs says whether a line of an ssh config file includes home's ssh_config.
func includesUs(line, home string) bool {
	f := strings.Fields(line)
	if len(f) < 2 || !strings.EqualFold(f[0], "Include") {
		return false
	}
	own := filepath.Join(home, "ssh_config")
	for _, p := range f[1:] {
		if rest, ok := strings.CutPrefix(p, "~/"); ok {
			if h, err := os.UserHomeDir(); err == nil {
				p = filepath.Join(h, rest)
			}
		}
		if p == own {
			return true
		}
	}
	return false
}

// SSHConfigIncluded says whether ~/.ssh/config includes home's ssh_config, so that plain
// `ssh NAME` goes through it.
func SSHConfigIncluded(home string) bool {
	b, err := os.ReadFile(userSSHConfig())
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if includesUs(strings.TrimSpace(l), home) {
			return true
		}
	}
	return false
}

// SSHHint is how to reach a server through SecondKey: plain ssh when ~/.ssh/config includes
// SecondKey's file, otherwise with -F.
func SSHHint(home, server string) string {
	if SSHConfigIncluded(home) {
		return "ssh " + server
	}
	return "ssh -F " + filepath.Join(home, "ssh_config") + " " + server
}

// WithoutUs writes a copy of ~/.ssh/config without its Include of home's ssh_config, for ssh -F,
// so that a name SecondKey also uses reaches the server the person's own way. The copy sits
// beside the original, so that Include lines with relative paths still find their files. done
// removes it. With no ~/.ssh/config, or none that includes SecondKey, it returns "".
func WithoutUs(home string) (path string, done func(), err error) {
	orig := userSSHConfig()
	b, err := os.ReadFile(orig)
	if err != nil {
		return "", func() {}, nil
	}
	var keep []string
	found := false
	for _, l := range strings.Split(string(b), "\n") {
		if includesUs(strings.TrimSpace(l), home) {
			found = true
			continue
		}
		keep = append(keep, l)
	}
	if !found {
		return "", func() {}, nil
	}
	f, err := os.CreateTemp(filepath.Dir(orig), ".secondkey-install-*")
	if err != nil {
		return "", func() {}, err
	}
	name := f.Name()
	done = func() { os.Remove(name) }
	if _, err := f.WriteString(strings.Join(keep, "\n")); err != nil {
		f.Close()
		done()
		return "", func() {}, err
	}
	if err := f.Close(); err != nil {
		done()
		return "", func() {}, err
	}
	return name, done, nil
}
