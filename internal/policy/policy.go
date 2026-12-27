// Package policy loads and validates the policy file. Only the signer reads it.
package policy

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

const (
	ModeAuto    = "auto"
	ModeSession = "session"
	ModeCommand = "command"
	// ModeKey unlocks an enclave key on the agent machine. It is never a rule mode: keys are
	// declared with [[key]] and every unlock needs an approval.
	ModeKey = "key"

	MaxCommandBytesLimit = 16384
	MaxPrincipals        = 256

	// OnceDir is where a host records that a grant has run its command. host-setup creates one
	// subdirectory per user, owned by that user.
	OnceDir = "/var/lib/secondkey-once"
)

type Duration struct{ time.Duration }

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	d.Duration = v
	return err
}

type Policy struct {
	Broker    Broker         `toml:"broker"`
	Audit     Audit          `toml:"audit"`
	Notify    Notify         `toml:"notify"`
	Check     map[string]any `toml:"check"`
	Agents    []Agent        `toml:"agent"`
	Approvers []Approver     `toml:"approver"`
	Hosts     []Host         `toml:"host"`
	Rules     []Rule         `toml:"rule"`
	Keys      []Key          `toml:"key"`
}

type Broker struct {
	Listen          string   `toml:"listen"`
	PublicURL       string   `toml:"public_url"`
	PendingTTL      Duration `toml:"pending_ttl"`
	CertTTL         Duration `toml:"cert_ttl"`
	ViewSession     Duration `toml:"view_session"`
	MaxCommandBytes int      `toml:"max_command_bytes"`
	ReadUsers       []string `toml:"read_users"`
	Notify          []string `toml:"notify"`
	// Relay is the service that tells the iPhone app of a waiting unlock (wire.DefaultRelay
	// when not set). "off": no iPhone is told that way, and the front end calls no relay.
	Relay string `toml:"relay"`
	// Mailbox: whether the front end listens at the relay for the iPhone app's calls, so a
	// phone that cannot reach this Mac's address still reaches it. On when not set; "off":
	// the app works only where the phone reaches public_url. With relay "off" it is off too.
	Mailbox string `toml:"mailbox"`

	// Derived from public_url: what a passkey is bound to.
	Origin string `toml:"-"`
	RPID   string `toml:"-"`
}

// Notify configures where the front end announces a request that waits for approval. A
// notification carries fixed text and a link, never the agent's reason or command.
type Notify struct {
	Ntfy     *Ntfy     `toml:"ntfy"`
	Telegram *Telegram `toml:"telegram"`
}

// Telegram sends through a bot to one chat. The approver must have pressed Start in a chat with
// the bot, or the bot cannot write to them.
type Telegram struct {
	Token  string `toml:"token"`   // from @BotFather
	ChatID ChatID `toml:"chat_id"` // the approver's numeric chat id, or @channelname
	APIURL string `toml:"api_url"` // default https://api.telegram.org
}

// ChatID accepts a number or a string in the policy file.
type ChatID string

func (c *ChatID) UnmarshalTOML(v any) error {
	switch x := v.(type) {
	case int64:
		*c = ChatID(strconv.FormatInt(x, 10))
	case string:
		*c = ChatID(x)
	default:
		return fmt.Errorf("chat_id must be a number or a string")
	}
	return nil
}

var (
	telegramTokenRE = regexp.MustCompile(`^[0-9]{5,}:[A-Za-z0-9_-]{30,}$`)
	telegramChatRE  = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z0-9_]{5,})$`)
)

// Ntfy is a topic on an ntfy server (https://ntfy.sh or a self-hosted one).
type Ntfy struct {
	URL   string `toml:"url"`   // the topic URL, for example https://ntfy.sh/<hard-to-guess-name>
	Token string `toml:"token"` // optional access token for a protected topic
}

type Audit struct {
	Forward   []string `toml:"forward"`
	LocalOnly bool     `toml:"local_only"`
}

type Agent struct {
	Name            string   `toml:"name"`
	Pubkey          string   `toml:"pubkey"`
	SourceAddresses []string `toml:"source_addresses"`
	MaxPending      int      `toml:"max_pending"`
	MaxPerHour      int      `toml:"max_per_hour"`

	Key ssh.PublicKey `toml:"-"`
}

type Approver struct {
	Name string `toml:"name"`
}

type Host struct {
	Name    string   `toml:"name"`
	Address string   `toml:"address"`
	Port    int      `toml:"port"`
	Labels  []string `toml:"labels"`
}

type Rule struct {
	Agent  string   `toml:"agent"`
	Hosts  string   `toml:"hosts"`
	User   string   `toml:"user"`
	Modes  []string `toml:"modes"`
	MaxTTL Duration `toml:"max_ttl"`

	HostNames []string `toml:"-"`
}

// Key declares an enclave key: a long-lived SSH key in the agent machine's chip, usable only
// while an approved grant has released its unlock secret. One approval opens every host
// listed here, as the users named for it; the approver can allow fewer hosts.
//
// Users are the users on every host. A host that is logged in to as someone else is written
// with its user in hosts, as ssh writes it: "web1,web2,ubuntu@proxy". Such a host has only the
// users written with it.
type Key struct {
	Name   string   `toml:"name"`
	Agent  string   `toml:"agent"`
	Hosts  string   `toml:"hosts"`   // where the public key is installed
	Users  []string `toml:"users"`   // as which users, where hosts names none
	MaxTTL Duration `toml:"max_ttl"` // longest unlock
	// DefaultTTL: how long an unlock lasts when nobody asks for a time; zero, the program
	// that asks decides, as before there was this field.
	DefaultTTL Duration `toml:"default_ttl"`
	OpenOnly   bool     `toml:"open_only"` // only under a grant the approver opens
	// UntilLocked: an unlock a program asks for may last until it is locked, up to
	// wire.UntilLockedLongest, and lasts that long when nobody asks for a time. For the keys the
	// owner counts as lower risk; see Longest.
	UntilLocked bool   `toml:"until_locked"`
	Options     string `toml:"options"` // authorized_keys options besides from=; default restrict,pty

	HostNames []string `toml:"-"`
	// HostUsers: the hosts that hosts names users for, and those users, sorted.
	HostUsers map[string][]string `toml:"-"`
}

// Longest is the longest one unlock of the key may last: max_ttl, or for a key that stays
// unlocked until it is locked, wire.UntilLockedLongest. An unlock for any program of a key that
// does not stay unlocked lasts at most wire.AnyProgramLongest whatever this says (OpenLongest).
func (k *Key) Longest() time.Duration {
	if k.UntilLocked {
		return wire.UntilLockedLongest
	}
	return k.MaxTTL.Duration
}

// Usual is how long an unlock lasts when nobody asks for a time: default_ttl, or for a key that
// stays unlocked until it is locked, as long as it may. Zero: the program that asks decides.
func (k *Key) Usual() time.Duration {
	if k.UntilLocked {
		return wire.UntilLockedLongest
	}
	return k.DefaultTTL.Duration
}

// OpenLongest is the longest unlock for any program, such as one opened on the approval pages:
// never more than wire.AnyProgramLongest, except for a key that stays unlocked until it is
// locked, which may do so for any program too when that time is asked for. With no time asked
// such an unlock still ends within wire.AnyProgramLongest: the widest unlock is never the
// longest by itself.
func (k *Key) OpenLongest() time.Duration {
	if k.UntilLocked {
		return wire.UntilLockedLongest
	}
	return min(k.Longest(), wire.AnyProgramLongest)
}

// UsersOn is the users the key logs in as on one of its hosts.
func (k *Key) UsersOn(host string) []string {
	if u := k.HostUsers[host]; len(u) > 0 {
		return u
	}
	return k.Users
}

// KeyUsers is who the key logs in as on each of its hosts, as approvals state it.
func (k *Key) KeyUsers() *wire.KeyUsers {
	if len(k.HostNames) == 0 {
		return &wire.KeyUsers{All: k.Users}
	}
	return wire.NewKeyUsers(k.HostNames, k.UsersOn)
}

// splitHostUsers takes the users out of a key's hosts: "web1,ubuntu@proxy,admin@proxy" gives
// "web1,proxy,proxy" for Resolve, and ubuntu and admin for proxy. A label can carry a user too.
func splitHostUsers(hosts string) (plain string, users map[string][]string, err error) {
	var names []string
	for _, s := range strings.Split(hosts, ",") {
		s = strings.TrimSpace(s)
		user, host, at := strings.Cut(s, "@")
		if !at {
			names = append(names, s)
			continue
		}
		if !nameRE.MatchString(user) {
			return "", nil, fmt.Errorf("bad user %q in %q", user, s)
		}
		if users == nil {
			users = map[string][]string{}
		}
		users[host] = append(users[host], user)
		names = append(names, host)
	}
	return strings.Join(names, ","), users, nil
}

var keyOptionsRE = regexp.MustCompile(`^[a-z][a-z0-9,-]*$`)

// The shapes of names are in wire, where the agent machine checks them too.
var nameRE = wire.NameRE

// Load reads and validates a policy file. Warnings are settings that are accepted but not yet
// acted on by this build.
func Load(path string) (*Policy, []string, error) {
	var p Policy
	md, err := toml.DecodeFile(path, &p)
	if err != nil {
		return nil, nil, err
	}
	if und := md.Undecoded(); len(und) > 0 {
		return nil, nil, fmt.Errorf("unknown setting %q", und[0].String())
	}
	warn, err := p.validate()
	if err != nil {
		return nil, nil, err
	}
	return &p, warn, nil
}

func (p *Policy) validate() ([]string, error) {
	var warn []string
	b := &p.Broker
	if b.PendingTTL.Duration == 0 {
		b.PendingTTL.Duration = 10 * time.Minute
	}
	if b.CertTTL.Duration == 0 {
		b.CertTTL.Duration = 5 * time.Minute
	}
	if b.MaxCommandBytes == 0 {
		b.MaxCommandBytes = 2048
	}
	if b.CertTTL.Duration < time.Second || b.PendingTTL.Duration < time.Second {
		return nil, fmt.Errorf("[broker] cert_ttl and pending_ttl must be at least 1s")
	}
	if b.MaxCommandBytes < 1 || b.MaxCommandBytes > MaxCommandBytesLimit {
		return nil, fmt.Errorf("[broker] max_command_bytes must be between 1 and %d", MaxCommandBytesLimit)
	}
	for _, u := range b.ReadUsers {
		if u == "root" {
			return nil, fmt.Errorf("[broker] read_users must not contain root")
		}
		if !nameRE.MatchString(u) {
			return nil, fmt.Errorf("[broker] read_users: bad user name %q", u)
		}
	}
	if b.ViewSession.Duration < 0 {
		return nil, fmt.Errorf("[broker] view_session must not be negative (leave it out for 12h)")
	}
	if b.ViewSession.Duration == 0 {
		b.ViewSession.Duration = 12 * time.Hour
	}
	if b.PublicURL != "" {
		u, err := url.Parse(b.PublicURL)
		if err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
			return nil, fmt.Errorf("[broker] public_url must look like https://approve.example.com")
		}
		local := u.Hostname() == "localhost"
		if u.Scheme != "https" && !(u.Scheme == "http" && local) {
			return nil, fmt.Errorf("[broker] public_url must be https (passkeys need it); plain http is accepted for localhost only")
		}
		b.Origin, b.RPID = u.Scheme+"://"+u.Host, u.Hostname()
	}
	switch b.Relay {
	case "":
		b.Relay = wire.DefaultRelay
	case "off":
		b.Relay = ""
	default:
		u, err := url.Parse(b.Relay)
		if err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
			return nil, fmt.Errorf(`[broker] relay must look like https://relay.example.com, or be "off"`)
		}
		if u.Scheme != "https" && !(u.Scheme == "http" && wire.LoopbackHost(u.Hostname())) {
			return nil, fmt.Errorf("[broker] relay must be https; plain http is accepted for localhost only")
		}
		b.Relay = u.Scheme + "://" + u.Host
	}
	switch b.Mailbox {
	case "", "on":
		b.Mailbox = "on"
	case "off":
	default:
		return nil, fmt.Errorf(`[broker] mailbox is "on" or "off"`)
	}
	if b.Relay == "" {
		b.Mailbox = "off"
	}
	seen := map[string]bool{}
	for _, a := range p.Approvers {
		if !nameRE.MatchString(a.Name) || seen[a.Name] {
			return nil, fmt.Errorf("[[approver]] bad or repeated name %q", a.Name)
		}
		seen[a.Name] = true
	}
	if len(p.Approvers) > 0 && b.PublicURL == "" {
		return nil, fmt.Errorf("[broker] public_url is required when approvers are defined")
	}
	if len(p.Audit.Forward) == 0 && !p.Audit.LocalOnly {
		return nil, fmt.Errorf("[audit] set forward, or local_only = true to keep the log on the broker only")
	}
	if len(p.Audit.Forward) > 0 {
		warn = append(warn, "[audit] forward is accepted but log forwarding is not built yet")
	}
	for _, n := range b.Notify {
		switch n {
		case "ntfy":
			if p.Notify.Ntfy == nil || p.Notify.Ntfy.URL == "" {
				return nil, fmt.Errorf("[broker] notify lists ntfy but [notify.ntfy] url is not set")
			}
			u, err := url.Parse(p.Notify.Ntfy.URL)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || strings.Trim(u.Path, "/") == "" || u.RawQuery != "" {
				return nil, fmt.Errorf("[notify.ntfy] url must be a topic URL such as https://ntfy.sh/<topic>")
			}
			if u.Scheme == "http" {
				warn = append(warn, "[notify.ntfy] url is plain http; notifications travel unencrypted")
			}
			if b.PublicURL == "" {
				return nil, fmt.Errorf("[broker] public_url is required for notifications: they link to it")
			}
		case "telegram":
			t := p.Notify.Telegram
			if t == nil || t.Token == "" || t.ChatID == "" {
				return nil, fmt.Errorf("[broker] notify lists telegram but [notify.telegram] token and chat_id are not both set")
			}
			if !telegramTokenRE.MatchString(t.Token) {
				return nil, fmt.Errorf("[notify.telegram] token does not look like a bot token from @BotFather")
			}
			if !telegramChatRE.MatchString(string(t.ChatID)) {
				return nil, fmt.Errorf("[notify.telegram] chat_id must be a numeric chat id or @channelname")
			}
			if t.APIURL == "" {
				t.APIURL = "https://api.telegram.org"
			}
			if u, err := url.Parse(t.APIURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				return nil, fmt.Errorf("[notify.telegram] api_url must be an http(s) URL")
			}
			if b.PublicURL == "" {
				return nil, fmt.Errorf("[broker] public_url is required for notifications: they link to it")
			}
		case "slack", "webhook":
			return nil, fmt.Errorf("[broker] notify: %s is not built yet; ntfy and telegram are", n)
		default:
			return nil, fmt.Errorf("[broker] notify: unknown channel %q", n)
		}
	}
	if p.Notify.Telegram != nil && !slices.Contains(b.Notify, "telegram") {
		warn = append(warn, `[notify.telegram] is set but [broker] notify does not list "telegram", so nothing is sent`)
	}
	if p.Notify.Ntfy != nil && !slices.Contains(b.Notify, "ntfy") {
		warn = append(warn, `[notify.ntfy] is set but [broker] notify does not list "ntfy", so nothing is sent`)
	}
	if len(p.Check) > 0 {
		warn = append(warn, "[check] is accepted but the post-grant check is not built yet")
	}

	hosts := map[string]bool{}
	labels := map[string]bool{}
	for i := range p.Hosts {
		h := &p.Hosts[i]
		if !nameRE.MatchString(h.Name) {
			return nil, fmt.Errorf("[[host]] bad name %q", h.Name)
		}
		if hosts[h.Name] {
			return nil, fmt.Errorf("[[host]] %q is defined twice", h.Name)
		}
		hosts[h.Name] = true
		if h.Address == "" {
			return nil, fmt.Errorf("[[host]] %q needs an address", h.Name)
		}
		// The agent machine checks addresses against the same shape and refuses a whole reply
		// that has another, so one must not get as far as that.
		if !hostAddrRE.MatchString(h.Address) {
			return nil, fmt.Errorf("[[host]] %q: address %q is not a DNS name or an IP address (letters, digits, dot, dash, colon)", h.Name, h.Address)
		}
		// The agent machine refuses a whole list that has a port outside this, so a typo here
		// would stop every login. 0 or no port is 22.
		if h.Port < 0 || h.Port > 65535 {
			return nil, fmt.Errorf("[[host]] %q: port %d is not between 1 and 65535 (leave it out for 22)", h.Name, h.Port)
		}
		if h.Port == 0 {
			h.Port = 22
		}
		for _, l := range h.Labels {
			if !nameRE.MatchString(l) {
				return nil, fmt.Errorf("[[host]] %q: bad label %q", h.Name, l)
			}
			labels[l] = true
		}
	}

	agents := map[string]bool{}
	for i := range p.Agents {
		a := &p.Agents[i]
		if !nameRE.MatchString(a.Name) {
			return nil, fmt.Errorf("[[agent]] bad name %q", a.Name)
		}
		if agents[a.Name] {
			return nil, fmt.Errorf("[[agent]] %q is defined twice", a.Name)
		}
		agents[a.Name] = true
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(a.Pubkey))
		if err != nil {
			return nil, fmt.Errorf("[[agent]] %q: pubkey: %v", a.Name, err)
		}
		if key.Type() != ssh.KeyAlgoED25519 {
			return nil, fmt.Errorf("[[agent]] %q: pubkey must be ssh-ed25519", a.Name)
		}
		a.Key = key
		// Certificates carry these addresses, so an agent that gets certificates must name them.
		// An agent with enclave keys only may leave them out: its key cannot leave its chip, and
		// naming addresses adds a second check on the hosts, not the first.
		for j, s := range a.SourceAddresses {
			if !strings.Contains(s, "/") {
				ip, err := netip.ParseAddr(s)
				if err != nil {
					return nil, fmt.Errorf("[[agent]] %q: source_addresses: %v", a.Name, err)
				}
				a.SourceAddresses[j] = netip.PrefixFrom(ip, ip.BitLen()).String()
			} else if _, err := netip.ParsePrefix(s); err != nil {
				return nil, fmt.Errorf("[[agent]] %q: source_addresses: %v", a.Name, err)
			}
		}
		if a.MaxPending == 0 {
			a.MaxPending = 3
		}
		if a.MaxPerHour == 0 {
			a.MaxPerHour = 30
		}
	}

	shortest := time.Duration(0)
	for i := range p.Rules {
		r := &p.Rules[i]
		where := fmt.Sprintf("[[rule]] #%d", i+1)
		if !agents[r.Agent] {
			return nil, fmt.Errorf("%s: unknown agent %q", where, r.Agent)
		}
		if len(p.Agent(r.Agent).SourceAddresses) == 0 {
			return nil, fmt.Errorf("[[agent]] %q: source_addresses is required for an agent that has a [[rule]], because its certificates are tied to them", r.Agent)
		}
		if !nameRE.MatchString(r.User) {
			return nil, fmt.Errorf("%s: bad user %q", where, r.User)
		}
		if r.MaxTTL.Duration <= 0 {
			return nil, fmt.Errorf("%s: max_ttl is required", where)
		}
		if shortest == 0 || r.MaxTTL.Duration < shortest {
			shortest = r.MaxTTL.Duration
		}
		if len(r.Modes) == 0 {
			return nil, fmt.Errorf("%s: modes is required", where)
		}
		for _, m := range r.Modes {
			switch m {
			case ModeKey:
				return nil, fmt.Errorf("%s: key is not a rule mode; declare the key with [[key]], and every unlock needs an approval", where)
			case ModeSession, ModeCommand:
			case ModeAuto:
				if r.User == "root" {
					return nil, fmt.Errorf("%s: auto is not allowed for root", where)
				}
				if !slices.Contains(b.ReadUsers, r.User) {
					return nil, fmt.Errorf("%s: auto is only allowed for users in [broker] read_users, and %q is not one", where, r.User)
				}
			default:
				return nil, fmt.Errorf("%s: unknown mode %q", where, m)
			}
		}
		names, err := p.Resolve([]string{r.Hosts})
		if err != nil {
			return nil, fmt.Errorf("%s: %v", where, err)
		}
		r.HostNames = names
	}
	keys := map[string]bool{}
	for i := range p.Keys {
		k := &p.Keys[i]
		where := fmt.Sprintf("[[key]] %q", k.Name)
		if !nameRE.MatchString(k.Name) || keys[k.Name] {
			return nil, fmt.Errorf("[[key]] bad or repeated name %q", k.Name)
		}
		keys[k.Name] = true
		if !agents[k.Agent] {
			return nil, fmt.Errorf("%s: unknown agent %q", where, k.Agent)
		}
		if len(k.Users) == 0 {
			return nil, fmt.Errorf("%s: users is required", where)
		}
		for _, u := range k.Users {
			if !nameRE.MatchString(u) {
				return nil, fmt.Errorf("%s: bad user %q", where, u)
			}
		}
		sort.Strings(k.Users)
		if k.MaxTTL.Duration < time.Second {
			return nil, fmt.Errorf("%s: max_ttl is required", where)
		}
		if k.DefaultTTL.Duration < 0 || k.DefaultTTL.Duration > k.MaxTTL.Duration {
			return nil, fmt.Errorf("%s: default_ttl (%s) must be no longer than max_ttl (%s)", where, k.DefaultTTL.Duration, k.MaxTTL.Duration)
		}
		if k.Options == "" {
			k.Options = "restrict,pty"
		}
		if !keyOptionsRE.MatchString(k.Options) {
			return nil, fmt.Errorf("%s: options may only be plain authorized_keys flags such as restrict,pty", where)
		}
		plain, hostUsers, err := splitHostUsers(k.Hosts)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", where, err)
		}
		names, err := p.Resolve([]string{plain})
		if err != nil {
			return nil, fmt.Errorf("%s: %v", where, err)
		}
		k.HostNames = names
		// A user written with a label is for every host that has the label.
		k.HostUsers = nil
		for sel, users := range hostUsers {
			hosts, err := p.Resolve([]string{sel})
			if err != nil {
				return nil, fmt.Errorf("%s: %v", where, err)
			}
			for _, h := range hosts {
				if k.HostUsers == nil {
					k.HostUsers = map[string][]string{}
				}
				k.HostUsers[h] = append(k.HostUsers[h], users...)
			}
		}
		for h, users := range k.HostUsers {
			sort.Strings(users)
			k.HostUsers[h] = slices.Compact(users)
		}
		if len(p.Approvers) == 0 {
			return nil, fmt.Errorf("%s: a key needs at least one [[approver]]", where)
		}
	}
	if shortest > 0 && b.CertTTL.Duration > shortest {
		return nil, fmt.Errorf("[broker] cert_ttl (%s) is longer than the shortest rule max_ttl (%s)", b.CertTTL.Duration, shortest)
	}
	return warn, nil
}

func (p *Policy) Agent(name string) *Agent {
	for i := range p.Agents {
		if p.Agents[i].Name == name {
			return &p.Agents[i]
		}
	}
	return nil
}

// WithExtra returns the policy with hosts added to keys from outside the policy file: the ones
// an approver added on the pages. The file wins: a host it already names is left as it is.
func (p *Policy) WithExtra(extra map[string][]Host) *Policy {
	out := *p
	out.Hosts = slices.Clone(p.Hosts)
	out.Keys = slices.Clone(p.Keys)
	for i := range out.Keys {
		k := &out.Keys[i]
		names := slices.Clone(k.HostNames)
		for _, h := range extra[k.Name] {
			if existing := out.Host(h.Name); existing == nil {
				if h.Port == 0 {
					h.Port = 22
				}
				out.Hosts = append(out.Hosts, h)
			}
			if !slices.Contains(names, h.Name) {
				names = append(names, h.Name)
			}
		}
		sort.Strings(names)
		k.HostNames = names
	}
	return &out
}

// ValidHost says whether a host added from outside the policy file is well formed.
func ValidHost(h Host) error {
	if !nameRE.MatchString(h.Name) {
		return fmt.Errorf("bad host name %q: use letters, digits, dot, dash and underscore", h.Name)
	}
	if !hostAddrRE.MatchString(h.Address) {
		return fmt.Errorf("%s: bad address %q", h.Name, h.Address)
	}
	if h.Port < 0 || h.Port > 65535 {
		return fmt.Errorf("%s: bad port %d", h.Name, h.Port)
	}
	return nil
}

var hostAddrRE = wire.AddressRE

func (p *Policy) Key(name string) *Key {
	for i := range p.Keys {
		if p.Keys[i].Name == name {
			return &p.Keys[i]
		}
	}
	return nil
}

func (p *Policy) HasApprover(name string) bool {
	for _, a := range p.Approvers {
		if a.Name == name {
			return true
		}
	}
	return false
}

func (p *Policy) Host(name string) *Host {
	for i := range p.Hosts {
		if p.Hosts[i].Name == name {
			return &p.Hosts[i]
		}
	}
	return nil
}

// Resolve turns host names and "label:<name>" selectors into a sorted list of host names.
func (p *Policy) Resolve(selectors []string) ([]string, error) {
	set := map[string]bool{}
	for _, raw := range selectors {
		for _, s := range strings.Split(raw, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if l, ok := strings.CutPrefix(s, "label:"); ok {
				n := 0
				for _, h := range p.Hosts {
					if slices.Contains(h.Labels, l) {
						set[h.Name] = true
						n++
					}
				}
				if n == 0 {
					return nil, fmt.Errorf("no host has label %q", l)
				}
				continue
			}
			if p.Host(s) == nil {
				return nil, fmt.Errorf("unknown host %q", s)
			}
			set[s] = true
		}
	}
	if len(set) == 0 {
		return nil, fmt.Errorf("no hosts given")
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	sort.Strings(out)
	return out, nil
}

// Cover reports the longest duration the rules allow for this agent, user and mode on every one
// of the hosts. Rules are default-deny: a host no rule covers makes the whole request fail.
func (p *Policy) Cover(agent, user, mode string, hosts []string) (time.Duration, error) {
	var limit time.Duration
	for _, h := range hosts {
		var best time.Duration
		for _, r := range p.Rules {
			if r.Agent == agent && r.User == user && slices.Contains(r.Modes, mode) && slices.Contains(r.HostNames, h) {
				best = max(best, r.MaxTTL.Duration)
			}
		}
		if best == 0 {
			return 0, fmt.Errorf("no rule allows %s as %s on %s", mode, user, h)
		}
		if limit == 0 || best < limit {
			limit = best
		}
	}
	return limit, nil
}

// DefaultTTL is the duration used when a request does not ask for one.
func DefaultTTL(mode string) time.Duration {
	switch mode {
	case ModeAuto:
		return time.Hour
	case ModeCommand:
		return 10 * time.Minute
	}
	return 2 * time.Hour
}

// CommandUsersOn lists the users that command-mode rules allow on a host.
func (p *Policy) CommandUsersOn(host string) []string {
	set := map[string]bool{}
	for _, r := range p.Rules {
		if slices.Contains(r.HostNames, host) && slices.Contains(r.Modes, ModeCommand) {
			set[r.User] = true
		}
	}
	out := make([]string, 0, len(set))
	for u := range set {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

// UsersOn lists the users any rule allows on a host, for host setup.
func (p *Policy) UsersOn(host string) []string {
	set := map[string]bool{}
	for _, r := range p.Rules {
		if slices.Contains(r.HostNames, host) {
			set[r.User] = true
		}
	}
	out := make([]string, 0, len(set))
	for u := range set {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}
