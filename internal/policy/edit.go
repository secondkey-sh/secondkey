package policy

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/ownfile"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Editing the policy file by command, so that a person adds and removes keys without opening the
// file. The edits work on whole [[...]] blocks of text, so comments and layout a person wrote stay
// as they are, and every edit is checked with Load before it replaces the file.

// NewServer is a server for a key being added. Address empty means a host the policy has already.
type NewServer struct {
	Name    string
	Address string
	Port    int
	// Users: who the key logs in as on this server, when not the key's own users.
	Users []string
}

// entries is how the server is written in a key's hosts, for a key with these users of its
// own: its name, or user@name for each user where they differ.
func (s NewServer) entries(keyUsers []string) ([]string, error) {
	for _, u := range s.Users {
		if !userRE.MatchString(u) {
			return nil, fmt.Errorf("bad user name %q for %s", u, s.Name)
		}
	}
	if len(s.Users) == 0 || sameUsers(s.Users, keyUsers) {
		return []string{s.Name}, nil
	}
	users := slices.Clone(s.Users)
	slices.Sort(users)
	var out []string
	for _, u := range slices.Compact(users) {
		out = append(out, u+"@"+s.Name)
	}
	return out, nil
}

func sameUsers(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

// NewKey is a key to declare in the policy.
type NewKey struct {
	Name    string
	Agent   string // empty: the policy's only agent
	Servers []NewServer
	Users   []string
	MaxTTL  time.Duration // zero: 2h
	// DefaultTTL: how long an unlock lasts when nobody asks for a time; zero writes none.
	DefaultTTL time.Duration
}

// ParseServers reads "web1=203.0.113.10 nas=192.168.1.20:2222 ibvm": name=address[:port] for a
// new server, a bare name for one the policy has already. Commas work as separators too. A
// server the key logs in to as another user than the rest is written with it: ubuntu@proxy=...
func ParseServers(s string) ([]NewServer, error) {
	var out []NewServer
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == ',' }) {
		name, rest, hasAddr := strings.Cut(f, "=")
		sv := NewServer{Port: 22}
		if user, host, at := strings.Cut(name, "@"); at {
			if !userRE.MatchString(user) {
				return nil, fmt.Errorf("bad user name in %q", f)
			}
			name, sv.Users = host, []string{user}
		}
		sv.Name = name
		if hasAddr {
			sv.Address = rest
			if a, p, ok := strings.Cut(rest, ":"); ok && !strings.Contains(p, ":") {
				port, err := strconv.Atoi(p)
				if err != nil || port < 1 || port > 65535 {
					return nil, fmt.Errorf("bad port in %q", f)
				}
				sv.Address, sv.Port = a, port
			}
			if sv.Address == "" {
				return nil, fmt.Errorf("no address in %q; write name=address", f)
			}
		}
		if !nameRE.MatchString(sv.Name) {
			return nil, fmt.Errorf("bad server name %q: use letters, digits, dot, dash and underscore", sv.Name)
		}
		out = append(out, sv)
	}
	if len(out) == 0 {
		return nil, errors.New("no servers given")
	}
	return out, nil
}

var userRE = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)

// AddKey declares a key, and the servers that are new, at the end of the policy file at path.
func AddKey(path string, k NewKey) error {
	cur, _, err := Load(path)
	if err != nil {
		return fmt.Errorf("the policy file as it is now: %w", err)
	}
	if !nameRE.MatchString(k.Name) {
		return fmt.Errorf("bad key name %q: use letters, digits, dot, dash and underscore", k.Name)
	}
	if cur.Key(k.Name) != nil {
		return fmt.Errorf("there is already a key called %q", k.Name)
	}
	if k.Agent == "" {
		if len(cur.Agents) != 1 {
			return errors.New("the policy has more than one agent: say which one the key is for")
		}
		k.Agent = cur.Agents[0].Name
	}
	if len(k.Users) == 0 {
		return errors.New("say which users the key logs in as")
	}
	for _, u := range k.Users {
		if !userRE.MatchString(u) {
			return fmt.Errorf("bad user name %q", u)
		}
	}
	if k.MaxTTL == 0 {
		k.MaxTTL = 2 * time.Hour
	}
	if err := checkTimes(k.MaxTTL, k.DefaultTTL); err != nil {
		return err
	}
	var b strings.Builder
	var names []string
	for _, s := range k.Servers {
		entries, err := s.entries(k.Users)
		if err != nil {
			return err
		}
		names = append(names, entries...)
		h := cur.Host(s.Name)
		switch {
		case h != nil && s.Address != "" && (s.Address != h.Address || s.Port != h.Port):
			return fmt.Errorf("%s is already in the policy as %s:%d; give just the name, or pick another name", s.Name, h.Address, h.Port)
		case h != nil:
			continue
		case s.Address == "":
			return fmt.Errorf("%s is not in the policy yet; write it as %s=address", s.Name, s.Name)
		}
		fmt.Fprintf(&b, "\n[[host]]\nname    = %q\naddress = %q\nport    = %d\n", s.Name, s.Address, s.Port)
	}
	if len(names) == 0 {
		return errors.New("a key needs at least one server")
	}
	quoted := make([]string, len(k.Users))
	for i, u := range k.Users {
		quoted[i] = strconv.Quote(u)
	}
	fmt.Fprintf(&b, "\n# The key %q opens these servers as these users, only after you approve an unlock,\n"+
		"# and for at most max_ttl each time. open_only = true allows it only in an unlock you start.\n"+
		"# until_locked = true lets an unlock a program asks for last until you lock it, at most 7 days.\n"+
		"# A server written user@server is logged in to as that user and not as the users below.\n"+
		"[[key]]\nname    = %q\nagent   = %q\nhosts   = %q\nusers   = [%s]\nmax_ttl = %q\n",
		k.Name, k.Name, k.Agent, strings.Join(names, ","), strings.Join(quoted, ", "), durationText(k.MaxTTL))
	if k.DefaultTTL > 0 {
		fmt.Fprintf(&b, "default_ttl = %q\n", durationText(k.DefaultTTL))
	}
	old, _, err := ownfile.Read(path)
	if err != nil {
		return err
	}
	text := strings.TrimRight(string(old), "\n") + "\n" + b.String()
	return replaceChecked(path, text)
}

// RemoveKey takes a key out of the policy file at path, with the hosts that only it used. It
// returns the names of the hosts it took out.
func RemoveKey(path, name string) ([]string, error) {
	cur, _, err := Load(path)
	if err != nil {
		return nil, fmt.Errorf("the policy file as it is now: %w", err)
	}
	k := cur.Key(name)
	if k == nil {
		return nil, fmt.Errorf("there is no key called %q in the policy", name)
	}
	var orphans []string
	for _, h := range k.HostNames {
		used := false
		for _, o := range cur.Keys {
			used = used || (o.Name != name && slices.Contains(o.HostNames, h))
		}
		for _, r := range cur.Rules {
			used = used || slices.Contains(r.HostNames, h)
		}
		if !used {
			orphans = append(orphans, h)
		}
	}
	old, _, err := ownfile.Read(path)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(old), "\n")
	drop := func(b block) bool {
		switch b.header {
		case "[[key]]":
			return b.name == name
		case "[[host]]":
			return slices.Contains(orphans, b.name)
		}
		return false
	}
	var out []string
	for _, b := range blocks(lines) {
		if !drop(b) {
			out = append(out, lines[b.start:b.end]...)
		}
	}
	text := strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
	return orphans, replaceChecked(path, text)
}

type block struct {
	header     string // "[[key]]", "[broker]", or "" for the lines before the first header
	name       string // the value of name = "..." in the block
	start, end int    // lines [start, end), the comment lines just above the header included
}

var (
	headerRE   = regexp.MustCompile(`^\s*\[\[?\s*([A-Za-z0-9_.-]+)\s*\]\]?\s*(#.*)?$`)
	nameLineRE = regexp.MustCompile(`^\s*name\s*=\s*"([^"]*)"`)
)

// blocks splits the file into its header blocks, after the lines before the first header.
// Comment lines directly above a header belong to that header's block, so they go with it.
func blocks(lines []string) []block {
	type hdr struct{ at, start int }
	var hs []hdr
	for i, l := range lines {
		if !headerRE.MatchString(l) {
			continue
		}
		s := i
		for s > 0 && strings.HasPrefix(strings.TrimSpace(lines[s-1]), "#") {
			s--
		}
		if len(hs) > 0 && s <= hs[len(hs)-1].at {
			s = i
		}
		hs = append(hs, hdr{i, s})
	}
	first := len(lines)
	if len(hs) > 0 {
		first = hs[0].start
	}
	out := []block{{start: 0, end: first}}
	for j, h := range hs {
		end := len(lines)
		if j+1 < len(hs) {
			end = hs[j+1].start
		}
		head := strings.ReplaceAll(strings.TrimSpace(strings.SplitN(lines[h.at], "#", 2)[0]), " ", "")
		b := block{header: head, start: h.start, end: end}
		for _, l := range lines[h.at+1 : end] {
			if m := nameLineRE.FindStringSubmatch(l); m != nil {
				b.name = m[1]
				break
			}
		}
		out = append(out, b)
	}
	return out
}

// AddAgent declares one more agent machine: a Mac whose local agent may talk to this broker.
// It says whether the file changed; an agent already there with this key changes nothing.
func AddAgent(path, name, pubkey string) (bool, error) {
	cur, _, err := Load(path)
	if err != nil {
		return false, fmt.Errorf("the policy file as it is now: %w", err)
	}
	if !nameRE.MatchString(name) {
		return false, fmt.Errorf("%q is not a name for an agent: letters, digits, dots, dashes and underscores", name)
	}
	key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(pubkey))
	if err != nil || len(rest) > 0 || key.Type() != ssh.KeyAlgoED25519 {
		return false, errors.New("the agent's key is one line that starts with ssh-ed25519, as `secondkey agent-info` prints it on that Mac")
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	if a := cur.Agent(name); a != nil {
		if a.Key != nil && bytes.Equal(a.Key.Marshal(), key.Marshal()) {
			return false, nil
		}
		return false, fmt.Errorf("the policy already has an agent called %q, with another key. Choose another name, or take the old entry out of %s first", name, path)
	}
	for _, a := range cur.Agents {
		if a.Key != nil && bytes.Equal(a.Key.Marshal(), key.Marshal()) {
			return false, fmt.Errorf("that key is the agent %q already", a.Name)
		}
	}
	old, _, err := ownfile.Read(path)
	if err != nil {
		return false, err
	}
	text := strings.TrimRight(string(old), "\n") + "\n\n[[agent]]\nname   = " + strconv.Quote(name) + "\npubkey = " + strconv.Quote(line) + "\n"
	return true, replaceChecked(path, text)
}

// replaceChecked writes text next to path, checks it with Load, and only then puts it in place,
// with the old file's owner and mode. Root runs this in a folder that is the signer's: see ownfile.
func replaceChecked(path, text string) error {
	_, st, err := ownfile.Read(path)
	if err != nil {
		return err
	}
	return ownfile.Replace(path, []byte(text), st.Mode(), st, func(tmp string) error {
		if _, _, err := Load(tmp); err != nil {
			return fmt.Errorf("the change would make the policy invalid, so nothing was changed: %w", err)
		}
		return nil
	})
}

func durationText(d time.Duration) string {
	switch {
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return d.String()
}

var sourceLineRE = regexp.MustCompile(`^(\s*source_addresses\s*=\s*\[)([^\]]*)(\]\s*(#.*)?)$`)

// AllowFrom adds an address to an agent's source_addresses, so that the authorized_keys lines of
// its keys accept it: for a server that sees the agent machine from another address than the
// ones listed, for example through a router. agent empty means the policy's only agent. It says
// whether the file changed: an address the list covers already is not added again.
func AllowFrom(path, agent, addr string) (bool, error) {
	cur, _, err := Load(path)
	if err != nil {
		return false, fmt.Errorf("the policy file as it is now: %w", err)
	}
	if agent == "" {
		if len(cur.Agents) != 1 {
			return false, errors.New("the policy has more than one agent: say which one with --agent NAME")
		}
		agent = cur.Agents[0].Name
	}
	a := cur.Agent(agent)
	if a == nil {
		return false, fmt.Errorf("there is no agent called %q in the policy", agent)
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return false, fmt.Errorf("%q is not an IP address", addr)
	}
	for _, s := range a.SourceAddresses {
		if p, err := netip.ParsePrefix(s); err == nil && p.Contains(ip) {
			return false, nil
		}
	}
	old, _, err := ownfile.Read(path)
	if err != nil {
		return false, err
	}
	lines := strings.Split(string(old), "\n")
	for _, b := range blocks(lines) {
		if b.header != "[[agent]]" || b.name != agent {
			continue
		}
		at := -1
		for i := b.start; i < b.end; i++ {
			if strings.HasPrefix(strings.TrimSpace(lines[i]), "source_addresses") {
				at = i
			}
		}
		quoted := strconv.Quote(ip.String())
		switch {
		case at < 0:
			// No list: the agent is allowed from anywhere, which the check above has seen.
			return false, nil
		case sourceLineRE.MatchString(lines[at]):
			m := sourceLineRE.FindStringSubmatch(lines[at])
			list := strings.TrimSpace(m[2])
			if list != "" {
				list = strings.TrimRight(list, ", ") + ", "
			}
			lines[at] = m[1] + list + quoted + m[3]
		default:
			return false, fmt.Errorf("source_addresses for %q spans several lines; add %s to it by hand", agent, quoted)
		}
		return true, replaceChecked(path, strings.Join(lines, "\n"))
	}
	return false, fmt.Errorf("could not find the [[agent]] block for %q in the file", agent)
}

// The times a command may set for a key. Longer than a day is for the policy file, by hand.
const (
	ShortestUnlock = time.Minute
	LongestUnlock  = 24 * time.Hour
)

func checkTimes(max, usual time.Duration) error {
	if max < ShortestUnlock || max > LongestUnlock {
		return fmt.Errorf("the longest unlock must be between %s and %s, not %s", durationText(ShortestUnlock), durationText(LongestUnlock), durationText(max))
	}
	if usual != 0 && (usual < ShortestUnlock || usual > max) {
		return fmt.Errorf("the usual unlock must be between %s and the longest one, %s; not %s", durationText(ShortestUnlock), durationText(max), durationText(usual))
	}
	return nil
}

var (
	maxTTLLineRE     = regexp.MustCompile(`^(\s*max_ttl\s*=\s*)"[^"]*"(.*)$`)
	defaultTTLLineRE = regexp.MustCompile(`^\s*default_ttl\s*=`)
)

// SetTimes changes how long the key called name may be unlocked: max, the longest one unlock
// may last; usual, how long one lasts when nobody asks for a time, or zero for none. Every unlock
// still needs an approval that shows and signs its time; these only bound and prefill it.
func SetTimes(path, name string, max, usual time.Duration) error {
	cur, _, err := Load(path)
	if err != nil {
		return fmt.Errorf("the policy file as it is now: %w", err)
	}
	if cur.Key(name) == nil {
		return fmt.Errorf("there is no key called %q in the policy", name)
	}
	if err := checkTimes(max, usual); err != nil {
		return err
	}
	old, _, err := ownfile.Read(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(old), "\n")
	for _, b := range blocks(lines) {
		if b.header != "[[key]]" || b.name != name {
			continue
		}
		at := -1
		var out []string
		out = append(out, lines[:b.start]...)
		for i := b.start; i < b.end; i++ {
			switch {
			case defaultTTLLineRE.MatchString(lines[i]):
				continue // written again below, or left out
			case maxTTLLineRE.MatchString(lines[i]):
				m := maxTTLLineRE.FindStringSubmatch(lines[i])
				out = append(out, m[1]+strconv.Quote(durationText(max))+m[2])
				at = len(out)
			default:
				out = append(out, lines[i])
			}
		}
		if at < 0 {
			return fmt.Errorf("could not find the max_ttl line of key %s in the policy file; change it there by hand", name)
		}
		if usual > 0 {
			out = slices.Insert(out, at, "default_ttl = "+strconv.Quote(durationText(usual)))
		}
		out = append(out, lines[b.end:]...)
		return replaceChecked(path, strings.Join(out, "\n"))
	}
	return fmt.Errorf("could not find key %s in the policy file", name)
}

// keyBlockLines finds the [[key]] block of the key called name in lines.
func keyBlockLines(lines []string, name string) (block, bool) {
	for _, b := range blocks(lines) {
		if b.header == "[[key]]" && b.name == name {
			return b, true
		}
	}
	return block{}, false
}

var (
	openOnlyLineRE    = regexp.MustCompile(`^\s*open_only\s*=`)
	untilLockedLineRE = regexp.MustCompile(`^\s*until_locked\s*=`)
)

// SetOpenOnly says whether the key called name may be unlocked only from the approval pages
// (true), or also when the Mac or its agent asks (false). Either way every unlock is approved
// with a passkey or Touch ID; turning it off lets the Mac ask, which it could not before.
func SetOpenOnly(path, name string, on bool) error {
	return setKeyFlag(path, name, "open_only", openOnlyLineRE, on, nil)
}

// SetUntilLocked says whether an unlock of the key called name that a program asks for may last
// until it is locked, for at most wire.UntilLockedLongest, rather than for the key's times. Every
// unlock is still approved, with its time shown; one for any program still lasts at most a day.
// A key that signs files is refused: such an unlock is to be given back as soon as the files are
// signed.
func SetUntilLocked(path, name string, on bool) error {
	return setKeyFlag(path, name, "until_locked", untilLockedLineRE, on, func(k *Key) error {
		if on && wire.SignOf(k.Users, k.HostNames) {
			return fmt.Errorf("key %s signs files, and an unlock of it is given back as soon as they are signed; it does not stay unlocked", k.Name)
		}
		return nil
	})
}

// setKeyFlag writes "field = true" as the last setting of the key's block, or takes it out.
func setKeyFlag(path, name, field string, lineRE *regexp.Regexp, on bool, check func(*Key) error) error {
	cur, _, err := Load(path)
	if err != nil {
		return fmt.Errorf("the policy file as it is now: %w", err)
	}
	k := cur.Key(name)
	if k == nil {
		return fmt.Errorf("there is no key called %q in the policy", name)
	}
	if check != nil {
		if err := check(k); err != nil {
			return err
		}
	}
	old, _, err := ownfile.Read(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(old), "\n")
	b, ok := keyBlockLines(lines, name)
	if !ok {
		return fmt.Errorf("could not find key %s in the policy file", name)
	}
	var out []string
	out = append(out, lines[:b.start]...)
	last := -1 // where the block's last setting is in out
	for i := b.start; i < b.end; i++ {
		l := strings.TrimSpace(lines[i])
		if lineRE.MatchString(lines[i]) {
			continue // written again below, or left out
		}
		out = append(out, lines[i])
		if l != "" && !strings.HasPrefix(l, "#") {
			last = len(out)
		}
	}
	if on {
		if last < 0 {
			return fmt.Errorf("could not find the settings of key %s in the policy file; change it there by hand", name)
		}
		out = slices.Insert(out, last, field+" = true")
	}
	out = append(out, lines[b.end:]...)
	return replaceChecked(path, strings.Join(out, "\n"))
}

var usersLineRE = regexp.MustCompile(`^(\s*users\s*=\s*)\[[^\]]*\](.*)$`)

// SetUsers changes who the key called name logs in as, on the servers its hosts do not name a
// user for: a server written user@server keeps its own. The servers accept the key for a new
// user only once its line is put there again, which is the person's step, not root's.
//
// A key for git hosts or an AWS account has the one user that marks it, so it is refused, and
// no key may be given only that user.
func SetUsers(path, name string, users []string) error {
	cur, _, err := Load(path)
	if err != nil {
		return fmt.Errorf("the policy file as it is now: %w", err)
	}
	k := cur.Key(name)
	if k == nil {
		return fmt.Errorf("there is no key called %q in the policy", name)
	}
	if err := fixedUsers(k); err != nil {
		return err
	}
	users = slices.Clone(users)
	slices.Sort(users)
	users = slices.Compact(users)
	if len(users) == 0 {
		return errors.New("say which users the key logs in as")
	}
	for _, u := range users {
		if !userRE.MatchString(u) {
			return fmt.Errorf("bad user name %q", u)
		}
	}
	if len(users) == 1 && (users[0] == wire.GitUser || users[0] == wire.SignUser || users[0] == wire.AWSUser || users[0] == wire.AzureUser || users[0] == wire.DigitalOceanUser) {
		return fmt.Errorf("%s alone is the user of a key for git hosts, for a cloud account or for signing files; such a key is made with secondkey git add, aws add, azure add, digitalocean add or sign add", users[0])
	}
	old, _, err := ownfile.Read(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(old), "\n")
	b, ok := keyBlockLines(lines, name)
	if !ok {
		return fmt.Errorf("could not find key %s in the policy file", name)
	}
	quoted := make([]string, len(users))
	for i, u := range users {
		quoted[i] = strconv.Quote(u)
	}
	for i := b.start; i < b.end; i++ {
		if m := usersLineRE.FindStringSubmatch(lines[i]); m != nil {
			lines[i] = m[1] + "[" + strings.Join(quoted, ", ") + "]" + m[2]
			return replaceChecked(path, strings.Join(lines, "\n"))
		}
	}
	return fmt.Errorf("could not find the users line of key %s in the policy file, or it spans several lines; change it there by hand", name)
}

// article is "an" before a word that begins with a vowel's sound, as "an AWS account" does.
func article(word string) string {
	if strings.ContainsRune("AEIOUaeiou", rune(word[0])) {
		return "an"
	}
	return "a"
}

// fixedUsers refuses a key whose users mark what it is for: git hosts, an AWS account or
// signing files.
func fixedUsers(k *Key) error {
	switch {
	case wire.CloudOf(k.Users, k.HostNames) != "":
		cloud := wire.CloudOf(k.Users, k.HostNames)
		return fmt.Errorf("key %s is for %s %s: its one user is %s, and that does not change", k.Name, article(wire.CloudWord(cloud)), wire.CloudWord(cloud), wire.CloudUser(cloud))
	case wire.SignOf(k.Users, k.HostNames):
		return fmt.Errorf("key %s signs files: its one user is %s, and that does not change", k.Name, wire.SignUser)
	case wire.GitUsers(k.Users):
		return fmt.Errorf("key %s is for git hosts: its one user is %s, and that does not change", k.Name, wire.GitUser)
	}
	return nil
}

// RemoveServer takes one server out of the key called name, and out of the policy if no other
// key or rule uses it. It returns whether the server's [[host]] block went too. A key keeps at
// least one server, and a key that names its servers by label is changed by hand.
func RemoveServer(path, name, server string) (bool, error) {
	cur, _, err := Load(path)
	if err != nil {
		return false, fmt.Errorf("the policy file as it is now: %w", err)
	}
	k := cur.Key(name)
	if k == nil {
		return false, fmt.Errorf("there is no key called %q in the policy", name)
	}
	if !nameRE.MatchString(server) {
		return false, fmt.Errorf("bad server name %q", server)
	}
	old, _, err := ownfile.Read(path)
	if err != nil {
		return false, err
	}
	lines := strings.Split(string(old), "\n")
	b, ok := keyBlockLines(lines, name)
	if !ok {
		return false, fmt.Errorf("could not find key %s in the policy file", name)
	}
	at := -1
	var m []string
	for i := b.start; i < b.end; i++ {
		if m = hostsLineRE.FindStringSubmatch(lines[i]); m != nil {
			at = i
			break
		}
	}
	if at < 0 {
		return false, fmt.Errorf("could not find the hosts line of key %s in the policy file", name)
	}
	if strings.Contains(m[2], "label:") {
		return false, fmt.Errorf("key %s names its servers by label (%s); take the label off %s in the policy file instead", name, m[2], server)
	}
	var keep []string
	found := false
	for _, e := range strings.Split(m[2], ",") {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		_, host, at := strings.Cut(e, "@")
		if !at {
			host = e
		}
		if host == server {
			found = true
			continue
		}
		if !slices.Contains(keep, e) {
			keep = append(keep, e)
		}
	}
	if !found {
		return false, fmt.Errorf("key %s has no server %s in the policy file. A server added on the approval pages is removed there, on the key's page, with your passkey", name, server)
	}
	if len(keep) == 0 {
		return false, fmt.Errorf("%s is the last server of key %s, and a key needs one. To stop using the key, delete it: secondkey key delete %s", server, name, name)
	}
	lines[at] = m[1] + strconv.Quote(strings.Join(keep, ",")) + m[3]
	used := false
	for _, o := range cur.Keys {
		used = used || (o.Name != name && slices.Contains(o.HostNames, server))
	}
	for _, r := range cur.Rules {
		used = used || slices.Contains(r.HostNames, server)
	}
	if used {
		return false, replaceChecked(path, strings.Join(lines, "\n"))
	}
	var out []string
	for _, hb := range blocks(lines) {
		if hb.header != "[[host]]" || hb.name != server {
			out = append(out, lines[hb.start:hb.end]...)
		}
	}
	text := strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
	return true, replaceChecked(path, text)
}

var hostsLineRE = regexp.MustCompile(`^(\s*hosts\s*=\s*)"([^"]*)"(.*)$`)

// AddServers gives the key called name more servers, adding the ones the policy does not have.
// The key's hosts must be a plain list of names: a key that names its hosts by label gets new
// ones by giving them the label, which is a person's edit, not this one.
func AddServers(path, name string, servers []NewServer) error {
	cur, _, err := Load(path)
	if err != nil {
		return fmt.Errorf("the policy file as it is now: %w", err)
	}
	k := cur.Key(name)
	if k == nil {
		return fmt.Errorf("there is no key called %q in the policy", name)
	}
	var add strings.Builder
	var names []string
	for _, s := range servers {
		if !nameRE.MatchString(s.Name) {
			return fmt.Errorf("bad server name %q: use letters, digits, dot, dash and underscore", s.Name)
		}
		h := cur.Host(s.Name)
		switch {
		case h != nil && s.Address != "" && (s.Address != h.Address || s.Port != h.Port):
			return fmt.Errorf("%s is already in the policy as %s:%d; give just the name, or pick another name", s.Name, h.Address, h.Port)
		case h == nil && s.Address == "":
			return fmt.Errorf("%s is not in the policy yet; give its address", s.Name)
		case h == nil:
			fmt.Fprintf(&add, "\n[[host]]\nname    = %q\naddress = %q\nport    = %d\n", s.Name, s.Address, s.Port)
		}
		entries, err := s.entries(k.Users)
		if err != nil {
			return err
		}
		if slices.Contains(k.HostNames, s.Name) {
			// Already one of the key's servers. Who it logs in as there is not changed here.
			if len(s.Users) > 0 && !sameUsers(s.Users, k.UsersOn(s.Name)) {
				return fmt.Errorf("%s is already a server of key %s, as %s; change its user in the policy file",
					s.Name, name, strings.Join(k.UsersOn(s.Name), ", "))
			}
			continue
		}
		for _, e := range entries {
			if !slices.Contains(names, e) {
				names = append(names, e)
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	old, _, err := ownfile.Read(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(old), "\n")
	done := false
	for _, b := range blocks(lines) {
		if b.header != "[[key]]" || b.name != name {
			continue
		}
		for i := b.start; i < b.end; i++ {
			m := hostsLineRE.FindStringSubmatch(lines[i])
			if m == nil {
				continue
			}
			if strings.Contains(m[2], "label:") {
				return fmt.Errorf("key %s names its servers by label (%s); give the new servers that label in the policy file instead", name, m[2])
			}
			list := m[2]
			for _, n := range names {
				if list != "" {
					list += ","
				}
				list += n
			}
			lines[i] = m[1] + strconv.Quote(list) + m[3]
			done = true
			break
		}
	}
	if !done {
		return fmt.Errorf("could not find the hosts line of key %s in the policy file", name)
	}
	text := strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n" + add.String()
	return replaceChecked(path, text)
}

// Import adds keys and servers in one change of the policy file: every key that is new is
// declared, every one that exists gets the servers it lacks. Nothing is written unless all of it
// holds. A server that is logged in to as other users than the key's own is written with them.
func Import(path string, keys []NewKey) error {
	dir, err := os.MkdirTemp("", "secondkey-import-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	old, _, err := ownfile.Read(path)
	if err != nil {
		return err
	}
	work := dir + "/policy.toml"
	if err := os.WriteFile(work, old, 0o600); err != nil {
		return err
	}
	for _, k := range keys {
		cur, _, err := Load(work)
		if err != nil {
			return err
		}
		existing := cur.Key(k.Name)
		if existing == nil {
			if err := AddKey(work, k); err != nil {
				return fmt.Errorf("key %s: %w", k.Name, err)
			}
			continue
		}
		// The plan's users are the ones of its servers that name none. The key that exists has
		// its own, so every server says who it is for.
		servers := slices.Clone(k.Servers)
		for i := range servers {
			if len(servers[i].Users) == 0 {
				servers[i].Users = k.Users
			}
		}
		if err := AddServers(work, k.Name, servers); err != nil {
			return fmt.Errorf("key %s: %w", k.Name, err)
		}
	}
	text, err := os.ReadFile(work)
	if err != nil {
		return err
	}
	return replaceChecked(path, string(text))
}

// TelegramToken says whether s has the shape of a bot token from @BotFather.
func TelegramToken(s string) bool { return telegramTokenRE.MatchString(s) }

// NewNotify is how the approver is told of a waiting request besides the phone's own
// notifications: ntfy, telegram or none. The set-up and the app change it through SetNotify.
type NewNotify struct {
	Kind string // ntfy, telegram, none
	// ntfy: NewTopic makes a new topic even when the policy has one.
	NewTopic bool
	// telegram: the bot's token and the chat to write to.
	Token, Chat string
}

var notifyLineRE = regexp.MustCompile(`^\s*notify\s*=`)

// SetNotify turns on ntfy or Telegram, or neither, and returns the ntfy topic's address when
// ntfy is on. Only the chosen kind's own section is replaced: turning ntfy off keeps its
// topic, so turning it on again needs nothing new in the ntfy app. random gives the letters
// of a new topic's name; nobody who cannot read the policy can guess it.
func SetNotify(path string, n NewNotify, random func(int) (string, error)) (string, error) {
	cur, _, err := Load(path)
	if err != nil {
		return "", fmt.Errorf("the policy file as it is now: %w", err)
	}
	line, header, section, topic := "", "", "", ""
	switch n.Kind {
	case "none":
	case "ntfy":
		if old := cur.Notify.Ntfy; old != nil && old.URL != "" && !n.NewTopic {
			topic = old.URL
		} else {
			name, err := random(24)
			if err != nil {
				return "", err
			}
			topic = "https://ntfy.sh/secondkey-" + name
			header, section = "[notify.ntfy]", "[notify.ntfy]\nurl = "+strconv.Quote(topic)
		}
		line = `notify      = ["ntfy"]`
	case "telegram":
		if !telegramTokenRE.MatchString(n.Token) {
			return "", errors.New("that does not look like a bot token from @BotFather")
		}
		if !telegramChatRE.MatchString(n.Chat) {
			return "", errors.New("the chat id is a number, or @channelname")
		}
		line = `notify      = ["telegram"]`
		header, section = "[notify.telegram]", "[notify.telegram]\ntoken   = "+strconv.Quote(n.Token)+"\nchat_id = "+strconv.Quote(n.Chat)
	default:
		return "", errors.New("notifications are ntfy, telegram or none")
	}
	old, _, err := ownfile.Read(path)
	if err != nil {
		return "", err
	}
	lines := strings.Split(strings.TrimRight(string(old), "\n"), "\n")
	var out []string
	placed := false
	for _, b := range blocks(lines) {
		if header != "" && b.header == header {
			continue // replaced below
		}
		for i := b.start; i < b.end; i++ {
			l := lines[i]
			if b.header == "[broker]" && notifyLineRE.MatchString(l) {
				if !strings.Contains(l, "]") {
					return "", errors.New("[broker] notify spans several lines; change it by hand")
				}
				continue
			}
			out = append(out, l)
			if b.header == "[broker]" && !placed && headerRE.MatchString(l) {
				placed = true
				if line != "" {
					out = append(out, line)
				}
			}
		}
	}
	if !placed {
		return "", errors.New("the policy has no [broker] section")
	}
	text := strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
	if section != "" {
		text += "\n" + section + "\n"
	}
	return topic, replaceChecked(path, text)
}

var mailboxLineRE = regexp.MustCompile(`^\s*mailbox\s*=`)

// SetMailbox turns the iPhone app's way through the relay on or off: whether the front end
// listens at the relay for the app's calls. On is the policy's own default, so on takes the
// line out. It changes nothing when the policy turns the whole relay off.
func SetMailbox(path string, on bool) error {
	cur, _, err := Load(path)
	if err != nil {
		return fmt.Errorf("the policy file as it is now: %w", err)
	}
	if on && cur.Broker.Relay == "" {
		return errors.New(`the policy turns the relay off ([broker] relay = "off"), and the app's calls go through the relay. Take that line out first`)
	}
	old, _, err := ownfile.Read(path)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimRight(string(old), "\n"), "\n")
	var out []string
	placed := false
	for _, b := range blocks(lines) {
		for i := b.start; i < b.end; i++ {
			l := lines[i]
			if b.header == "[broker]" && mailboxLineRE.MatchString(l) {
				continue
			}
			out = append(out, l)
			if b.header == "[broker]" && !placed && headerRE.MatchString(l) {
				placed = true
				if !on {
					out = append(out, `mailbox     = "off"`)
				}
			}
		}
	}
	if !placed {
		return errors.New("the policy has no [broker] section")
	}
	return replaceChecked(path, strings.TrimRight(strings.Join(out, "\n"), "\n")+"\n")
}

// MoveServer takes a server out of the key called from and gives it to the key called to, in
// one change of the policy file. A key called to that does not exist yet is declared, for the
// one server, with from's agent, times and open_only, and logging in as from does there; one
// that exists gets the server as those users. When the server is from's only one, it can go
// only to a key that exists, and from leaves the policy: a key needs a server, and a new key
// for the one server is what rotating from gives. It returns whether to is new and whether from
// is gone. Either way the new key's line must then be put on the server, and from's taken off,
// by the person: root's edit changes only what an unlock may be approved for.
func MoveServer(path, from, server, to string) (bool, bool, error) {
	cur, _, err := Load(path)
	if err != nil {
		return false, false, fmt.Errorf("the policy file as it is now: %w", err)
	}
	if !nameRE.MatchString(to) {
		return false, false, fmt.Errorf("bad key name %q: use letters, digits, dot, dash and underscore", to)
	}
	if to == from {
		return false, false, fmt.Errorf("%s is already a server of key %s; name another key", server, from)
	}
	k := cur.Key(from)
	if k == nil {
		return false, false, fmt.Errorf("there is no key called %q in the policy", from)
	}
	if movesNothing(k) {
		return false, false, fmt.Errorf("key %s is for git hosts or a cloud account, which keep their key; to replace it: secondkey key rotate %s", from, from)
	}
	if !slices.Contains(k.HostNames, server) {
		return false, false, fmt.Errorf("key %s has no server %s in the policy file. A server added on the approval pages is removed there, on the key's page, with your passkey", from, server)
	}
	users := k.UsersOn(server)
	dest := cur.Key(to)
	last := len(k.HostNames) == 1
	if last && dest == nil {
		return false, false, fmt.Errorf("%s is the only server of key %s. To give it a new key, replace the key itself: secondkey key rotate %s. To put it on a key you have, name that key", server, from, from)
	}
	if last && strings.Contains(k.Hosts, "label:") {
		return false, false, fmt.Errorf("key %s names its servers by label (%s); change it in the policy file instead", from, k.Hosts)
	}
	if dest != nil {
		if movesNothing(dest) {
			return false, false, fmt.Errorf("key %s is for git hosts or a cloud account, and takes no servers; name another key", to)
		}
		if slices.Contains(dest.HostNames, server) {
			return false, false, fmt.Errorf("%s is already a server of key %s", server, to)
		}
	}
	dir, err := os.MkdirTemp("", "secondkey-move-")
	if err != nil {
		return false, false, err
	}
	defer os.RemoveAll(dir)
	old, _, err := ownfile.Read(path)
	if err != nil {
		return false, false, err
	}
	work := dir + "/policy.toml"
	if err := os.WriteFile(work, old, 0o600); err != nil {
		return false, false, err
	}
	// The server joins to first, so that taking it out of from never takes its [[host]] too.
	if dest == nil {
		max, usual := k.MaxTTL.Duration, k.DefaultTTL.Duration
		if max > LongestUnlock {
			max = LongestUnlock
		}
		if usual > max {
			usual = max
		}
		nk := NewKey{Name: to, Agent: k.Agent, Servers: []NewServer{{Name: server}}, Users: users, MaxTTL: max, DefaultTTL: usual}
		if err := AddKey(work, nk); err != nil {
			return false, false, err
		}
		if k.OpenOnly {
			if err := SetOpenOnly(work, to, true); err != nil {
				return false, false, err
			}
		}
		if k.UntilLocked {
			if err := SetUntilLocked(work, to, true); err != nil {
				return false, false, err
			}
		}
	} else if err := AddServers(work, to, []NewServer{{Name: server, Users: users}}); err != nil {
		return false, false, err
	}
	if last {
		if _, err := RemoveKey(work, from); err != nil {
			return false, false, err
		}
	} else if _, err := RemoveServer(work, from, server); err != nil {
		return false, false, err
	}
	text, err := os.ReadFile(work)
	if err != nil {
		return false, false, err
	}
	return dest == nil, last, replaceChecked(path, string(text))
}

// movesNothing: a key for git hosts or an AWS account neither gives nor takes a server.
func movesNothing(k *Key) bool { return fixedUsers(k) != nil }
