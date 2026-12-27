package client

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Bringing servers in from an ssh config. What a server is comes from `ssh -G NAME`, which is
// what ssh itself would use (Includes, Match blocks, defaults), not from reading the file's
// text; the text is read only for the names of the Host entries and to rename one. A file other
// than the person's own that could have ssh run commands is read as text and no more.

// SSHCandidate is one Host entry of an ssh config, as `secondkey import` offers it.
type SSHCandidate struct {
	Alias   string `json:"alias"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	File    string `json:"file"`              // the config file whose Host line names it
	Line    int    `json:"line"`              // and the line, counting from 1
	Jump    string `json:"jump,omitempty"`    // ProxyJump or ProxyCommand: not imported yet
	Key     string `json:"key,omitempty"`     // a SecondKey key that already opens this server
	Problem string `json:"problem,omitempty"` // why it cannot be imported
	Suggest string `json:"suggest,omitempty"` // the key the import proposes for it
	// Clash: SecondKey's ssh_config has a server of this name, which comes first, so the two
	// entries mix (ssh adds up their IdentityFile lines).
	Clash bool `json:"clash,omitempty"`
}

// Importable says whether the candidate can be brought in.
func (c SSHCandidate) Importable() bool { return c.Problem == "" && c.Jump == "" && c.Key == "" }

// SSHCandidates lists the Host entries of config (the person's ~/.ssh/config when empty) and
// the files it includes, as ssh resolves each, and marks those already in SecondKey.
func SSHCandidates(home, config string, keys []AgentKey, opts ...EntryOptions) ([]SSHCandidate, error) {
	var o EntryOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	out, err := SSHEntries(home, config, o)
	if err != nil {
		return nil, err
	}
	for i := range out {
		c := &out[i]
		if c.Clash && c.Problem == "" {
			c.Problem = "SecondKey has a server of this name; rename this entry (to " + c.Alias + "-old) so the two do not mix"
		}
		for _, k := range keys {
			for _, h := range k.Hosts {
				if h.Name == c.Alias || (h.Address == c.Address && h.Port == c.Port) {
					c.Key = k.Name
				}
			}
		}
	}
	SuggestKeys(out, keys)
	return out, nil
}

// EntryOptions says how SSHEntries reads entries. By default each is resolved with `ssh -G`,
// which is what ssh would use but looks each host name up in DNS, and which is not used for a
// file that could have it run commands (asksNothingOfSSH); Fast reads the files only,
// which is enough to show where things are written down.
type EntryOptions struct {
	Fast     bool
	Progress func(done, total int) // with ssh -G: called as entries are resolved
	// Only: resolve and return only these names (all when empty). Their second names count
	// as such only if the first is listed too.
	Only map[string]bool
	// Note is told, in a sentence for the person, when a file was read as text although Fast
	// was not asked for.
	Note func(string)
}

// asksNothingOfSSH says whether `ssh -G` runs nothing when it reads a config with this text. ssh
// runs the command of a `Match exec` line while it reads, so a file somebody else wrote would
// run theirs, and here a person only means to see a list. What another file's Include brings in
// is for ssh to say, so a file with either word anywhere but in a comment does not count; quotes
// and backslashes, which ssh may drop, are dropped first.
func asksNothingOfSSH(config []byte) bool {
	plain := strings.NewReplacer(`"`, "", "'", "", `\`, "")
	for _, l := range strings.Split(string(config), "\n") {
		if strings.HasPrefix(strings.TrimLeft(l, " \t"), "#") {
			continue
		}
		l = strings.ToLower(plain.Replace(l))
		if strings.Contains(l, "match") || strings.Contains(l, "include") {
			return false
		}
	}
	return true
}

// ownSSHConfig says whether config is the person's own ~/.ssh/config, which their ssh reads, and
// runs, every day.
func ownSSHConfig(config string) bool {
	if config == "" {
		return true
	}
	a, err := os.Stat(config)
	if err != nil {
		return false
	}
	b, err := os.Stat(userSSHConfig())
	return err == nil && os.SameFile(a, b)
}

// SSHEntries is every Host entry of config (the person's ~/.ssh/config when empty) and the files
// it includes, with where it is written. SecondKey's own file is not read; an entry with the
// name of one of SecondKey's servers is kept and marked Clash.
func SSHEntries(home, config string, opts EntryOptions) ([]SSHCandidate, error) {
	main := config
	if main == "" {
		main = userSSHConfig()
	}
	ours := map[string]bool{}
	for _, n := range hostNames(filepath.Join(home, "ssh_config")) {
		ours[n] = true
	}
	// The entries first; ssh resolves them afterwards, many at once: `ssh -G` looks each host
	// name up, and one that does not answer costs seconds.
	type entry struct {
		name, file, first string
		line              int
		set               map[string]string // what the file says, for Fast: hostname, port, user, ...
	}
	var entries []entry
	seen := map[string]bool{}
	// For Fast: the values of Host * blocks and of lines before the first Host, which ssh uses
	// where an entry says nothing; and the entries of the block being read.
	defaults := map[string]string{}
	var current []int
	global := true
	var walk func(file string, depth int) error
	walk = func(file string, depth int) error {
		b, err := os.ReadFile(file)
		if err != nil {
			if depth == 0 {
				return fmt.Errorf("could not read %s: %w", file, err)
			}
			return nil
		}
		// A file SecondKey wrote is SecondKey's, whatever folder it is in: its entries are not
		// the person's.
		if depth > 0 && bytes.HasPrefix(b, []byte(generatedMark)) {
			return nil
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		line := 0
		for sc.Scan() {
			line++
			kw, rest := configWord(sc.Text())
			switch kw {
			case "hostname", "port", "user", "proxyjump", "proxycommand":
				// The first value ssh obtains wins, as in ssh itself.
				for _, i := range current {
					if _, ok := entries[i].set[kw]; !ok {
						entries[i].set[kw] = rest
					}
				}
				if global {
					if _, ok := defaults[kw]; !ok {
						defaults[kw] = rest
					}
				}
			case "match":
				current, global = nil, false
			case "include":
				if depth >= 8 {
					continue
				}
				for _, pat := range strings.Fields(rest) {
					if includesUs("Include "+pat, home) {
						continue
					}
					p := expandHome(pat)
					if !filepath.IsAbs(p) {
						p = filepath.Join(filepath.Dir(main), p)
					}
					files, _ := filepath.Glob(p)
					for _, f := range files {
						_ = walk(f, depth+1)
					}
				}
			case "host":
				// One entry with several names is one server: the first name stands for it.
				current, global = nil, rest == "*"
				first := ""
				for _, n := range strings.Fields(rest) {
					if strings.ContainsAny(n, "*?!") || seen[n] {
						continue
					}
					seen[n] = true
					current = append(current, len(entries))
					entries = append(entries, entry{name: n, file: file, first: first, line: line, set: map[string]string{}})
					if first == "" {
						first = n
					}
				}
			}
		}
		return nil
	}
	if err := walk(main, 0); err != nil {
		return nil, err
	}
	if len(opts.Only) > 0 {
		kept := entries[:0]
		for _, e := range entries {
			if opts.Only[e.name] {
				kept = append(kept, e)
			}
		}
		entries = kept
	}
	out := make([]SSHCandidate, len(entries))
	finish := func(i int, c SSHCandidate) {
		e := entries[i]
		c.Line, c.Clash = e.line, ours[e.name]
		if e.first != "" && c.Problem == "" {
			c.Problem = "another name for " + e.first
		}
		out[i] = c
	}
	fast := opts.Fast
	if !fast && !ownSSHConfig(config) {
		b, err := os.ReadFile(config)
		if err != nil {
			return nil, fmt.Errorf("could not read %s: %w", config, err)
		}
		if fast = !asksNothingOfSSH(b); fast && opts.Note != nil {
			opts.Note(config + " has Match or Include lines, with which a file can have ssh run commands, so it was read as text, without ssh. " +
				"Match blocks and patterns such as web* were not followed: check the address, port and user of each server")
		}
	}
	if fast {
		for i, e := range entries {
			finish(i, fromFile(e.name, e.file, e.set, defaults))
		}
		return out, nil
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	done := 0
	slots := make(chan struct{}, 16)
	for i, e := range entries {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			finish(i, resolve(e.name, e.file, config))
			if opts.Progress != nil {
				mu.Lock()
				done++
				opts.Progress(done, len(entries))
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return out, nil
}

// fromFile is what the config's text says of an entry, without asking ssh: its own values, then
// those for every host. Match blocks and tokens other than %h are not followed.
func fromFile(name, file string, set, defaults map[string]string) SSHCandidate {
	c := SSHCandidate{Alias: name, File: file, Port: 22}
	if !wire.ValidName(name) {
		c.Problem = "the name has characters SecondKey does not take in a server name"
		return c
	}
	get := func(k string) string {
		if v, ok := set[k]; ok {
			return v
		}
		return defaults[k]
	}
	c.Address = strings.ReplaceAll(get("hostname"), "%h", name)
	if c.Address == "" || strings.Contains(c.Address, "%") {
		c.Address = name
	}
	if p, err := strconv.Atoi(get("port")); err == nil {
		c.Port = p
	}
	c.User = get("user")
	if c.User == "" {
		if u, err := user.Current(); err == nil {
			c.User = u.Username
		}
	}
	for _, k := range []string{"proxyjump", "proxycommand"} {
		if v := get(k); v != "" && v != "none" {
			c.Jump = k + " " + v
		}
	}
	check(&c)
	return c
}

// resolve asks ssh what it would use for the name.
func resolve(name, file, config string) SSHCandidate {
	c := SSHCandidate{Alias: name, File: file, Port: 22}
	if !wire.ValidName(name) {
		c.Problem = "the name has characters SecondKey does not take in a server name"
		return c
	}
	args := []string{"-G"}
	if config != "" {
		args = append(args, "-F", config)
	}
	out, err := exec.Command("ssh", append(args, name)...).Output()
	if err != nil {
		c.Problem = "ssh -G could not read its settings"
		return c
	}
	for _, line := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), " ")
		switch k {
		case "hostname":
			c.Address = v
		case "port":
			if p, err := strconv.Atoi(v); err == nil {
				c.Port = p
			}
		case "user":
			c.User = v
		case "proxyjump", "proxycommand":
			if v != "" && v != "none" {
				c.Jump = k + " " + v
			}
		}
	}
	check(&c)
	return c
}

// check says why a resolved entry cannot be a SecondKey server, if it cannot.
func check(c *SSHCandidate) {
	// GitHub and GitLab are logged in to as git, whatever the entry says: git puts git@ in
	// front of the address itself.
	if wire.GitSiteAt(c.Address, c.Port) != nil {
		c.User = wire.GitUser
	}
	switch {
	case !wire.ValidAddress(c.Address):
		c.Problem = "its address is not a name or an IP address SecondKey takes"
	case !wire.ValidPort(c.Port):
		c.Problem = "its port is not one SecondKey takes"
	case !userRE.MatchString(c.User):
		c.Problem = "its user name is not one SecondKey takes"
	}
}

var userRE = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)

// configWord splits an ssh config line into its keyword, lower case, and the rest.
func configWord(line string) (string, string) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", ""
	}
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		return strings.ToLower(line), ""
	}
	return strings.ToLower(line[:i]), strings.Trim(strings.TrimLeft(line[i:], " \t="), `"`)
}

func hostNames(file string) []string {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if kw, rest := configWord(l); kw == "host" {
			out = append(out, strings.Fields(rest)...)
		}
	}
	return out
}

func expandHome(p string) string {
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, rest)
		}
	}
	return p
}

// SuggestKeys proposes a key for each importable candidate: one per name prefix (the part
// before the first dash, dot or underscore) and login user. A key can log in as different
// users on different servers, but servers that are logged in to as different users are often
// different kinds of machine, so the proposal keeps them apart and the person joins them if
// they want. A key of that name that already exists with the same users is reused.
func SuggestKeys(cands []SSHCandidate, keys []AgentKey) {
	gitNames := suggestGitKeys(cands, keys)
	users := map[string]map[string]bool{} // prefix -> users
	for _, c := range cands {
		if !c.Importable() || c.User == wire.GitUser {
			continue
		}
		p := prefixOf(c.Alias)
		if users[p] == nil {
			users[p] = map[string]bool{}
		}
		users[p][c.User] = true
	}
	for i := range cands {
		c := &cands[i]
		if !c.Importable() || c.User == wire.GitUser {
			continue
		}
		p := prefixOf(c.Alias)
		name := p
		if len(users[p]) > 1 || gitNames[p] {
			name = p + "-" + c.User
		}
		for _, k := range keys {
			if k.Name == name && !slices.Equal(k.Users, []string{c.User}) {
				name += "-" + c.User
				break
			}
		}
		if !wire.ValidName(name) {
			name = "imported-" + c.User
		}
		c.Suggest = name
	}
}

// suggestGitKeys proposes a key of its own for each git host: a key on GitHub belongs to one
// account, and GitHub refuses a key that another account already has. It is named after the
// site (github), or after the entry where two entries would share that name.
func suggestGitKeys(cands []SSHCandidate, keys []AgentKey) (names map[string]bool) {
	names = map[string]bool{}
	taken := map[string]int{}
	for _, c := range cands {
		if c.Importable() && c.User == wire.GitUser {
			taken[prefixOf(c.Alias)]++
		}
	}
	for i := range cands {
		c := &cands[i]
		if !c.Importable() || c.User != wire.GitUser {
			continue
		}
		name := prefixOf(c.Alias)
		if taken[name] > 1 || hasKeyNamed(keys, name) {
			name = strings.ToLower(c.Alias)
		}
		if !wire.ValidName(name) || hasKeyNamed(keys, name) {
			name = "git-" + strings.ToLower(c.Alias)
		}
		c.Suggest = name
		names[name] = true
	}
	return names
}

func hasKeyNamed(keys []AgentKey, name string) bool {
	return slices.ContainsFunc(keys, func(k AgentKey) bool { return k.Name == name })
}

func prefixOf(alias string) string {
	a := strings.ToLower(alias)
	if i := strings.IndexAny(a, "-._"); i > 0 {
		return a[:i]
	}
	return a
}

// RenameSSHHost renames the Host entry alias in file to alias-old, keeping a copy of the file
// as it was. It changes nothing in a file that is a link (a dotfiles manager's), and nothing
// but the Host lines that name alias.
func RenameSSHHost(file, alias string) (string, error) {
	st, err := os.Lstat(file)
	if err != nil {
		return "", err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%s is a link, so rename the entry %s there yourself, for example to %s-old", file, alias, alias)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	renamed := alias + "-old"
	lines := strings.Split(string(b), "\n")
	changed := false
	for i, l := range lines {
		if kw, _ := configWord(l); kw != "host" {
			continue
		}
		f := strings.Fields(l)
		here := false
		for j := 1; j < len(f); j++ {
			if f[j] == alias {
				f[j] = renamed
				here = true
			}
		}
		if here {
			changed = true
			indent := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
			lines[i] = indent + strings.Join(f, " ")
		}
	}
	if !changed {
		return "", fmt.Errorf("%s has no Host entry %s", file, alias)
	}
	backup := file + ".before-import-" + time.Now().Format("20060102-150405")
	if err := os.WriteFile(backup, b, st.Mode().Perm()); err != nil {
		return "", err
	}
	if err := writeAtomic(file, []byte(strings.Join(lines, "\n"))); err != nil {
		return "", err
	}
	_ = os.Chmod(file, st.Mode().Perm())
	return renamed, nil
}

// IncludeUs puts the line that sends SecondKey's servers through its ssh_config at the top of
// ~/.ssh/config, as the guided set-up does, keeping a copy of the file as it was.
func IncludeUs(home string) error {
	if SSHConfigIncluded(home) {
		return nil
	}
	cfg := userSSHConfig()
	if st, err := os.Lstat(cfg); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("~/.ssh/config is a link; add this line at its top yourself: Include %s", filepath.Join(home, "ssh_config"))
	}
	old, err := os.ReadFile(cfg)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(cfg), 0o700); err != nil {
		return err
	}
	if len(old) > 0 {
		if err := os.WriteFile(cfg+".before-secondkey", old, 0o600); err != nil {
			return err
		}
	}
	inc := "~/.secondkey/ssh_config"
	if h, err := os.UserHomeDir(); err != nil || filepath.Join(h, ".secondkey") != home {
		inc = filepath.Join(home, "ssh_config")
	}
	text := "# SecondKey: servers reached with a key in this Mac's chip. First, so its settings win.\nInclude " + inc + "\n\n" + string(old)
	if err := writeAtomic(cfg, []byte(text)); err != nil {
		return err
	}
	return os.Chmod(cfg, 0o600)
}

// ServerRecord is one server SecondKey knows, and every place it is written down.
type ServerRecord struct {
	Name    string   `json:"name"`
	Address string   `json:"address"`
	Port    int      `json:"port"`
	Keys    []string `json:"keys"`
	Users   []string `json:"users"`
	// Generated: the line of its Host entry in SecondKey's own ssh_config; 0 if none yet.
	Generated int `json:"generated"`
	// Account: it is this AWS account and no server. Nothing logs in to it, so it is written
	// in no ssh config and never will be.
	Account string `json:"account,omitempty"`
	// Held: why it is left out of SecondKey's ssh_config: its name means another place here.
	// HeldAt is the address to say yes to.
	Held   string `json:"held,omitempty"`
	HeldAt string `json:"held_at,omitempty"`
	// Entries: the person's own ssh config entries for it: the same name (a clash), NAME-old,
	// or another name at the same address and port.
	Entries []SSHCandidate `json:"entries,omitempty"`
}

// ServerRecords lists SecondKey's servers, from the keys the broker lists, with their entries in
// SecondKey's ssh_config and in the person's ssh configs; others are the entries of those configs
// that are not SecondKey servers and could be imported.
func ServerRecords(home, config string, keys []AgentKey) (servers []ServerRecord, others []SSHCandidate, err error) {
	// The files only: this is about where things are written, and asking ssh about every entry
	// waits on a DNS lookup for each.
	entries, err := SSHCandidates(home, config, keys, EntryOptions{Fast: true})
	if err != nil {
		return nil, nil, err
	}
	generated := map[string]int{}
	if b, err := os.ReadFile(filepath.Join(home, "ssh_config")); err == nil {
		for i, l := range strings.Split(string(b), "\n") {
			if kw, rest := configWord(l); kw == "host" {
				for _, n := range strings.Fields(rest) {
					if generated[n] == 0 {
						generated[n] = i + 1
					}
				}
			}
		}
	}
	at := map[string]int{}
	for _, k := range keys {
		if k.Signs() != nil {
			continue // what a key signs files as is no server, and is written in no ssh config
		}
		cloud := wire.CloudOfKey(k.Users, k.Hosts) != ""
		for _, h := range k.Hosts {
			i, ok := at[h.Name]
			if !ok {
				i = len(servers)
				at[h.Name] = i
				servers = append(servers, ServerRecord{Name: h.Name, Address: h.Address, Port: h.Port, Generated: generated[h.Name]})
				if cloud {
					servers[i].Account = wire.CloudAccount(h.Name)
				}
			}
			s := &servers[i]
			s.Keys = append(s.Keys, k.Name)
			for _, u := range k.UsersOn(h) {
				if !slices.Contains(s.Users, u) {
					s.Users = append(s.Users, u)
				}
			}
		}
	}
	for _, e := range entries {
		matched := false
		for i := range servers {
			s := &servers[i]
			if e.Alias == s.Name || e.Alias == s.Name+"-old" || (e.Address == s.Address && e.Port == s.Port) {
				s.Entries = append(s.Entries, e)
				matched = true
			}
		}
		if !matched && e.Importable() {
			others = append(others, e)
		}
	}
	for _, h := range HeldNames(home) {
		if i, ok := at[h.Name]; ok {
			servers[i].Held, servers[i].HeldAt = h.Why, h.At()
		}
	}
	slices.SortFunc(servers, func(a, b ServerRecord) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return servers, others, nil
}

// generatedMark starts every ssh_config SecondKey writes.
const generatedMark = "# Generated by secondkey."
