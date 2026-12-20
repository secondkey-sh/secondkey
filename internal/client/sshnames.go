package client

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Names the person already uses.
//
// SecondKey's ssh_config is read first, so a Host entry in it decides where ssh goes for that
// name. The names and addresses come from the broker. A broker that was taken over could call a
// server of its own github.com, and the next git push would go there. So a name that already
// means another place on this Mac is held: it is left out of ssh_config until a person here
// says yes to it, at the address they were shown (secondkey servers use, key install, the app).
//
// What a name means now is read from the person's own ssh config, the servers ssh has written
// down in their known_hosts, and the git sites everybody knows. A name that nothing here uses
// needs no question: nobody is sent anywhere else than before. A name that is in SecondKey's
// ssh_config already stays, at the address it has there.

// namesFile holds the names a person at this Mac said yes to: name to address:port.
const namesFile = "ssh_names.json"

// HeldName is a server left out of SecondKey's ssh_config, because its name already means
// another place on this Mac.
type HeldName struct {
	Name    string
	Address string // where the broker says the server is
	Port    int
	Why     string // what the name means here now, as the end of a sentence
}

// At is the address the broker gives, as a person names it to say yes.
func (h HeldName) At() string { return nameAt(h.Address, h.Port) }

// Text says what is held and what to do about it.
func (h HeldName) Text() string {
	return fmt.Sprintf("ssh does not go through SecondKey for %s: the broker says it is at %s, but %s. If that server is yours, run: secondkey servers use %s", h.Name, h.At(), h.Why, h.Name)
}

func nameAt(address string, port int) string {
	return net.JoinHostPort(strings.ToLower(address), strconv.Itoa(port))
}

func readNames(home string) map[string]string {
	out := map[string]string{}
	if b, err := os.ReadFile(filepath.Join(home, namesFile)); err == nil {
		if json.Unmarshal(b, &out) != nil {
			return map[string]string{}
		}
	}
	return out
}

func saveNames(home string, names map[string]string) error {
	b, err := json.MarshalIndent(names, "", " ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(home, namesFile), append(b, '\n'))
}

// writtenNames is the servers home's ssh_config has now, with where each is.
func writtenNames(home string) map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile(filepath.Join(home, "ssh_config"))
	if err != nil || !bytes.HasPrefix(b, []byte(generatedMark)) {
		return out
	}
	name, address := "", ""
	for _, l := range strings.Split(string(b), "\n") {
		switch kw, rest := configWord(l); kw {
		case "host":
			name, address = rest, ""
		case "hostname":
			address = rest
		case "port":
			if p, err := strconv.Atoi(rest); err == nil && name != "" && address != "" {
				out[name] = nameAt(address, p)
			}
		}
	}
	return out
}

// holdNames says which of servers must be left out of home's ssh_config. A name that is written
// there already at the same address is noted as accepted, so that it stays when it goes and
// comes back, as the servers of a certificate do.
func holdNames(home string, servers []wire.HostAddr) []HeldName {
	var held []HeldName
	var used *usedNames
	yes := readNames(home)
	written := writtenNames(home)
	changed := false
	for _, h := range servers {
		at := nameAt(h.Address, h.Port)
		if yes[h.Name] == at {
			continue
		}
		if used == nil {
			used = readUsedNames(home)
		}
		why := used.elsewhere(h)
		if why == "" {
			continue
		}
		if written[h.Name] == at {
			yes[h.Name], changed = at, true
			continue
		}
		held = append(held, HeldName{Name: h.Name, Address: h.Address, Port: h.Port, Why: why})
	}
	if changed {
		_ = saveNames(home, yes)
	}
	return held
}

// HeldNames is the servers home knows of that are left out of its ssh_config.
func HeldNames(home string) []HeldName {
	var servers []wire.HostAddr
	seen := map[string]bool{}
	add := func(hosts []wire.HostAddr) {
		for _, h := range hosts {
			if wire.ValidHostAddr(h) == nil && !seen[h.Name] {
				seen[h.Name] = true
				servers = append(servers, h)
			}
		}
	}
	for _, l := range grantsIn(home) {
		add(l.Hosts)
	}
	for _, m := range knownKeys(home) {
		if !m.NoServers() {
			add(m.Hosts)
		}
	}
	return holdNames(home, servers)
}

// Held is the server called name, if it is left out of home's ssh_config.
func Held(home, name string) *HeldName {
	held := HeldNames(home)
	if i := slices.IndexFunc(held, func(h HeldName) bool { return h.Name == name }); i >= 0 {
		return &held[i]
	}
	return nil
}

// UseName notes that a person at this Mac said yes to the server, at the address they were
// shown, and writes it into home's ssh_config. An address that has changed since is refused.
func UseName(home string, shown HeldName) error {
	now := Held(home, shown.Name)
	if now == nil {
		return fmt.Errorf("%s is not held: ssh goes through SecondKey for it already, or no key here opens it", shown.Name)
	}
	if now.At() != shown.At() {
		return fmt.Errorf("the broker now says %s is at %s, not %s. Look again: secondkey servers", shown.Name, now.At(), shown.At())
	}
	names := readNames(home)
	names[now.Name] = now.At()
	if err := saveNames(home, names); err != nil {
		return err
	}
	return writeSSHConfig(home)
}

// usedNames is what the names on this Mac mean without SecondKey.
type usedNames struct {
	entries []SSHCandidate
	known   []knownHostLine
}

// knownHostLine is one line of a known_hosts file: for which servers, and their key.
type knownHostLine struct {
	hosts []string
	key   string
}

func readUsedNames(home string) *usedNames {
	u := &usedNames{}
	cfg := userSSHConfig()
	if cfg == "" {
		return u
	}
	u.entries, _ = SSHEntries(home, "", EntryOptions{Fast: true})
	for _, f := range []string{"known_hosts", "known_hosts2"} {
		b, err := os.ReadFile(filepath.Join(filepath.Dir(cfg), f))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			w := strings.Fields(sc.Text())
			if len(w) > 0 && strings.HasPrefix(w[0], "@") {
				w = w[1:]
			}
			if len(w) >= 3 && !strings.HasPrefix(w[0], "#") {
				u.known = append(u.known, knownHostLine{hosts: strings.Split(w[0], ","), key: w[1] + " " + w[2]})
			}
		}
	}
	return u
}

// keysOf is the host keys written down for a server. anyPort takes the lines of every port,
// which a hashed line does not tell.
func (u *usedNames) keysOf(name string, port int, anyPort bool) []string {
	name = strings.ToLower(name)
	asked := name
	if port != 22 {
		asked = "[" + name + "]:" + strconv.Itoa(port)
	}
	var out []string
	for _, l := range u.known {
		if slices.ContainsFunc(l.hosts, func(p string) bool {
			if strings.HasPrefix(p, "|1|") {
				return hashedFor(p, asked)
			}
			p = strings.ToLower(p)
			if anyPort {
				if rest, ok := strings.CutPrefix(p, "["); ok {
					p, _, _ = strings.Cut(rest, "]")
				}
				ok, _ := path.Match(p, name)
				return ok
			}
			return p == asked
		}) {
			out = append(out, l.key)
		}
	}
	return out
}

// hashedFor says whether a hashed name of known_hosts (|1|salt|hash) is host's.
func hashedFor(pattern, host string) bool {
	salt, hash, ok := strings.Cut(strings.TrimPrefix(pattern, "|1|"), "|")
	s, err := base64.StdEncoding.DecodeString(salt)
	h, err2 := base64.StdEncoding.DecodeString(hash)
	if !ok || err != nil || err2 != nil {
		return false
	}
	m := hmac.New(sha1.New, s)
	m.Write([]byte(host))
	return hmac.Equal(m.Sum(nil), h)
}

// elsewhere says what the name of h means on this Mac now, when that is another place than
// where the broker says h is; "" when it means nothing here, or the same place.
func (u *usedNames) elsewhere(h wire.HostAddr) string {
	// A git site everybody knows, whether this person has been there or not.
	for _, port := range []int{22, 443} {
		if site := wire.GitSiteAt(h.Name, port); site != nil && wire.GitSiteAt(h.Address, h.Port) != site {
			return h.Name + " is " + site.Name
		}
	}
	// The person's own entry says where the name goes, whatever known_hosts remembers.
	for _, e := range u.entries {
		if !strings.EqualFold(e.Alias, h.Name) {
			continue
		}
		if strings.EqualFold(e.Address, h.Address) && e.Port == h.Port {
			return ""
		}
		return fmt.Sprintf("your own ssh config has it at %s (%s:%d)", nameAt(e.Address, e.Port), e.File, e.Line)
	}
	if strings.EqualFold(h.Name, h.Address) {
		return ""
	}
	keys := u.keysOf(h.Name, 22, true)
	if len(keys) == 0 {
		return ""
	}
	// Under its address with the same host key: the same machine, reached by name before.
	for _, k := range u.keysOf(h.Address, h.Port, false) {
		if slices.Contains(keys, k) {
			return ""
		}
	}
	return "ssh on this Mac has been to another server of that name (~/.ssh/known_hosts)"
}
