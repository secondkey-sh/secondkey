package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Host keys the local agent has pinned.
//
// An unlock for some servers rests on the agent knowing which server a login is for, and it
// knows that from the server's host key. It learns the host keys by connecting to the addresses
// the broker gives. If it believed those addresses every time, a broker reply that gave
// `staging` the address of `prod` would make it take prod's host key for staging's, and sign a
// login to prod under an unlock for staging only.
//
// So the first host keys the agent sees for a server name are written down, in hosts.json in
// its home, and from then on:
//
//   - a host key pinned to one name never counts for another, whatever addresses the broker gives;
//   - a new name is pinned only if every key its address shows is its alone: not pinned to
//     another name, and not shown at another name's address in the same look;
//   - a name with pinned keys accepts only those. A key seen beside a pinned one, at the same
//     address in the same look, is added: a server that gained a key type;
//   - a server that shows none of its pinned keys is not recognised, until a person forgets
//     the old ones with `sudo secondkey trust host NAME`.
//
// What this does not do: the first time the agent sees a name, it believes the address the
// broker gives for it. And a key added beside a pinned one came over another connection to the
// same address, so somebody on the network path to a server could add a key of their own for
// that server's name; they still could not use a login made for them anywhere else.

const hostPinsFile = "hosts.json"

// maxPinsPerServer bounds what one server can make the agent write down. A server has one host
// key of each type; this leaves room for a few changes.
const maxPinsPerServer = 8

// pinSet is server name to host keys, each as string(key.Marshal()).
type pinSet map[string][]string

// owners is host key to the one server it is pinned to. A key written under two names, which
// only an edit by hand can do, names neither.
func (p pinSet) owners() map[string]string {
	out := map[string]string{}
	for name, keys := range p {
		for _, k := range keys {
			if other, dup := out[k]; dup && other != name {
				out[k] = ""
				continue
			}
			out[k] = name
		}
	}
	return out
}

func keyPrint(k string) string {
	pub, err := ssh.ParsePublicKey([]byte(k))
	if err != nil {
		return "an unreadable key"
	}
	return pub.Type() + " " + ssh.FingerprintSHA256(pub)
}

// pinRound applies one look at the servers to the pins. seen is, for each server name, the host
// keys presented at the address the broker gives for it; each was proven by the server's
// signature before it got here. It returns the pins afterwards, and lines for the log: news is
// what was written down, each of which happens once; notes are what was not accepted, which
// the next look will find again.
func pinRound(pins pinSet, seen map[string][]string) (next pinSet, news, notes []string) {
	next = pinSet{}
	for name, keys := range pins {
		next[name] = slices.Clone(keys)
	}
	owner := pins.owners()
	// A key seen under two names in this look names neither, pinned or not.
	at := map[string]string{}
	shared := map[string]bool{}
	for name, keys := range seen {
		for _, k := range keys {
			if other, dup := at[k]; dup && other != name {
				shared[k] = true
			}
			at[k] = name
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		keys := slices.Compact(slices.Sorted(slices.Values(seen[name])))
		if !wire.ValidName(name) || len(keys) == 0 {
			continue
		}
		known := len(next[name]) > 0
		if known && !slices.ContainsFunc(keys, func(k string) bool { return slices.Contains(next[name], k) }) {
			// None of the keys remembered for this name: nothing is accepted and nothing added.
			if i := slices.IndexFunc(keys, func(k string) bool { return owner[k] != "" && owner[k] != name }); i >= 0 {
				notes = append(notes, fmt.Sprintf("the address given for %s shows the host key of %s (%s), not its own; it does not count for %s",
					name, owner[keys[i]], keyPrint(keys[i]), name))
				continue
			}
			notes = append(notes, fmt.Sprintf("the host key of %s changed: it showed %s, which is not one this machine remembers for it. Logins to it are not recognised as %s until the old key is forgotten. If the server was rebuilt, run: sudo secondkey trust host %s",
				name, keyPrint(keys[0]), name, name))
			continue
		}
		if !known {
			// A name seen for the first time is written down only if every key its address
			// showed is its alone. One key of another server there means the address is that
			// server's, and a key of that server not seen before must not become this name's.
			if i := slices.IndexFunc(keys, func(k string) bool { return owner[k] != "" && owner[k] != name }); i >= 0 {
				o := owner[keys[i]]
				notes = append(notes, fmt.Sprintf("the address given for %s shows the host key of %s (%s); nothing is remembered for %s. If %s was renamed to %s, run: sudo secondkey trust host %s",
					name, o, keyPrint(keys[i]), name, o, name, o))
				continue
			}
			if i := slices.IndexFunc(keys, func(k string) bool { return shared[k] }); i >= 0 {
				notes = append(notes, fmt.Sprintf("%s and %s show the same host key (%s); it names neither", name, otherName(seen, keys[i], name), keyPrint(keys[i])))
				continue
			}
		}
		for _, k := range keys {
			switch {
			case slices.Contains(next[name], k):
			case owner[k] != "" && owner[k] != name:
				notes = append(notes, fmt.Sprintf("%s shows a host key remembered for %s (%s); it does not count for %s", name, owner[k], keyPrint(k), name))
			case shared[k]:
				notes = append(notes, fmt.Sprintf("%s and %s show the same host key (%s); it names neither", name, otherName(seen, k, name), keyPrint(k)))
			case len(next[name]) >= maxPinsPerServer:
				notes = append(notes, fmt.Sprintf("%s has %d host keys remembered already; another (%s) is not added. To start again for it, run: sudo secondkey trust host %s",
					name, maxPinsPerServer, keyPrint(k), name))
			default:
				next[name] = append(next[name], k)
				owner[k] = name
				if known {
					news = append(news, fmt.Sprintf("remembered one more host key for %s, shown beside one already remembered: %s", name, keyPrint(k)))
				} else {
					news = append(news, fmt.Sprintf("remembered the host key of %s, seen for the first time: %s", name, keyPrint(k)))
				}
			}
		}
	}
	return next, news, notes
}

func otherName(seen map[string][]string, key, not string) string {
	var out []string
	for name, keys := range seen {
		if name != not && slices.Contains(keys, key) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

// readPins reads hosts.json. A file that is not there is no pins; a file that cannot be
// understood is an error, and the caller then recognises no server at all.
func readPins(home string) (pinSet, error) {
	b, err := os.ReadFile(filepath.Join(home, hostPinsFile))
	if errors.Is(err, os.ErrNotExist) {
		return pinSet{}, nil
	}
	if err != nil {
		return nil, err
	}
	var file map[string][]string
	if err := json.Unmarshal(b, &file); err != nil {
		return nil, fmt.Errorf("%s: %v", hostPinsFile, err)
	}
	out := pinSet{}
	for name, lines := range file {
		if !wire.ValidName(name) {
			return nil, fmt.Errorf("%s: %q is not a server name", hostPinsFile, name)
		}
		for _, line := range lines {
			pub, err := onePublicKey(line)
			if err != nil {
				return nil, fmt.Errorf("%s: a host key of %s is not usable: %v", hostPinsFile, name, err)
			}
			out[name] = append(out[name], string(pub.Marshal()))
		}
	}
	return out, nil
}

// pinLines is the pins as they are written: server name to "type base64" lines, as in
// known_hosts and in what ssh-keyscan prints.
func pinLines(p pinSet) map[string][]string {
	out := map[string][]string{}
	for name, keys := range p {
		for _, k := range keys {
			if pub, err := ssh.ParsePublicKey([]byte(k)); err == nil {
				out[name] = append(out[name], strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))))
			}
		}
	}
	return out
}

// writePins replaces hosts.json. The file stays with whoever owns the agent's home: a person
// who forgets a pin with sudo must not leave a file the agent's account cannot read.
func writePins(home string, p pinSet) error {
	b, err := json.MarshalIndent(pinLines(p), "", " ")
	if err != nil {
		return err
	}
	path := filepath.Join(home, hostPinsFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	if info, err := os.Stat(home); err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok && (int(st.Uid) != os.Geteuid() || int(st.Gid) != os.Getegid()) {
			if err := os.Chown(tmp, int(st.Uid), int(st.Gid)); err != nil {
				os.Remove(tmp)
				return fmt.Errorf("could not give %s to the account that owns %s: %v", hostPinsFile, home, err)
			}
		}
	}
	return os.Rename(tmp, path)
}

// HostPin is the host keys the local agent remembers for one server.
type HostPin struct {
	Server string
	// Keys are "type base64" lines; Fingerprints are the same keys as ssh prints them
	// ("SHA256:..."), in the same order.
	Keys         []string
	Fingerprints []string
}

// HostPins lists the servers the local agent whose home this is recognises, and by which host
// keys, sorted by name.
func HostPins(home string) ([]HostPin, error) {
	pins, err := readPins(home)
	if err != nil {
		return nil, err
	}
	var out []HostPin
	for name, lines := range pinLines(pins) {
		p := HostPin{Server: name, Keys: lines}
		for _, k := range pins[name] {
			if pub, err := ssh.ParsePublicKey([]byte(k)); err == nil {
				p.Fingerprints = append(p.Fingerprints, ssh.FingerprintSHA256(pub))
			}
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Server < out[j].Server })
	return out, nil
}

// ForgetHostPin forgets the host keys remembered for one server, in the home of a local agent.
// The agent notices within its next look, and writes down the keys the server shows then, as
// for a server seen for the first time. For a server that was rebuilt, or renamed.
func ForgetHostPin(home, name string) error {
	if !wire.ValidName(name) {
		return fmt.Errorf("%q is not a server name: use letters, digits, dot, dash and underscore", name)
	}
	pins, err := readPins(home)
	if err != nil {
		return err
	}
	if len(pins[name]) == 0 {
		known := make([]string, 0, len(pins))
		for n := range pins {
			known = append(known, n)
		}
		sort.Strings(known)
		if len(known) == 0 {
			return fmt.Errorf("no host key is remembered for %s, or for any server, in %s; nothing was changed", name, home)
		}
		return fmt.Errorf("no host key is remembered for %s; nothing was changed. The servers with one are: %s", name, strings.Join(known, ", "))
	}
	delete(pins, name)
	return writePins(home, pins)
}

// hostPins is the pins as the running agent holds them. Its methods are called with the agent's
// lock held.
type hostPins struct {
	home string
	set  pinSet
	// stamp is the file's modification time and size when it was last read or written here. A
	// different one means somebody changed it: a pin was forgotten.
	stamp string
	// bad: the file is there and cannot be understood. No server is recognised and nothing is
	// written until it is put right.
	bad bool
}

func pinStamp(home string) string {
	info, err := os.Stat(filepath.Join(home, hostPinsFile))
	if err != nil {
		return "none"
	}
	return fmt.Sprintf("%d %d", info.ModTime().UnixNano(), info.Size())
}

// refresh reads the file again if it changed, and says whether it did.
func (p *hostPins) refresh(say func(string)) bool {
	stamp := pinStamp(p.home)
	if stamp == p.stamp {
		return false
	}
	set, err := readPins(p.home)
	p.stamp, p.bad = stamp, err != nil
	if err != nil {
		p.set = pinSet{}
		say(fmt.Sprintf("%v. No server is recognised by its host key until the file is put right, or removed to start again", err))
		return true
	}
	p.set = set
	return true
}

// round applies one look at the servers and writes the pins down if they changed. news is
// logged every time, notes once.
func (p *hostPins) round(seen map[string][]string, say, sayOnce func(string)) {
	if p.bad {
		return
	}
	next, news, notes := pinRound(p.set, seen)
	for _, n := range notes {
		sayOnce(n)
	}
	if len(news) == 0 {
		return
	}
	for _, n := range news {
		say(n)
	}
	p.set = next
	if err := writePins(p.home, next); err != nil {
		// Still held in memory: they are right, and are lost only at the next start.
		sayOnce(fmt.Sprintf("could not write down the host keys in %s: %v", filepath.Join(p.home, hostPinsFile), err))
		return
	}
	p.stamp = pinStamp(p.home)
}

// pinsLocked returns the agent's pins, read again if the file changed, and keeps hostKeys, the
// map the rest of the agent reads, in step with them.
func (a *KeyAgent) pinsLocked() *hostPins {
	if a.pins == nil {
		a.pins = &hostPins{home: a.c.Home}
	}
	if a.pins.refresh(a.logOnce) {
		a.hostKeys = a.pins.set.owners()
		// Somebody forgot a pin: look at the servers again at once, not in a minute.
		a.scanned = 0
	}
	return a.pins
}

// pinRoundLocked takes what one look at the servers showed. Only pinned host keys name a server.
func (a *KeyAgent) pinRoundLocked(seen map[string][]string) {
	p := a.pinsLocked()
	p.round(seen, func(line string) { a.logf("%s", line) }, a.logOnce)
	a.hostKeys = p.set.owners()
}

// logOnce writes a line to the agent's log the first time it is given it.
func (a *KeyAgent) logOnce(line string) {
	if a.c.firstTime(line) {
		a.logf("%s", line)
	}
}
