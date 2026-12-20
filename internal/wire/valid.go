package wire

import (
	"fmt"
	"net"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The shapes of the names that travel between the parts. The policy file is checked against
// them when the signer loads it, and the agent machine checks every reply against them again:
// it writes these names into ssh's configuration and into paths, and takes nobody's word that
// they are harmless.

// NameRE is a key, server, agent or label name.
var NameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// AddressRE is a server's address: a DNS name or an IP address, no port.
var AddressRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$`)

var (
	userRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)
	idRE   = regexp.MustCompile(`^[0-9a-f]{12}$`)
)

func ValidName(s string) bool { return NameRE.MatchString(s) }

// MaxDisplayName is the longest name a person may give their Mac to be shown by.
const MaxDisplayName = 40

// ValidDisplayName accepts the name a person gives a Mac to be shown by: one line of at most
// MaxDisplayName characters, with no control character and no space at either end. It is a
// label for people, never an id: nothing is looked up or allowed by it.
func ValidDisplayName(s string) bool {
	return s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= MaxDisplayName &&
		strings.TrimSpace(s) == s && !strings.ContainsFunc(s, unicode.IsControl)
}
func ValidAddress(s string) bool { return AddressRE.MatchString(s) }

// ValidUser accepts every login name the policy file does.
func ValidUser(s string) bool { return userRE.MatchString(s) }

// ValidID says whether s has the shape of a request or grant id as the signer makes them. The
// agent machine uses ids as folder names, so nothing else may pass.
func ValidID(s string) bool { return idRE.MatchString(s) }

func ValidPort(p int) bool { return p >= 1 && p <= 65535 }

// ValidHostAddr checks a server as the broker describes it to the agent machine.
func ValidHostAddr(h HostAddr) error {
	switch {
	case !ValidName(h.Name):
		return fmt.Errorf("server name %q is not letters, digits, dot, dash and underscore", h.Name)
	case !ValidAddress(h.Address):
		return fmt.Errorf("server %s has an address that is not a name or an IP address: %q", h.Name, h.Address)
	case !ValidPort(h.Port):
		return fmt.Errorf("server %s has port %d", h.Name, h.Port)
	}
	for _, u := range h.Users {
		if !ValidUser(u) {
			return fmt.Errorf("server %s: user name %q is not letters, digits, dot, dash and underscore", h.Name, u)
		}
	}
	return nil
}

// ValidScope checks which programs a key request says may use the key, and the one it names:
// session and app name a program, any names none. Both are shown to the approver and signed,
// so the program's name is one line of at most 200 bytes, like a note.
func ValidScope(scope, program string) error {
	switch scope {
	case "":
		if program != "" {
			return fmt.Errorf("a program is named with no scope")
		}
	case "session", "app":
		if program == "" || !ValidNote(program) {
			return fmt.Errorf("the scope %s needs the program's name, on one line of at most 200 bytes", scope)
		}
		if r, hidden := FindHidden(program); hidden {
			return fmt.Errorf("the program's name holds a character that cannot be seen (%U); update SecondKey on that Mac", r)
		}
	case "any":
		if program != "" {
			return fmt.Errorf("the scope any names no program")
		}
	default:
		return fmt.Errorf("%q is not a scope; it is session, app or any", scope)
	}
	return nil
}

// LoopbackHost says whether a host name or address (no port) is this machine: the one place a
// plain http address to a relay is accepted, since what is sent there would otherwise cross a
// network in the clear.
func LoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
