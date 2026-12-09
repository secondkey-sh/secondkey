package client

import (
	"slices"
	"strings"
)

// sshValueOptions are the ssh options that take a value (OpenSSH 9). An option among them that
// ends its argument takes the next argument as its value.
const sshValueOptions = "BbcDEeFIiJLlmOoPpQRSWw"

// SSHDestination finds the destination among ssh's arguments: the first that is neither an
// option nor an option's value. It returns its index and the server name in it, without a user
// (user@server) and without the ssh:// form's port. It returns -1 and "" if there is none.
func SSHDestination(args []string) (int, string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return i + 1, serverOf(args[i+1])
			}
			return -1, ""
		}
		if len(a) < 2 || a[0] != '-' {
			return i, serverOf(a)
		}
		// One argument may hold several flags (-tv), or a flag and its value (-p22).
		for j := 1; j < len(a); j++ {
			if strings.IndexByte(sshValueOptions, a[j]) >= 0 {
				if j == len(a)-1 {
					i++ // the value is the next argument
				}
				break
			}
		}
	}
	return -1, ""
}

func serverOf(dest string) string {
	if rest, ok := strings.CutPrefix(dest, "ssh://"); ok {
		dest, _, _ = strings.Cut(rest, "/")
		if i := strings.LastIndexByte(dest, '@'); i >= 0 {
			dest = dest[i+1:]
		}
		if h, _, ok := strings.Cut(dest, ":"); ok && !strings.Contains(dest[len(h)+1:], ":") {
			dest = h
		}
		return dest
	}
	if i := strings.LastIndexByte(dest, '@'); i >= 0 {
		dest = dest[i+1:]
	}
	return dest
}

// Covers says whether an unlocked key may be used for the server: its unlock is for all of the
// key's servers, or names this one.
func (k *AgentKey) Covers(server string) bool {
	if len(k.Unlocks) > 0 {
		for _, u := range k.Unlocks {
			if u.Here && (len(u.Only) == 0 || slices.Contains(u.Only, server)) {
				return true
			}
		}
		return false
	}
	if !k.Unlocked || k.Elsewhere {
		return false
	}
	if len(k.Only) == 0 {
		return true
	}
	for _, s := range k.Only {
		if s == server {
			return true
		}
	}
	return false
}

// WaitingHere is the request for the key that waits for the phone on behalf of the program
// that asked for the status, if any.
func (k *AgentKey) WaitingHere() string {
	for _, p := range k.Waiting {
		if p.Here {
			return p.ID
		}
	}
	return ""
}

// ServerName is the key's own spelling of a server name: ssh compares host names without regard
// to case, and the approval should name the server as the policy does.
func (k *AgentKey) ServerName(server string) (string, bool) {
	for _, h := range k.Hosts {
		if strings.EqualFold(h.Name, server) {
			return h.Name, true
		}
	}
	return "", false
}
