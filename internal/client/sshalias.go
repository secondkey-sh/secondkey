package client

import (
	"os"
	"strconv"
	"strings"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// SSHAlias finds the name the person reaches a server by in their own ~/.ssh/config: a Host
// whose HostName and Port are the server's address and port. That entry carries their own
// user, key and jump host, which a bare user@address would miss. Only plain names count, not
// patterns, Match blocks or Included files, and never skip, SecondKey's own name for the server.
// "" when there is none.
func SSHAlias(address string, port int, skip string) string {
	b, err := os.ReadFile(userSSHConfig())
	if err != nil {
		return ""
	}
	found := ""
	var names []string
	host, hostPort := "", 22
	closeEntry := func() {
		if found != "" || host != address || hostPort != port {
			return
		}
		for _, n := range names {
			if n != skip {
				found = n
				return
			}
		}
	}
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(strings.Replace(line, "\t", " ", 1), " ")
		if !ok {
			key, value, ok = strings.Cut(line, "=")
		}
		if !ok {
			continue
		}
		value = strings.Trim(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(value), "=")), `"`)
		switch strings.ToLower(key) {
		case "host", "match":
			closeEntry()
			names = nil
			if strings.EqualFold(key, "host") {
				for _, n := range strings.Fields(value) {
					if wire.ValidName(n) {
						names = append(names, n)
					}
				}
			}
			host, hostPort = "", 22
		case "hostname":
			host = value
		case "port":
			if p, err := strconv.Atoi(value); err == nil {
				hostPort = p
			}
		}
	}
	closeEntry()
	return found
}
