package wire

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ImportPlan is what `secondkey import` and the Mac app decide when servers are brought in from
// an ssh config: which keys, new or existing, open which servers as which users. The person's
// side writes it; `secondkey admin key import`, as root, reads it to change the policy, so every
// name in it is checked here before either uses it.
type ImportPlan struct {
	Keys []ImportKey `json:"keys"`
}

type ImportKey struct {
	Name string `json:"name"`
	// Users: who the key logs in as on the servers that name no user of their own.
	Users   []string       `json:"users"`
	MaxTTL  string         `json:"max_ttl,omitempty"` // a new key's longest unlock; default 2h
	Servers []ImportServer `json:"servers"`
}

type ImportServer struct {
	Name    string `json:"name"` // the name in SecondKey, and in ssh: the person's own alias
	Address string `json:"address"`
	Port    int    `json:"port"`
	// User: who the key logs in as on this server, when not the key's users.
	User string `json:"user,omitempty"`
	// Rename: the person's own entry of this name is renamed NAME-old, so that `ssh NAME`
	// goes through SecondKey and NAME-old still reaches the server the old way.
	Rename bool `json:"rename,omitempty"`
	// File: the person's config file with that entry. Root does not read it.
	File string `json:"file,omitempty"`
}

// UsersOn is who the key logs in as on one of the plan's servers.
func (k *ImportKey) UsersOn(s ImportServer) []string {
	if s.User != "" {
		return []string{s.User}
	}
	return k.Users
}

// Opens says which of the plan's servers the key opens as whom, for a person.
func (k *ImportKey) Opens() string {
	hosts := make([]HostAddr, len(k.Servers))
	for i, s := range k.Servers {
		hosts[i] = HostAddr{Name: s.Name, Users: k.UsersOn(s)}
	}
	return OpensText(hosts, k.Users)
}

// ParseImportPlan reads and checks a plan from the bytes of its file. Root reads one from a path
// it is given, which may hold anything, so no error here repeats what the file says: a mistake
// is named by its place, as key 2, server 1.
func ParseImportPlan(b []byte) (*ImportPlan, error) {
	var p ImportPlan
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, errors.New("it is not a plan as secondkey import writes it")
	}
	return &p, p.Check()
}

// Check refuses a plan with anything that is not a plain name, user, address or port, a key
// without servers or users, or a server in two keys.
func (p *ImportPlan) Check() error {
	if len(p.Keys) == 0 {
		return errors.New("the plan has no keys")
	}
	const names = "letters, digits, dot, dash and underscore"
	seen := map[string]bool{}
	for i, k := range p.Keys {
		bad := func(format string, a ...any) error {
			return fmt.Errorf("key %d of the plan: "+format, append([]any{i + 1}, a...)...)
		}
		if !ValidName(k.Name) {
			return bad("its name is not a key name: %s", names)
		}
		if len(k.Users) == 0 || len(k.Servers) == 0 {
			return bad("it needs users and servers")
		}
		for _, u := range k.Users {
			if !ValidUser(u) {
				return bad("one of its users is not a user name: %s", names)
			}
		}
		if k.MaxTTL != "" {
			d, err := time.ParseDuration(k.MaxTTL)
			if err != nil || d < time.Minute || d > 24*time.Hour {
				return bad("its max_ttl is not a time from 1m to 24h")
			}
		}
		for j, s := range k.Servers {
			switch {
			case !ValidName(s.Name):
				return bad("the name of its server %d is not %s", j+1, names)
			case !ValidAddress(s.Address):
				return bad("the address of its server %d is not a name or an IP address", j+1)
			case !ValidPort(s.Port):
				return bad("the port of its server %d is not a number from 1 to 65535", j+1)
			case s.User != "" && !ValidUser(s.User):
				return bad("the user of its server %d is not a user name: %s", j+1, names)
			case seen[s.Name]:
				return bad("its server %d is in the plan twice", j+1)
			}
			seen[s.Name] = true
		}
	}
	return nil
}
