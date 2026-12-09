package wire

import (
	"encoding/json"
	"fmt"
	"os"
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

// ReadImportPlan reads and checks a plan.
func ReadImportPlan(path string) (*ImportPlan, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p ImportPlan
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("%s is not an import plan: %w", path, err)
	}
	return &p, p.Check()
}

// Check refuses a plan with anything that is not a plain name, user, address or port, a key
// without servers or users, or a server in two keys.
func (p *ImportPlan) Check() error {
	if len(p.Keys) == 0 {
		return fmt.Errorf("the plan has no keys")
	}
	seen := map[string]string{}
	for _, k := range p.Keys {
		if !ValidName(k.Name) {
			return fmt.Errorf("%q is not a key name: letters, digits, dot, dash and underscore", k.Name)
		}
		if len(k.Users) == 0 || len(k.Servers) == 0 {
			return fmt.Errorf("key %s needs users and servers", k.Name)
		}
		for _, u := range k.Users {
			if !ValidUser(u) {
				return fmt.Errorf("key %s: %q is not a user name", k.Name, u)
			}
		}
		if k.MaxTTL != "" {
			d, err := time.ParseDuration(k.MaxTTL)
			if err != nil || d < time.Minute || d > 24*time.Hour {
				return fmt.Errorf("key %s: max_ttl %q is not a time from 1m to 24h", k.Name, k.MaxTTL)
			}
		}
		for _, s := range k.Servers {
			if err := ValidHostAddr(HostAddr{Name: s.Name, Address: s.Address, Port: s.Port}); err != nil {
				return fmt.Errorf("key %s: %w", k.Name, err)
			}
			if s.User != "" && !ValidUser(s.User) {
				return fmt.Errorf("key %s, server %s: %q is not a user name", k.Name, s.Name, s.User)
			}
			if other, ok := seen[s.Name]; ok {
				return fmt.Errorf("server %s is in both key %s and key %s", s.Name, other, k.Name)
			}
			seen[s.Name] = k.Name
		}
	}
	return nil
}
