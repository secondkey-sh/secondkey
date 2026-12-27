package wire

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// KeyUsers says which users a key logs in as. Most keys log in as the same users on every
// server, written "root,ubuntu". A key whose users differ by server names them for every
// server, "root@web1,ubuntu@proxy": then a login is allowed only as a user named for that very
// server.
//
// The text is part of what a passkey signs for an unlock, and the local agent reads who may log
// in where from it and from nothing else. So one meaning has one spelling: the two forms do not
// mix, nothing is named twice, and a text that would be written differently is refused.
type KeyUsers struct {
	// All: the users on every server. Empty when they differ by server.
	All []string
	// On: the users by server, and Servers the order they are written in.
	On      map[string][]string
	Servers []string
}

// NewKeyUsers describes a key from its servers and the users on each. Servers with the same
// users everywhere give the short form, which is also what a key had before users could differ.
func NewKeyUsers(servers []string, on func(server string) []string) *KeyUsers {
	out := &KeyUsers{On: map[string][]string{}}
	same := true
	for _, s := range servers {
		users := slices.Clone(on(s))
		sort.Strings(users)
		users = slices.Compact(users)
		out.On[s] = users
		out.Servers = append(out.Servers, s)
		same = same && slices.Equal(users, out.On[servers[0]])
	}
	if same {
		if len(servers) > 0 {
			out.All = out.On[servers[0]]
		}
		out.On, out.Servers = nil, nil
	}
	return out
}

// PerServer says whether the users differ by server.
func (u *KeyUsers) PerServer() bool { return u != nil && u.On != nil }

// For is the users on one server.
func (u *KeyUsers) For(server string) []string {
	switch {
	case u == nil:
		return nil
	case u.On != nil:
		return u.On[server]
	}
	return u.All
}

// Allows says whether the key may log in to server as user. For a key whose users differ, a
// server that could not be named allows nobody.
func (u *KeyUsers) Allows(server, user string) bool {
	return user != "" && slices.Contains(u.For(server), user)
}

// Union is every user the key logs in as somewhere, sorted.
func (u *KeyUsers) Union() []string {
	if u == nil {
		return nil
	}
	if u.On == nil {
		return slices.Clone(u.All)
	}
	var out []string
	for _, s := range u.Servers {
		out = append(out, u.On[s]...)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// String is the one spelling of u.
func (u *KeyUsers) String() string {
	if u == nil {
		return ""
	}
	if u.On == nil {
		return strings.Join(u.All, ",")
	}
	var parts []string
	for _, s := range u.Servers {
		for _, name := range u.On[s] {
			parts = append(parts, name+"@"+s)
		}
	}
	return strings.Join(parts, ",")
}

// Words is u for a person: "root" or "root on web1, web2; ubuntu on proxy".
func (u *KeyUsers) Words() string {
	if u == nil {
		return ""
	}
	if u.On == nil {
		return strings.Join(u.All, ", ")
	}
	var order []string
	where := map[string][]string{}
	for _, s := range u.Servers {
		for _, name := range u.On[s] {
			if where[name] == nil {
				order = append(order, name)
			}
			where[name] = append(where[name], s)
		}
	}
	sort.Strings(order)
	parts := make([]string, len(order))
	for i, name := range order {
		parts[i] = name + " on " + strings.Join(where[name], ", ")
	}
	return strings.Join(parts, "; ")
}

// ParseKeyUsers reads the text back. It accepts only what String writes.
func ParseKeyUsers(text string) (*KeyUsers, error) {
	if text == "" {
		return nil, errors.New("no user is named")
	}
	out := &KeyUsers{}
	for _, part := range strings.Split(text, ",") {
		name, server, at := strings.Cut(part, "@")
		if !ValidUser(name) {
			return nil, fmt.Errorf("%q is not a user name", name)
		}
		if !at {
			out.All = append(out.All, name)
			continue
		}
		if !ValidName(server) {
			return nil, fmt.Errorf("%q is not a server name", server)
		}
		if out.On == nil {
			out.On = map[string][]string{}
		}
		if out.On[server] == nil {
			out.Servers = append(out.Servers, server)
		}
		out.On[server] = append(out.On[server], name)
	}
	if len(out.All) > 0 && out.On != nil {
		return nil, errors.New("users are named both for every server and for single ones")
	}
	// One spelling: sorted, nothing twice, a server's users together, and not the long form
	// where the short one says the same.
	var again *KeyUsers
	if out.On != nil {
		again = NewKeyUsers(out.Servers, func(s string) []string { return out.On[s] })
	} else {
		sorted := slices.Clone(out.All)
		sort.Strings(sorted)
		again = &KeyUsers{All: slices.Compact(sorted)}
	}
	if again.String() != text {
		return nil, errors.New("the users are not written the one way they are written")
	}
	return out, nil
}

// OpensText says which servers a key opens as whom, for a person: "web1, web2 as root" or
// "web1, web2 as root; proxy as ubuntu". users are the key's, for servers that name none.
func OpensText(hosts []HostAddr, users []string) string {
	if SignOfKey(users, hosts) {
		names := make([]string, len(hosts))
		for i, h := range hosts {
			names[i] = h.Name
		}
		return "signing files as " + strings.Join(SignNamespaces(names), ", ")
	}
	if cloud := CloudOfKey(users, hosts); cloud != "" {
		accounts := make([]string, len(hosts))
		for i, h := range hosts {
			accounts[i] = CloudAccount(h.Name)
		}
		return CloudWord(cloud) + " " + strings.Join(accounts, ", ") + ", for the " + CloudTool(cloud) + " command"
	}
	var order []string
	names := map[string][]string{}
	for _, h := range hosts {
		as := users
		if len(h.Users) > 0 {
			as = h.Users
		}
		who := strings.Join(as, ", ")
		if names[who] == nil {
			order = append(order, who)
		}
		names[who] = append(names[who], h.Name)
	}
	parts := make([]string, len(order))
	for i, who := range order {
		parts[i] = strings.Join(names[who], ", ") + " as " + who
	}
	return strings.Join(parts, "; ")
}
