package signer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sort"
	"time"

	"github.com/secondkey-sh/secondkey/internal/policy"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// What an iPhone reads beside the unlocks that wait: the keys and the Activity, as the approval
// site shows them (wire/phonekeys.go). Its device key reads, with no face, as it reads the
// list, and only once a passkey allowed the phone: before that, and for a phone that is gone,
// the answer is empty. Reading changes nothing, so it is not written to the audit log.
//
// A phone is told names and states, never an address, a host key, a line for authorized_keys,
// a fingerprint or anything that unlocks. Nothing it reads here is part of an approval: it
// approves a request from the request's own facts, which the request hash covers.

// keyUnlock is a key's live unlocks as the pages and the other Macs are told of them.
type keyUnlock struct {
	unlocked bool
	ends     time.Time // of the unlock that lasts longest
	by       string
	limited  []string // its servers, when fewer than the key's
	programs []string // of every live unlock, sorted
	opened   bool     // started on the approval site, and not taken up by the Mac yet
	last     time.Time
}

// keyUnlockLocked reads a key's unlocks from its grants. last is when the key was last unlocked
// as the signer wrote it down; a grant that released the half later says so too.
func (c *Core) keyUnlockLocked(pk *policy.Key, last time.Time) keyUnlock {
	u := keyUnlock{last: last}
	for _, g := range c.st.Grants {
		if g.Mode != policy.ModeKey || g.Key != pk.Name {
			continue
		}
		if !g.Open && len(g.Sealed) > 0 && g.Start.After(u.last) {
			u.last = g.Start
		}
		if !c.liveLocked(g) {
			continue
		}
		if g.Open {
			u.opened = true
			continue
		}
		u.programs = append(u.programs, c.programLocked(g))
		if u.unlocked && !g.End.After(u.ends) {
			continue
		}
		u.unlocked, u.by, u.ends, u.limited = true, g.Approver, g.End, nil
		if len(g.Hosts) < len(pk.HostNames) {
			u.limited = slices.Clone(g.Hosts)
		}
	}
	if u.unlocked {
		// One unlock is one thing to the person: the opened grant above it is not another.
		u.opened = false
		sort.Strings(u.programs)
	}
	return u
}

func unixOr0(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// phoneKeysLocked is every key of every Mac of this broker, as the phone called name is told of
// it: what it is for by name, its state, and whether this phone can approve it. Of a key that
// waits to be confirmed it is told that it waits, and no code: the phone confirms no key.
func (c *Core) phoneKeysLocked(name string) wire.PhoneKeys {
	out := wire.PhoneKeys{Keys: []wire.PhoneKey{}}
	p := c.allowedPhoneLocked(name)
	if p != nil {
		now := c.now()
		for i := range c.pol.Keys {
			pk := &c.pol.Keys[i]
			if c.pol.Agent(pk.Agent) == nil {
				continue
			}
			k := wire.PhoneKey{Agent: pk.Agent, Name: pk.Name, Hosts: slices.Clone(pk.HostNames), Users: pk.KeyUsers().Union(), Status: wire.KeyMissing}
			if k.Hosts == nil {
				k.Hosts = []string{}
			}
			if k.Users == nil {
				k.Users = []string{}
			}
			if seen, ok := c.seen[pk.Agent]; ok {
				k.Online = now.Sub(seen) < onlineWithin
			}
			if ek := c.st.Keys[pk.Name]; ek != nil && ek.Agent == pk.Agent {
				k.Status, k.Kept = wire.KeyUnconfirmed, keptBy(ek)
				if ek.Confirmed {
					k.Status = wire.KeyReady
					_, k.CanApprove = c.phoneCopyLocked(ek, name, p)
				}
				u := c.keyUnlockLocked(pk, ek.LastUnlocked)
				k.Unlocked, k.By, k.Limited, k.Programs, k.Opened = u.unlocked, u.by, u.limited, u.programs, u.opened
				k.LastUnlocked = unixOr0(u.last)
				if u.unlocked {
					k.Ends = u.ends.Unix()
				}
			}
			out.Keys = append(out.Keys, k)
		}
		sort.Slice(out.Keys, func(i, j int) bool {
			if out.Keys[i].Agent != out.Keys[j].Agent {
				return out.Keys[i].Agent < out.Keys[j].Agent
			}
			return out.Keys[i].Name < out.Keys[j].Name
		})
		for _, a := range c.pol.Agents {
			if n := c.st.Names[a.Name]; n != "" {
				if out.Names == nil {
					out.Names = map[string]string{}
				}
				out.Names[a.Name] = n
			}
		}
	}
	// Everything the phone is told names the answer, so a phone that waits hears of any change.
	// Nothing in it counts down: an unlock's end is a time, not the seconds left.
	b, _ := json.Marshal(out)
	h := sha256.Sum256(b)
	out.Have = hex.EncodeToString(h[:8])
	return out
}

// phoneKeys answers at once when the keys are not as the phone has them, and otherwise when
// they change or the wait is over.
func (c *Core) phoneKeys(ctx context.Context, name, have string, wait time.Duration) (int, any) {
	return 200, waitForChange(ctx, c, have, wait, func() (wire.PhoneKeys, string) {
		out := c.phoneKeysLocked(name)
		return out, out.Have
	})
}

// waitForChange reads an answer under the lock, and reads it again each time something changes,
// until it is not the one named have or the wait is over.
func waitForChange[T any](ctx context.Context, c *Core, have string, wait time.Duration, read func() (T, string)) T {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for {
		c.mu.Lock()
		out, now := read()
		ch := c.changed
		c.mu.Unlock()
		if wait == 0 || now != have {
			return out
		}
		select {
		case <-ch:
		case <-deadline.C:
			wait = 0
		case <-ctx.Done():
			wait = 0
		}
	}
}

// phoneActivityLocked is the approval site's history as the phone called name is told of it:
// the same stories, newest first, of one key or one Mac when the phone asks, as many whole ones
// as fit in one sealed answer.
func (c *Core) phoneActivityLocked(name string, in *wire.PhoneActivityAsk) (int, any) {
	out := wire.PhoneActivity{Stories: []wire.PhoneStory{}, Keys: []string{}, Agents: []string{}}
	if (in.Key != "" && !wire.ValidName(in.Key)) || (in.Agent != "" && !wire.ValidName(in.Agent)) {
		return 400, errBody("a key or a Mac is named by letters, digits, dots, dashes and underscores")
	}
	if c.allowedPhoneLocked(name) == nil {
		return 200, out
	}
	stories, err := c.storiesLocked()
	if err != nil {
		return 500, errBody("audit log: %v", err)
	}
	keys, agents := map[string]bool{}, map[string]bool{}
	for _, st := range stories {
		if st.Key != "" {
			keys[st.Key] = true
		}
		if st.Agent != "" {
			agents[st.Agent] = true
		}
	}
	for k := range keys {
		out.Keys = append(out.Keys, k)
	}
	for a := range agents {
		out.Agents = append(out.Agents, a)
	}
	sort.Strings(out.Keys)
	sort.Strings(out.Agents)
	// What the answer takes without a story, with room for More; then whole stories, newest
	// first, while they fit. A story is never cut.
	out.More = true
	b, _ := json.Marshal(out)
	out.More = false
	size := len(b)
	for i := len(stories) - 1; i >= 0; i-- {
		st := stories[i]
		if (in.Key != "" && st.Key != in.Key) || (in.Agent != "" && st.Agent != in.Agent) {
			continue
		}
		ps := phoneStory(st)
		b, err := json.Marshal(ps)
		if err != nil {
			return 500, errBody("%v", err)
		}
		if size+len(b)+1 > wire.MaxPhoneActivity || len(out.Stories) >= maxStories {
			out.More = true
			break
		}
		size += len(b) + 1
		out.Stories = append(out.Stories, ps)
	}
	return 200, out
}

// phoneStory is a story as a phone is told it: no certificate serials, no fingerprint, and only
// the last few logins.
func phoneStory(st *wire.Story) wire.PhoneStory {
	seconds := func(s string) int64 {
		d, err := time.ParseDuration(s)
		if err != nil || d < 0 {
			return 0
		}
		return int64(d / time.Second)
	}
	out := wire.PhoneStory{
		ID: st.ID, Time: unixOr0(st.Time), Agent: st.Agent, User: st.User, Mode: st.Mode, Hosts: slices.Clone(st.Hosts), Limited: slices.Clone(st.Limited),
		Command: st.Command, Repeat: st.Repeat, Reason: st.Reason, Requested: seconds(st.Requested), Scope: st.Scope, Program: st.Program,
		Status: st.Status, Approver: st.Approver, Passkey: st.Passkey, Decided: unixOr0(st.Decided), Granted: seconds(st.Granted),
		Ends: unixOr0(st.Ends), Certificates: st.Certificates, Ended: unixOr0(st.Ended), EndedBy: st.EndedBy, Why: st.Why,
		Opened: st.Opened, Parent: st.Parent, Note: st.Note, Key: st.Key, Released: st.Released, Signatures: st.Signatures,
		SignedHosts: slices.Clone(st.SignedHosts), Refused: st.Refused,
	}
	if out.Hosts == nil {
		out.Hosts = []string{}
	}
	logins := st.Logins
	if len(logins) > wire.MaxPhoneLogins {
		logins = logins[len(logins)-wire.MaxPhoneLogins:]
	}
	for _, l := range logins {
		out.Logins = append(out.Logins, wire.PhoneLogin{Time: unixOr0(l.Time), Host: l.Host, User: l.User})
	}
	return out
}
