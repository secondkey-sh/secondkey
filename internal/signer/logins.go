package signer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Logins that no unlock accounts for.
//
// While a key is unlocked, the local agent reads each host's own log of accepted logins and
// sends it here. A login made with the key at a time when no unlock was live, or on a host the
// unlock did not cover, is a finding: someone used the key without an approval. That can only
// be code with root on the agent machine that kept a password, which is the risk this cannot
// prevent. It can at least be noticed.
//
// The log is the host's, but the agent machine carries it. A machine that has been taken over
// can leave lines out. A finding is therefore evidence; no finding is not proof.

// Window is one stretch of time a key was unlocked for, and for which hosts.
type Window struct {
	Grant string    `json:"grant"`
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
	Hosts []string  `json:"hosts"`
}

// OtherMark counts logins with other keys on a host.
type OtherMark struct {
	Count int       `json:"count"`
	Last  time.Time `json:"last"`
}

const (
	// Clocks on the hosts and here differ a little, and a login starts before sshd logs it.
	windowSlack  = 90 * time.Second
	keepWindows  = 8 * 24 * time.Hour
	maxFindings  = 200
	maxLogReport = 5000
)

// openWindowLocked records that a key is unlocked from now for a grant.
func (c *Core) openWindowLocked(g *Grant) {
	c.st.Windows[g.Key] = append(c.st.Windows[g.Key], Window{Grant: g.ID, Start: c.now(), End: g.End, Hosts: slices.Clone(g.Hosts)})
}

// closeWindowLocked records that a grant ended early.
func (c *Core) closeWindowLocked(g *Grant) {
	now := c.now()
	for i := range c.st.Windows[g.Key] {
		w := &c.st.Windows[g.Key][i]
		if w.Grant == g.ID && w.End.After(now) {
			w.End = now
		}
	}
}

func (c *Core) pruneLoginsLocked() {
	now := c.now()
	for k, list := range c.st.Windows {
		c.st.Windows[k] = slices.DeleteFunc(list, func(w Window) bool { return now.Sub(w.End) > keepWindows })
	}
	for id, at := range c.st.SeenLogins {
		if now.Unix()-at > int64(keepWindows/time.Second) {
			delete(c.st.SeenLogins, id)
		}
	}
}

// hostLogins takes one host's log lines from the local agent and looks for logins with the key
// that no unlock accounts for.
func (c *Core) hostLogins(agent, name string, body []byte) (int, any) {
	var in wire.HostLogins
	if err := json.Unmarshal(body, &in); err != nil {
		return 400, errBody("bad request body")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	pk := c.pol.Key(name)
	ek := c.st.Keys[name]
	if pk == nil || pk.Agent != agent || ek == nil || !slices.Contains(pk.HostNames, in.Host) {
		return 404, errBody("no such key or host")
	}
	if len(in.Entries) > maxLogReport {
		in.Entries = in.Entries[len(in.Entries)-maxLogReport:]
	}
	now := c.now()
	fp := fingerprint(ek.PublicKey)
	// What happened before the first reading cannot be judged: the windows were not kept then.
	from, known := c.st.LogsFrom[name]
	if !known {
		from = now.Unix()
		for _, w := range c.st.Windows[name] {
			from = min(from, w.Start.Unix())
		}
		from = max(from, ek.Created.Unix())
		c.st.LogsFrom[name] = from
	}
	c.st.LogRead[in.Host] = now.Unix()
	if in.Unreadable {
		// The agent machine logged in and the log did not show even that login: it cannot be
		// read there. Remembered as a negative time, so the page can say so.
		c.st.LogRead[in.Host] = -now.Unix()
	}
	found := 0
	for _, e := range in.Entries {
		if e.Time.IsZero() || e.Time.Unix() < from || !userRE.MatchString(e.User) {
			continue
		}
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d\x00%s\x00%s\x00%s", name, in.Host, e.Time.Unix(), e.User, e.From, e.Fingerprint)))
		id := hex.EncodeToString(sum[:8])
		if _, seen := c.st.SeenLogins[id]; seen {
			continue
		}
		c.st.SeenLogins[id] = now.Unix()
		if e.Fingerprint != fp {
			m := c.st.OtherLogins[in.Host]
			if m == nil {
				m = &OtherMark{}
				c.st.OtherLogins[in.Host] = m
			}
			m.Count++
			if e.Time.After(m.Last) {
				m.Last = e.Time
			}
			continue
		}
		kind := "outside"
		for _, w := range c.st.Windows[name] {
			if e.Time.Before(w.Start.Add(-windowSlack)) || e.Time.After(w.End.Add(windowSlack)) {
				continue
			}
			if slices.Contains(w.Hosts, in.Host) {
				kind = ""
				break
			}
			kind = "uncovered"
		}
		if kind == "" {
			continue
		}
		f := wire.Finding{ID: id, Kind: kind, Key: name, Agent: agent, Host: in.Host, User: e.User, From: cleanAddr(e.From), Time: e.Time, Found: now}
		if err := c.log.Append("login_without_unlock", map[string]any{
			"finding": f.ID, "kind": f.Kind, "key": f.Key, "agent": agent, "host": f.Host, "user": f.User, "from": f.From, "time": f.Time.UTC(),
		}); err != nil {
			return 500, errBody("audit log: %v", err)
		}
		c.st.Findings = append(c.st.Findings, &Found{Finding: f})
		found++
	}
	if len(c.st.Findings) > maxFindings {
		c.st.Findings = c.st.Findings[len(c.st.Findings)-maxFindings:]
	}
	c.pruneLoginsLocked()
	c.broadcastLocked()
	if err := c.saveLocked(); err != nil {
		return 500, errBody("%v", err)
	}
	return 200, map[string]int{"findings": found}
}

// cleanAddr keeps an address only if it looks like one: it came out of a log line.
func cleanAddr(s string) string {
	if len(s) > 45 {
		return ""
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' || r == '.' || r == ':') {
			return ""
		}
	}
	return s
}

// Found is a finding and what has been done about it.
type Found struct {
	wire.Finding
	Announced bool   `json:"announced,omitempty"`
	Dismissed string `json:"dismissed,omitempty"` // by whom
}

func (c *Core) findingsLocked() []wire.Finding {
	out := []wire.Finding{}
	for _, f := range c.st.Findings {
		if f.Dismissed == "" {
			out = append(out, f.Finding)
		}
	}
	slices.SortFunc(out, func(a, b wire.Finding) int { return b.Time.Compare(a.Time) })
	return out
}

// Alerts returns the findings nobody has been told about yet, and marks them as told. The
// front end asks for these and sends a notification for each.
func (c *Core) Alerts() []wire.Finding {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []wire.Finding{}
	for _, f := range c.st.Findings {
		if !f.Announced && f.Dismissed == "" {
			f.Announced = true
			out = append(out, f.Finding)
		}
	}
	if len(out) > 0 {
		_ = c.saveLocked()
	}
	return out
}
