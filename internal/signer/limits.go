package signer

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/policy"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// What an agent can make the signer write down and keep, however often it calls. An agent may
// be misled, and the audit log is the one place that tells on it: so it must not be able to
// bury what it did, to make the log too long to show, or to keep the signer busy.

const (
	// maxRefusedPerHour: refused requests of one agent that get an entry each in an hour. The
	// next one says that there were more, and no other is written until the hour is over.
	maxRefusedPerHour = 30
	// maxRefusedHosts and maxRefusedWhy: how much of a refused request an entry keeps. Nothing
	// in it was checked by anybody: that is what it was refused for.
	maxRefusedHosts = 20
	maxRefusedWhy   = 300
	// quickTimes is how many times max_per_hour the requests may be that no person is asked
	// about: automatic ones, and those under access the approver opened.
	quickTimes = 20
	// keepQuick: how long the record of such a request is kept after its access ended. The
	// audit log has it for good.
	keepQuick = time.Hour
	// maxActivity: how long the Activity page's answer may be, as JSON. The socket to the front
	// end takes a line of 1 MiB; this leaves room for what goes around it.
	maxActivity = 900 << 10
)

// hourCount counts something of one agent within an hour. Not kept across a restart: an agent
// cannot restart the signer.
type hourCount struct {
	since time.Time
	n     int
}

// countLocked counts one more and returns how many there were within the hour, this one
// included.
func (c *Core) countLocked(m map[string]*hourCount, agent string) int {
	now := c.now()
	h := m[agent]
	if h == nil || now.Sub(h.since) >= time.Hour || now.Before(h.since) {
		h = &hourCount{since: now}
		m[agent] = h
	}
	h.n++
	return h.n
}

// logRefusedLocked writes a refused request down: its names where they have the shape of names,
// a few of them, and why it was refused, in brief.
func (c *Core) logRefusedLocked(agent string, in *wire.RequestCreate, why string) {
	n := c.countLocked(c.refusals, agent)
	if n > maxRefusedPerHour+1 {
		return
	}
	if n == maxRefusedPerHour+1 {
		_ = c.log.Append("refused", map[string]any{
			"agent": agent, "more": true,
			"why": fmt.Sprintf("%d requests were refused within an hour; any more in that hour are refused too, and not listed here", maxRefusedPerHour),
		})
		return
	}
	hosts, left := refusedHosts(in.Hosts)
	data := map[string]any{"agent": agent, "hosts": hosts, "why": cut(why, maxRefusedWhy)}
	if left > 0 {
		data["hosts_left_out"] = left
	}
	if u := refusedUser(in.User); u != "" {
		data["user"] = u
	}
	if slices.Contains([]string{policy.ModeAuto, policy.ModeSession, policy.ModeCommand, policy.ModeKey}, in.Mode) {
		data["mode"] = in.Mode
	}
	if wire.ValidName(in.Key) {
		data["key"] = in.Key
	}
	_ = c.log.Append("refused", data)
}

// refusedHosts is the servers and labels a refused request named that look like names, at most
// maxRefusedHosts of them, and how many it left out. Entries from before this was done are read
// through it too.
func refusedHosts(asked []string) (hosts []string, left int) {
	hosts = []string{}
	for _, raw := range asked {
		for _, s := range strings.Split(raw, ",") {
			s = strings.TrimSpace(s)
			switch name, _ := strings.CutPrefix(s, "label:"); {
			case s == "":
			case len(hosts) < maxRefusedHosts && wire.ValidName(name):
				hosts = append(hosts, s)
			default:
				left++
			}
		}
	}
	return hosts, left
}

func refusedUser(s string) string {
	if len(s) > maxRefusedWhy {
		return ""
	}
	if _, err := wire.ParseKeyUsers(s); err != nil {
		return ""
	}
	return s
}

// cut shortens a text to about max bytes, with nothing hidden left in it, and shows that it did.
func cut(s string, max int) string {
	if len(s) > max {
		s = strings.ToValidUTF8(s[:max], "") + "…"
	}
	return wire.PlainText(s)
}

// jsonSize is how long v is on the wire.
func jsonSize(v any) int {
	b, _ := json.Marshal(v)
	return len(b)
}
