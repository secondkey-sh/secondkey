package signer

import (
	"slices"
	"sort"
	"time"

	"github.com/secondkey-sh/secondkey/internal/audit"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

const maxStories = 200

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func strs(m map[string]any, k string) []string {
	list, _ := m[k].([]any)
	out := make([]string, 0, len(list))
	for _, v := range list {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func when(m map[string]any, k string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, str(m, k))
	return t
}

// storiesLocked assembles the audit log into one story per request, oldest first: who asked
// for what, how it was decided, what was issued and how it ended. The Activity page and the
// iPhone app are told the same stories (phonekeys.go).
func (c *Core) storiesLocked() ([]*wire.Story, error) {
	recs, err := audit.Read(LogPath(c.dir))
	if err != nil {
		return nil, err
	}
	now := c.now()
	byID := map[string]*wire.Story{}
	var order []*wire.Story
	add := func(st *wire.Story) *wire.Story {
		order = append(order, st)
		if st.ID != "" {
			byID[st.ID] = st
		}
		return st
	}
	for _, r := range recs {
		d := r.Data
		switch r.Event {
		case "request_created":
			add(&wire.Story{
				ID: str(d, "request"), Time: r.Time, Agent: str(d, "agent"), User: str(d, "user"),
				Mode: str(d, "mode"), Hosts: strs(d, "hosts"), Command: str(d, "command"), Repeat: d["repeat"] == true,
				Reason: str(d, "reason"), Requested: str(d, "duration"), Status: "pending",
				Key: str(d, "key"), Fingerprint: str(d, "fingerprint"),
				Scope: str(d, "scope"), Program: str(d, "program"),
			})
		case "refused":
			add(&wire.Story{
				Time: r.Time, Agent: str(d, "agent"), User: str(d, "user"), Mode: str(d, "mode"),
				Hosts: strs(d, "hosts"), Status: "refused", Why: str(d, "why"), Key: str(d, "key"),
			})
		case "grant_opened":
			mode := str(d, "mode")
			if mode == "" {
				mode = "session"
			}
			add(&wire.Story{
				ID: str(d, "grant"), Time: r.Time, Agent: str(d, "agent"), User: str(d, "user"),
				Key: str(d, "key"), Fingerprint: str(d, "fingerprint"),
				Mode: mode, Hosts: strs(d, "hosts"), Status: "live", Opened: true,
				Approver: str(d, "approver"), Passkey: d["passkey"] != nil, Decided: r.Time,
				Granted: str(d, "duration"), Ends: when(d, "ends"), Note: str(d, "note"),
			})
		case "approved":
			if st := byID[str(d, "request")]; st != nil {
				st.Status, st.Approver, st.Decided = "live", str(d, "approver"), r.Time
				st.Granted, st.Ends, st.Parent = str(d, "duration"), when(d, "ends"), str(d, "under")
				st.Passkey = d["passkey"] != nil
				// An entry from before approvals for fewer servers has no hosts, and was for all.
				if granted := strs(d, "hosts"); len(granted) > 0 && slices.ContainsFunc(st.Hosts, func(h string) bool { return !slices.Contains(granted, h) }) {
					st.Limited = granted
				}
			}
		case "denied":
			if st := byID[str(d, "request")]; st != nil {
				st.Status, st.Approver, st.Decided = "denied", str(d, "approver"), r.Time
				st.Passkey = d["passkey"] != nil
			}
		case "expired":
			if st := byID[str(d, "request")]; st != nil {
				st.Status, st.Decided = "expired", r.Time
			}
		case "cancelled":
			if st := byID[str(d, "request")]; st != nil {
				st.Status, st.Decided, st.EndedBy = "cancelled", r.Time, str(d, "by")
			}
		case "certificate_issued":
			if st := byID[str(d, "grant")]; st != nil {
				serial, _ := d["serial"].(float64)
				st.Certificates++
				if st.FirstSerial == 0 {
					st.FirstSerial = uint64(serial)
				}
				st.LastSerial = uint64(serial)
			}
		case "secret_released":
			if st := byID[str(d, "grant")]; st != nil {
				st.Released = true
			}
		case "key_signature":
			if st := byID[str(d, "grant")]; st != nil {
				st.Signatures++
				if h := str(d, "host"); h != "" && !slices.Contains(st.SignedHosts, h) {
					st.SignedHosts = append(st.SignedHosts, h)
				}
				// The last fifty, so a busy grant does not fill the page.
				st.Logins = append(st.Logins, wire.Login{Time: r.Time, Host: str(d, "host"), User: str(d, "user")})
				if len(st.Logins) > 50 {
					st.Logins = st.Logins[len(st.Logins)-50:]
				}
			}
		case "unlock_refused":
			// The local agent would not unlock, under this grant or under the one the approver
			// opened above it. The entries that end them follow.
			for _, id := range []string{str(d, "grant"), str(d, "under")} {
				if st := byID[id]; st != nil && id != "" {
					st.Refused = str(d, "reason")
				}
			}
		case "released":
			if st := byID[str(d, "grant")]; st != nil {
				st.Ended, st.EndedBy = r.Time, str(d, "by")
				st.Status = "revoked"
				if st.EndedBy == "agent" {
					st.Status = "released"
				}
			}
		case "grant_ended":
			if st := byID[str(d, "grant")]; st != nil {
				st.Status, st.Ended = "ended", r.Time
			}
		}
	}

	for _, st := range order {
		// A grant whose end passed while the signer was not running has no closing entry.
		if st.Status == "live" && !st.Ends.IsZero() && !now.Before(st.Ends) {
			st.Status, st.Ended = "ended", st.Ends
		}
		if st.Hosts == nil {
			st.Hosts = []string{}
		}
	}
	return order, nil
}

// activityLocked is the Activity page: the stories, newest first, as the approver filters them.
func (c *Core) activityLocked(s *session, in *wire.UIRequest) (int, any) {
	order, err := c.storiesLocked()
	if err != nil {
		return 500, errBody("audit log: %v", err)
	}
	out := wire.UIActivity{Approver: s.Approver, Stories: []wire.Story{}, Pending: len(c.pendingLocked())}
	agents, hosts, keys := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i := len(order) - 1; i >= 0; i-- {
		st := order[i]
		agents[st.Agent] = true
		for _, h := range st.Hosts {
			hosts[h] = true
		}
		if st.Key != "" {
			keys[st.Key] = true
		}
		if (in.Agent != "" && st.Agent != in.Agent) || (in.Host != "" && !slices.Contains(st.Hosts, in.Host)) || (in.Key != "" && st.Key != in.Key) ||
			(in.Status != "" && st.Status != in.Status) {
			continue
		}
		if len(out.Stories) < maxStories {
			out.Stories = append(out.Stories, *st)
		}
	}
	for a := range agents {
		out.Agents = append(out.Agents, a)
	}
	for h := range hosts {
		out.Hosts = append(out.Hosts, h)
	}
	out.Keys = []string{}
	for k := range keys {
		out.Keys = append(out.Keys, k)
	}
	sort.Strings(out.Keys)
	sort.Strings(out.Agents)
	sort.Strings(out.Hosts)
	return 200, out
}
