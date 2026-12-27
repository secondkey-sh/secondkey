package client

import (
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// This Mac's own history, as the broker recorded it, for `secondkey activity` and the app's
// Activity page. It is the broker's word, read and shown: nothing here unlocks, locks or
// changes anything, and nothing from it is stored, written into ssh's configuration or used
// in a path. A taken-over broker can show a wrong history, as it can on the approval site.
//
// What is shown is still checked first (rule 12): a story that is not this Mac's, or that
// names a key or a server by something that is no name, is left out, and every text is made
// plain and short before a person's terminal or the app sees it.

// The longest a text of a story is shown. The signer cuts them shorter; these only bound what
// a broker that was taken over could put on the screen.
const (
	maxStoryText    = 1000
	maxStoryCommand = 4000
	maxStoryHosts   = 5000
)

// Activity asks the broker for this Mac's stories, newest first, of one key when key is set.
func (c *Client) Activity(key string) (*wire.AgentActivity, error) {
	if key != "" && !wire.ValidName(key) {
		return nil, errors.New("a key is named by letters, digits, dots, dashes and underscores")
	}
	path := "/v1/activity"
	if key != "" {
		path += "?key=" + url.QueryEscape(key)
	}
	var in wire.AgentActivity
	if status, err := c.call("GET", path, nil, &in); err != nil {
		if status == 404 {
			return nil, errors.New("the approval service is older than this command and keeps no Activity for it: upgrade SecondKey where the approval service runs. The approval site shows the Activity meanwhile")
		}
		return nil, err
	}
	out := &wire.AgentActivity{Stories: []wire.PhoneStory{}, Keys: []string{}, More: in.More}
	for i := range in.Stories {
		st := &in.Stories[i]
		if (key != "" && st.Key != key) || !shownStory(c.Cfg.Agent, st) {
			// Left out, and said so: there is more than is shown.
			out.More = true
			continue
		}
		out.Stories = append(out.Stories, *st)
	}
	for _, k := range in.Keys {
		if wire.ValidName(k) && !slices.Contains(out.Keys, k) {
			out.Keys = append(out.Keys, k)
		}
	}
	slices.Sort(out.Keys)
	return out, nil
}

// plainLine is a text of the broker's as one plain line of at most max bytes.
func plainLine(s string, max int) string {
	s = strings.Join(strings.Fields(wire.PlainText(s)), " ")
	if len(s) > max {
		s = strings.ToValidUTF8(s[:max], "") + "…"
	}
	return s
}

// shownStory says whether a story may be shown as this Mac's, and makes its texts plain. Names
// must be names: the key, each server (a refused request may have named a label, as
// "label:NAME"), each user. A code or a state this version does not know is not passed on as
// the broker wrote it.
func shownStory(agent string, st *wire.PhoneStory) bool {
	if st.Agent != agent || (st.Key != "" && !wire.ValidName(st.Key)) || !slices.Contains(wire.StoryStatuses, st.Status) {
		return false
	}
	if st.ID != "" && !wire.ValidID(st.ID) {
		return false
	}
	if len(st.Hosts) > maxStoryHosts || len(st.Limited) > maxStoryHosts || len(st.SignedHosts) > maxStoryHosts || len(st.Logins) > wire.MaxPhoneLogins {
		return false
	}
	for _, list := range [][]string{st.Hosts, st.Limited, st.SignedHosts} {
		for _, h := range list {
			if name, _ := strings.CutPrefix(h, "label:"); !wire.ValidName(name) {
				return false
			}
		}
	}
	for _, t := range []int64{st.Time, st.Requested, st.Decided, st.Granted, st.Ends, st.Ended} {
		if t < 0 {
			return false
		}
	}
	if st.Certificates < 0 || st.Signatures < 0 {
		return false
	}
	// The users as a key's are written, or one user of a certificate; anything else is not shown.
	if _, err := wire.ParseKeyUsers(st.User); err != nil && !wire.ValidUser(st.User) {
		st.User = ""
	}
	for i := range st.Logins {
		l := &st.Logins[i]
		if l.Time < 0 || (l.Host != "" && !wire.ValidName(l.Host)) {
			return false
		}
		if l.User != "" && !wire.ValidUser(l.User) {
			l.User = ""
		}
	}
	if st.Hosts == nil {
		st.Hosts = []string{}
	}
	if st.Parent != "" && !wire.ValidID(st.Parent) {
		st.Parent = ""
	}
	if st.Refused != "" && !slices.Contains(wire.RefusedReasons, st.Refused) {
		st.Refused = "unknown-reason"
	}
	if st.Scope != "" && st.Scope != "session" && st.Scope != "app" && st.Scope != "any" {
		st.Scope = ""
	}
	st.Mode = plainLine(st.Mode, 20)
	st.Reason, st.Note, st.Why = plainLine(st.Reason, maxStoryText), plainLine(st.Note, maxStoryText), plainLine(st.Why, maxStoryText)
	st.Program, st.Approver, st.EndedBy = plainLine(st.Program, 200), plainLine(st.Approver, 100), plainLine(st.EndedBy, 100)
	st.Command = wire.PlainText(st.Command)
	if len(st.Command) > maxStoryCommand {
		st.Command = strings.ToValidUTF8(st.Command[:maxStoryCommand], "") + "…"
	}
	return true
}

// activity is the local agent's answer to "activity": what the broker says of this Mac's
// requests. Anyone who may ask this agent for its status may read it: the stories are of
// requests made on this Mac.
func (a *KeyAgent) activity(key string) AgentReply {
	act, err := a.c.Activity(key)
	if err != nil {
		return AgentReply{Error: err.Error()}
	}
	return AgentReply{Status: "ok", Activity: act}
}
