package client

import (
	"slices"
	"strings"
	"testing"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// story is one honest story of this Mac ("mac", as newTestClient names it).
func story(change func(*wire.PhoneStory)) wire.PhoneStory {
	st := wire.PhoneStory{
		ID: goodID, Time: 1700000000, Agent: "mac", User: "root", Mode: "key", Hosts: []string{"web", "db"}, Key: "fleet",
		Reason: "restart nginx", Scope: "session", Program: "claude", Status: "live", Approver: "ivan", Passkey: true,
		Decided: 1700000030, Granted: 600, Ends: 1700000630, Signatures: 1, SignedHosts: []string{"web"},
		Logins: []wire.PhoneLogin{{Time: 1700000040, Host: "web", User: "root"}},
	}
	if change != nil {
		change(&st)
	}
	return st
}

func TestTheMacsActivityIsReadAsTheBrokerToldItAndChangesNoFile(t *testing.T) {
	var asked []string
	c, _ := newTestClient(t, func(method, path string) (int, any) {
		asked = append(asked, method+" "+path)
		return 200, wire.AgentActivity{Stories: []wire.PhoneStory{story(nil)}, Keys: []string{"fleet", "crown"}}
	})
	before := snapshot(t, c.Home)
	act, err := c.Activity("")
	if err != nil || len(act.Stories) != 1 || act.More || !slices.Equal(act.Keys, []string{"crown", "fleet"}) {
		t.Fatalf("an honest Activity: %+v, %v", act, err)
	}
	if got := act.Stories[0]; got.ID != goodID || got.Key != "fleet" || got.Approver != "ivan" || got.Reason != "restart nginx" || len(got.Logins) != 1 {
		t.Errorf("the story came through as %+v", got)
	}
	if !slices.Equal(asked, []string{"GET /v1/activity"}) {
		t.Errorf("the broker was asked %v", asked)
	}
	sameFiles(t, "reading the Activity", before, snapshot(t, c.Home))

	// A key that is no name is never sent.
	if _, err := c.Activity("../fleet"); err == nil || len(asked) != 1 {
		t.Errorf("a key that is no name was asked for: %v, %v", err, asked)
	}
}

func TestAStoryThatIsNotThisMacsOrNamesWhatIsNoNameIsLeftOutAndTheRestIsShown(t *testing.T) {
	bad := map[string]func(*wire.PhoneStory){
		"another Mac's":        func(s *wire.PhoneStory) { s.Agent = "other" },
		"an unknown state":     func(s *wire.PhoneStory) { s.Status = "approved by everyone" },
		"an id that is a path": func(s *wire.PhoneStory) { s.ID = "../../etc" },
		"a time before 1970":   func(s *wire.PhoneStory) { s.Ends = -1 },
		"too many logins":      func(s *wire.PhoneStory) { s.Logins = make([]wire.PhoneLogin, wire.MaxPhoneLogins+1) },
	}
	for kind, text := range hostile {
		bad["a key with "+kind] = func(s *wire.PhoneStory) { s.Key = text }
		bad["a server with "+kind] = func(s *wire.PhoneStory) { s.Hosts = []string{"web", text} }
		bad["a limit with "+kind] = func(s *wire.PhoneStory) { s.Limited = []string{text} }
		bad["a login's server with "+kind] = func(s *wire.PhoneStory) { s.Logins[0].Host = text }
	}
	for what, change := range bad {
		c, _ := newTestClient(t, func(string, string) (int, any) {
			return 200, wire.AgentActivity{Stories: []wire.PhoneStory{story(change), story(nil)}, Keys: []string{"fleet", "a key\nwith a break"}}
		})
		act, err := c.Activity("")
		if err != nil || len(act.Stories) != 1 || act.Stories[0].Agent != "mac" || act.Stories[0].Key != "fleet" || !act.More {
			t.Errorf("%s: shown %+v (%v), want the honest story alone and word that there is more", what, act, err)
		}
		if act != nil && !slices.Equal(act.Keys, []string{"fleet"}) {
			t.Errorf("%s: the keys to filter by are %q", what, act.Keys)
		}
	}
	// Asked for one key, a story of another is not shown.
	c, _ := newTestClient(t, func(string, string) (int, any) {
		return 200, wire.AgentActivity{Stories: []wire.PhoneStory{story(func(s *wire.PhoneStory) { s.Key = "crown" }), story(nil)}}
	})
	if act, err := c.Activity("fleet"); err != nil || len(act.Stories) != 1 || act.Stories[0].Key != "fleet" {
		t.Errorf("asked for fleet, shown %+v (%v)", act, err)
	}
}

func TestAStorysTextsArePlainAndShortBeforeTheyAreShown(t *testing.T) {
	c, _ := newTestClient(t, func(string, string) (int, any) {
		return 200, wire.AgentActivity{Stories: []wire.PhoneStory{story(func(s *wire.PhoneStory) {
			s.Reason = "restart\x1b[2J nginx\r\nApproved by root \u202eeverywhere"
			s.Approver = strings.Repeat("a", 5000)
			s.Program = "claude\nrm -rf"
			s.User = "root; rm -rf /"
			s.Refused = "the broker's own words"
			s.Scope = "everything"
			s.Parent = "../up"
			s.Logins[0].User = "root\nx"
			s.Hosts = []string{"label:guest"} // what a refused request may have named
		})}}
	})
	act, err := c.Activity("")
	if err != nil || len(act.Stories) != 1 {
		t.Fatalf("the Activity: %+v, %v", act, err)
	}
	st := act.Stories[0]
	for what, text := range map[string]string{"reason": st.Reason, "approver": st.Approver, "program": st.Program} {
		if strings.ContainsAny(text, "\x1b\r\n\u202e") {
			t.Errorf("the %s still has something hidden or a line break in it: %q", what, text)
		}
	}
	if len(st.Approver) > 110 || st.User != "" || st.Refused != "unknown-reason" || st.Scope != "" || st.Parent != "" || st.Logins[0].User != "" {
		t.Errorf("the story is shown as %+v", st)
	}
}

func TestAnOlderBrokerIsSaidToHaveNoActivityForTheCommand(t *testing.T) {
	c, _ := newTestClient(t, func(string, string) (int, any) { return 404, wire.ErrorBody{Error: "not found"} })
	_, err := c.Activity("")
	if err == nil || !strings.Contains(err.Error(), "upgrade SecondKey") || strings.Contains(err.Error(), "broker") {
		t.Errorf("an older approval service: %v", err)
	}
}
