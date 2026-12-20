package signer

import (
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/audit"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// What an agent can make the broker show, write down and keep.

// reply is one page call's answer and how long it is on the wire.
func (f *fixture) reply(op string, in wire.UIRequest) (int, string) {
	payload, _ := json.Marshal(in)
	status, body := f.core.HandleUI(op, payload)
	b, _ := json.Marshal(body)
	return status, string(b)
}

// reopen starts the signer again on the same files.
func (f *fixture) reopen() []string {
	f.t.Helper()
	f.core.Close()
	core, warn, err := Open(filepath.Join(f.dir, "policy.toml"), f.dir)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { core.Close() })
	core.now = func() time.Time { return f.clock }
	f.core = core
	return warn
}

// logFull stands in for a full disk: the audit log may grow by room bytes and no more.
func (f *fixture) logFull(room int64) (undo func()) {
	f.t.Helper()
	signal.Ignore(syscall.SIGXFSZ)
	st, err := os.Stat(LogPath(f.dir))
	if err != nil {
		f.t.Fatal(err)
	}
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		f.t.Fatal(err)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: uint64(st.Size() + room), Max: old.Max}); err != nil {
		f.t.Fatal(err)
	}
	return func() { syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old) }
}

func TestACommandThatReadsDifferentlyFromWhatRunsIsRefused(t *testing.T) {
	f := setup(t)
	for _, cmd := range []string{
		"uptime \u202e\u2066; rm -rf /srv/db \u2069\u2066# old: \u2069", "echo a\u200bb", "echo \x1b[2K", "echo a\rb", "echo a\u2028b", "echo \u0085",
	} {
		var e wire.ErrorBody
		status, body := f.core.HandleAPI(t.Context(), f.envelope("ops-agent", f.agent, "POST", "/v1/requests",
			wire.RequestCreate{Mode: "command", User: "root", Hosts: []string{"vm1"}, Command: cmd, PublicKey: f.somePub()}))
		b, _ := json.Marshal(body)
		json.Unmarshal(b, &e)
		if status != 403 || !strings.Contains(e.Error, "cannot be seen") {
			t.Errorf("%q: %d %s", cmd, status, e.Error)
		}
	}
	if status, _ := f.request("command", "root", "for i in 1 2; do\n\techo \"Привет 日本\" \u2764\ufe0f\ndone", "vm1"); status != 202 {
		t.Errorf("a command with lines, tabs and other scripts: %d", status)
	}
}

func (f *fixture) somePub() string { _, pub := newKey(f.t); return pub }

func TestNothingHiddenInAReasonReachesThePageOrTheSignedText(t *testing.T) {
	f := setup(t)
	ask := func(reason string) (int, wire.RequestView) {
		var v wire.RequestView
		status := f.call("POST", "/v1/requests", wire.RequestCreate{Mode: "session", User: "root", Hosts: []string{"vm1"}, Reason: reason, PublicKey: f.somePub()}, &v)
		return status, v
	}
	// A joined emoji is an ordinary thing to write: the request goes on.
	status, v := ask("deploy \U0001f469\u200d\U0001f4bb \u202etxt")
	if status != 202 || v.Reason != "deploy \U0001f469\U0001f4bb \ufffdtxt" {
		t.Errorf("%d %q", status, v.Reason)
	}
	if r := f.core.st.Requests[v.ID]; r.Reason != v.Reason || v.Hash != fmt.Sprintf("%x", requestHash(r)) {
		t.Error("the hash to sign is not of the reason shown")
	}
	// An unlock's reason is compared by the Mac with what it sent, so the signer changes none.
	f.readyKey("fleet")
	recipient := "nBZGdBzZGiJMZ8eFYhyrX7rk8kmo4BYbxFbT7HWTWGU="
	if status := f.call("POST", "/v1/requests", wire.RequestCreate{Mode: "key", Key: "fleet", Recipient: recipient, Reason: "a\u200db"}, nil); status != 403 {
		t.Errorf("an unlock with a hidden character in its reason: %d, want 403", status)
	}
	clean := wire.PlainText("a\u200db \u202e")
	if status := f.call("POST", "/v1/requests", wire.RequestCreate{Mode: "key", Key: "fleet", Recipient: recipient, Reason: clean}, &v); status != 202 || v.Reason != clean {
		t.Errorf("the same as the Mac sends it: %d %q", status, v.Reason)
	}
	if status := f.call("POST", "/v1/requests", wire.RequestCreate{Mode: "key", Key: "fleet", Recipient: recipient, Scope: "session", Program: "claude\u202e"}, nil); status != 403 {
		t.Errorf("a program with a hidden character in its name: %d, want 403", status)
	}
	// The approver's own note is signed too.
	if status := f.act(wire.UIRequest{Action: "open", Key: "fleet", Duration: "5m", Note: "for \u2066maria"}); status != 200 {
		t.Fatalf("open: %d", status)
	}
	for _, g := range f.grants() {
		if g.Open && (g.Note != "for \ufffdmaria" || !strings.Contains(g.Proof.Intent, g.Note)) {
			t.Errorf("note %q in %q", g.Note, g.Proof.Intent)
		}
	}
	// The log from before holds what it holds; the page shows nothing hidden of it.
	f.core.log.Append("request_created", map[string]any{"request": "0123456789ab", "agent": "ops-agent", "hosts": []string{"vm1"}, "mode": "command", "command": "a\u202eb", "reason": "c\u2066d", "program": "e\u2069f"})
	if s := f.stories()["0123456789ab"]; s.Command != "a\ufffdb" || s.Reason != "c\ufffdd" || s.Program != "e\ufffdf" {
		t.Errorf("an old entry is shown as %q %q %q", s.Command, s.Reason, s.Program)
	}
}

func TestSignInsNobodyFinishesStopNoSignedInPersonFromLockingOrAnybodyFromSigningIn(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	_, v, _ := f.unlock("fleet")
	f.approve(v.ID, "")
	var lock wire.UIChallenge
	if status := f.ui("act.begin", wire.UIRequest{Token: f.token, Action: "revoke", ID: v.ID}, &lock); status != 200 {
		t.Fatal(status)
	}
	for range maxSignins + 300 {
		if status := f.ui("signin.begin", wire.UIRequest{}, nil); status != 200 {
			t.Fatalf("a sign-in was refused because of others: %d", status)
		}
	}
	if n := len(f.core.signins); n != maxSignins {
		t.Errorf("%d sign-ins are kept, want at most %d", n, maxSignins)
	}
	// The lock begun before all that still counts, and so does a new one.
	if status := f.ui("act.finish", wire.UIRequest{Token: f.token, ChallengeID: lock.ChallengeID, Assertion: f.key.Assert(decodeChallenge(t, lock))}, nil); status != 200 {
		t.Errorf("lock: %d", status)
	}
	if f.signin(f.key) == "" {
		t.Error("signing in does not work")
	}
	// Unfinished actions are many only if somebody signed in makes them, and they too give way.
	_, v, _ = f.unlock("fleet")
	f.approve(v.ID, "")
	for range maxChallenges + 10 {
		f.ui("act.begin", wire.UIRequest{Token: f.token, Action: "revoke", ID: v.ID}, nil)
	}
	if status := f.act(wire.UIRequest{Action: "revoke", ID: v.ID}); status != 200 || len(f.core.challenges) > maxChallenges {
		t.Errorf("lock with the table full: %d, %d kept", status, len(f.core.challenges))
	}
	// One kind is not taken for the other.
	var in wire.UIChallenge
	f.ui("signin.begin", wire.UIRequest{}, &in)
	if status := f.ui("act.finish", wire.UIRequest{Token: f.token, ChallengeID: in.ChallengeID, Assertion: f.key.Assert(decodeChallenge(t, in))}, nil); status != 400 {
		t.Errorf("a sign-in's challenge finished an action: %d", status)
	}
}

func TestAnEnrolmentLinkHoldsOnePromptAtATime(t *testing.T) {
	f := setup(t)
	link, err := f.core.ApproverAdd("maria")
	if err != nil {
		t.Fatal(err)
	}
	token := link[strings.LastIndex(link, "/")+1:]
	for range 50 {
		f.ui("enrol.begin", wire.UIRequest{EnrolToken: token}, nil)
	}
	if n := len(f.core.challenges); n != 1 {
		t.Errorf("a link took %d places among the prompts of signed-in people", n)
	}
}

func (f *fixture) refusals() []audit.Record {
	var out []audit.Record
	for _, r := range f.events() {
		if r.Event == "refused" {
			out = append(out, r)
		}
	}
	return out
}

func TestRefusedRequestsLeaveLittleInTheLogAndOnlySoOften(t *testing.T) {
	f := setup(t)
	junk := strings.Repeat("x", 60000)
	many := []string{"vm1", "label:guest", "vm1,vm2", "a b", "\u202evm1", junk}
	for i := range 100 {
		many = append(many, fmt.Sprintf("host%d", i))
	}
	f.call("POST", "/v1/requests", wire.RequestCreate{Mode: "session", User: "root", Hosts: many, Reason: junk}, nil)
	f.call("POST", "/v1/requests", wire.RequestCreate{Mode: junk, User: junk, Key: junk, Hosts: []string{junk}}, nil)
	got := f.refusals()
	if len(got) != 2 {
		t.Fatalf("%d entries", len(got))
	}
	if hosts := strs(got[0].Data, "hosts"); len(hosts) != maxRefusedHosts || hosts[0] != "vm1" || hosts[1] != "label:guest" || hosts[3] != "vm2" || got[0].Data["hosts_left_out"] != 87.0 {
		t.Errorf("servers kept: %v, left out %v", hosts, got[0].Data["hosts_left_out"])
	}
	for _, r := range got {
		if b, _ := json.Marshal(r.Data); len(b) > 2000 || strings.Contains(string(b), "\u202e") {
			t.Errorf("an entry of %d bytes", len(b))
		}
	}
	// One line for each, then one that says there were more, then none.
	for range 200 {
		f.call("POST", "/v1/requests", wire.RequestCreate{Mode: "session", User: "root", Hosts: []string{"nowhere"}}, nil)
	}
	got = f.refusals()
	if len(got) != maxRefusedPerHour+1 || got[len(got)-1].Data["more"] != true || !strings.Contains(str(got[len(got)-1].Data, "why"), "not listed here") {
		t.Errorf("202 refusals in an hour wrote %d entries, the last %v", len(got), got[len(got)-1].Data)
	}
	// Another agent's are counted apart, and the next hour starts again.
	f.asOther("POST", "/v1/requests", wire.RequestCreate{Mode: "session", User: "root", Hosts: []string{"nowhere"}}, nil)
	f.clock = f.clock.Add(time.Hour)
	f.call("POST", "/v1/requests", wire.RequestCreate{Mode: "session", User: "root", Hosts: []string{"nowhere"}}, nil)
	if n := len(f.refusals()); n != maxRefusedPerHour+3 {
		t.Errorf("%d entries, want two more", n)
	}
}

func TestTheHistoryIsShownWhateverTheLogHolds(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	_, v, _ := f.unlock("fleet")
	f.approve(v.ID, "")
	// As an earlier version wrote a refused request down: whole, at any length.
	junk := strings.Repeat("x", 63000)
	for i := range 40 {
		name := fmt.Sprintf("%d%s", i, junk)
		f.core.log.Append("refused", map[string]any{"agent": "ops-agent", "hosts": []string{name, "gone"}, "user": name, "mode": name, "key": name, "why": "unknown host " + name})
	}
	status, body := f.reply("activity", wire.UIRequest{Token: f.token})
	if status != 200 || len(body) > 100_000 || !strings.Contains(body, v.ID) {
		t.Errorf("the page: %d, %d bytes, the unlock shown: %t", status, len(body), strings.Contains(body, v.ID))
	}
	var page wire.UIActivity
	json.Unmarshal([]byte(body), &page)
	if !slices.Equal(page.Hosts, []string{"vm1", "vm2"}) || !slices.Equal(page.Keys, []string{"fleet"}) || page.More {
		t.Errorf("filters: servers %v, keys %v, more %t", page.Hosts, page.Keys, page.More)
	}
	act, err := p.Activity("", "")
	if err != nil || !slices.ContainsFunc(act.Stories, func(s wire.PhoneStory) bool { return s.ID == v.ID }) {
		t.Errorf("the phone is told %d stories (%v) without the unlock", len(act.Stories), err)
	}

	// Entries that are long for a good reason: servers by the thousand. The answer stays within
	// what the socket carries, newest first, and says there is more.
	var hosts []string
	for i := range 2000 {
		hosts = append(hosts, fmt.Sprintf("a-rather-long-server-name-%04d", i))
	}
	for i := range 60 {
		f.core.log.Append("request_created", map[string]any{"request": fmt.Sprintf("%012x", i), "agent": "ops-agent", "hosts": hosts, "mode": "key", "key": "fleet"})
	}
	status, body = f.reply("activity", wire.UIRequest{Token: f.token})
	page = wire.UIActivity{}
	json.Unmarshal([]byte(body), &page)
	if status != 200 || len(body) > maxActivity || !page.More || len(page.Stories) < 5 || page.Stories[0].ID != fmt.Sprintf("%012x", 59) {
		t.Errorf("the page: %d, %d bytes, %d stories, more %t", status, len(body), len(page.Stories), page.More)
	}
	// Each of these is too long for a phone's whole answer. They do not stand in front of the rest.
	act, err = p.Activity("", "")
	if err != nil || !act.More || !slices.ContainsFunc(act.Stories, func(s wire.PhoneStory) bool { return s.ID == v.ID }) {
		t.Errorf("the phone is told %d stories, more %t (%v)", len(act.Stories), act.More, err)
	}
}

func TestAnUnlockThatEndedGivesTheHalfToNobody(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	_, v, _ := f.unlock("fleet")
	f.approve(v.ID, "")
	var got wire.RequestView
	f.call("GET", "/v1/requests/"+v.ID, nil, &got)
	if got.Grant == nil || got.Grant.Sealed == "" || got.Grant.Proof == nil || got.Grant.Left == 0 {
		t.Fatalf("while it is live: %+v", got.Grant)
	}
	if err := f.core.Revoke(v.ID, "console"); err != nil {
		t.Fatal(err)
	}
	got = wire.RequestView{}
	f.call("GET", "/v1/requests/"+v.ID, nil, &got)
	if g := got.Grant; got.Status != StatusApproved || g == nil || g.Sealed != "" || g.Answer != "" || g.AnswerKey != "" || g.Proof != nil || g.Left != 0 {
		t.Errorf("after it was locked the agent is given %+v", got.Grant)
	}
	// An older agent takes that for an approval with no signature. The history does not say so.
	f.call("POST", "/v1/keys/fleet/refused", wire.KeyRefused{Grant: v.ID, Reason: wire.RefusedNoProof}, nil)
	if s := storyOf(t, f, v.ID); s.Refused != "" || s.Status != "revoked" {
		t.Errorf("the history says %s, refused %q", s.Status, s.Refused)
	}

	_, c := f.request("session", "root", "", "vm1")
	f.approve(c.ID, "")
	got = wire.RequestView{}
	f.call("GET", "/v1/requests/"+c.ID, nil, &got)
	if got.Grant.Certificate == "" {
		t.Fatal("no certificate while the grant is live")
	}
	f.clock = f.clock.Add(3 * time.Hour)
	got = wire.RequestView{}
	f.call("GET", "/v1/requests/"+c.ID, nil, &got)
	if got.Grant == nil || got.Grant.Certificate != "" {
		t.Errorf("after its end: %+v", got.Grant)
	}
}

func TestAReleaseThatCouldNotBeWrittenDownIsNotGiven(t *testing.T) {
	f := setup(t)
	f.createSplit("fleet")
	if status, _ := f.pageAct(f.key, f.token, wire.UIRequest{Action: "seal_key", ID: "fleet"}); status != 200 {
		t.Fatalf("seal: %d", status)
	}
	seen := false
	for room := int64(400); room < 4000 && !seen; room += 100 {
		_, v, _ := f.unlock("fleet")
		in := wire.UIRequest{Action: "approve", ID: v.ID, Hosts: []string{"vm1"}, Token: f.token}
		var ch wire.UIChallenge
		if status := f.ui("act.begin", in, &ch); status != 200 {
			t.Fatalf("begin: %d", status)
		}
		signed, err := f.key.Page(ch, false)
		if err != nil {
			t.Fatal(err)
		}
		undo := f.logFull(room)
		status := f.ui("act.finish", wire.UIRequest{Token: f.token, ChallengeID: ch.ChallengeID, Assertion: signed.Assertion, Box: signed.Box, Sealed: signed.Sealed}, nil)
		undo()
		if status == 200 {
			t.Fatalf("with room for %d bytes everything was written before the second entry failed alone", room)
		}
		var got wire.RequestView
		f.call("GET", "/v1/requests/"+v.ID, nil, &got)
		switch got.Status {
		case StatusPending:
			// The approval itself could not be written: the request waits as it was asked.
			if !slices.Equal(got.Hosts, []string{"vm1", "vm2"}) || got.Hash != v.Hash {
				t.Errorf("a failed approval changed the request to %v", got.Hosts)
			}
		case StatusApproved:
			// Approved in the log, and the release is not: the case in question.
			seen = true
			if got.Grant.Sealed != "" || got.Grant.Proof != nil || f.liveIDs()[v.ID] || f.core.st.Grants[v.ID].Sealed != nil {
				t.Errorf("the half was given though its release is not in the log: %+v", got.Grant)
			}
			last := f.events()
			if r := last[len(last)-1]; r.Event == "secret_released" {
				t.Errorf("the log says %v", r)
			}
		}
		f.call("DELETE", "/v1/requests/"+v.ID, nil, nil)
		f.clock = f.clock.Add(time.Hour)
		if f.token = f.signin(f.key); f.token == "" {
			t.Fatal("sign-in")
		}
	}
	if !seen {
		t.Error("no size of log let the approval through and stopped the release")
	}
	if _, _, err := audit.Verify(LogPath(f.dir)); err != nil {
		t.Error(err)
	}
}

func TestAnApprovalForFewerServersThatFailsLeavesTheRequestAsItWas(t *testing.T) {
	f := setup(t)
	f.createSplit("fleet")
	if status, _ := f.pageAct(f.key, f.token, wire.UIRequest{Action: "seal_key", ID: "fleet"}); status != 200 {
		t.Fatalf("seal: %d", status)
	}
	_, v, _ := f.unlock("fleet")
	// The browser signs and sends no locked half.
	if status := f.act(wire.UIRequest{Action: "approve", ID: v.ID, Hosts: []string{"vm1"}}); status != 400 {
		t.Fatalf("approve: %d, want 400", status)
	}
	var got wire.RequestView
	f.call("GET", "/v1/requests/"+v.ID, nil, &got)
	if got.Status != StatusPending || got.Hash != v.Hash || !slices.Equal(got.Hosts, v.Hosts) {
		t.Errorf("the request is %s for %v now, and was for %v", got.Status, got.Hosts, v.Hosts)
	}
	if status, _ := f.pageAct(f.key, f.token, wire.UIRequest{Action: "approve", ID: v.ID, Hosts: []string{"vm1"}}); status != 200 {
		t.Errorf("approved properly: %d", status)
	}
	if g := f.core.st.Grants[v.ID]; g == nil || !slices.Equal(g.Hosts, []string{"vm1"}) || !slices.Equal(f.core.st.Requests[v.ID].Hosts, []string{"vm1"}) {
		t.Errorf("granted %+v", g)
	}
}

func TestRequestsNobodyIsAskedAboutHaveALimitOfTheirOwnAndAreForgottenSooner(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	most := quickTimes * f.core.pol.Agent("ops-agent").MaxPerHour
	for i := range most {
		if status, _ := f.request("auto", "sk-read", "", "vm1"); status != 200 {
			t.Fatalf("automatic request %d of %d an hour: %d", i+1, most, status)
		}
	}
	if status, _ := f.request("auto", "sk-read", "", "vm1"); status != 429 {
		t.Errorf("one more: %d, want 429", status)
	}
	// Those a person answers are counted apart.
	if status, _, _ := f.unlock("fleet"); status != 202 {
		t.Errorf("an unlock to approve: %d", status)
	}
	// Under access the approver opened the same count holds.
	if status := f.act(wire.UIRequest{Action: "open", Key: "fleet", Duration: "2h"}); status != 200 {
		t.Fatal(status)
	}
	if status, _, _ := f.unlock("fleet"); status != 429 {
		t.Errorf("under an opened unlock: %d, want 429", status)
	}
	f.clock = f.clock.Add(61 * time.Minute)
	status, child, _ := f.unlock("fleet")
	if status != 200 {
		t.Fatalf("in the next hour: %d", status)
	}
	if status, _ := f.request("auto", "sk-read", "", "vm1"); status != 200 {
		t.Errorf("in the next hour: %d", status)
	}

	// An hour after they ended their records are gone; what a person decided stays a day.
	f.core.Tick()
	f.call("DELETE", "/v1/requests/"+child.ID, nil, nil)
	_, asked := f.request("session", "root", "", "vm1")
	f.approve(asked.ID, "1m")
	f.clock = f.clock.Add(59 * time.Minute)
	f.core.Tick()
	if f.core.st.Grants[child.ID] == nil {
		t.Error("forgotten within the hour, when a report of a login may still come")
	}
	f.clock = f.clock.Add(2 * time.Hour)
	f.core.Tick()
	f.clock = f.clock.Add(keepQuick + time.Second)
	f.core.Tick()
	for id, r := range f.core.st.Requests {
		if r.Mode == "auto" || id == child.ID {
			t.Fatalf("%s request %s is still kept", r.Mode, id)
		}
	}
	if f.core.st.Requests[asked.ID] == nil || f.core.st.Grants[asked.ID] == nil {
		t.Error("what a person approved was forgotten with them")
	}
	if len(f.core.st.Grants) > 3 {
		t.Errorf("%d grants are kept", len(f.core.st.Grants))
	}
}

func TestTheSignerStartsOnALogWithAnUnfinishedLastLineAndWarns(t *testing.T) {
	f := setup(t)
	if warn := f.reopen(); slices.ContainsFunc(warn, func(w string) bool { return strings.Contains(w, "never finished") }) {
		t.Errorf("a whole log: %v", warn)
	}
	f.core.Close()
	file, err := os.OpenFile(LogPath(f.dir), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	file.WriteString(`{"prev":"00`)
	file.Close()
	if warn := f.reopen(); !slices.ContainsFunc(warn, func(w string) bool { return strings.Contains(w, "never finished") }) {
		t.Errorf("nothing is said of it: %v", warn)
	}
	if _, _, err := audit.Verify(LogPath(f.dir)); err != nil {
		t.Error(err)
	}
}

func TestASignOutHoldsAcrossARestart(t *testing.T) {
	f := setup(t)
	other := f.signin(f.key)
	if status := f.ui("signout", wire.UIRequest{Token: f.token}, nil); status != 200 {
		t.Fatal(status)
	}
	f.reopen()
	if status := f.ui("session", wire.UIRequest{Token: f.token}, nil); status != 401 {
		t.Errorf("the session that was signed out of: %d, want 401", status)
	}
	if status := f.ui("session", wire.UIRequest{Token: other}, nil); status != 200 {
		t.Errorf("another session: %d", status)
	}
}

func TestAKeyIsConfirmedOnlyUnderTheCodeThePageShowed(t *testing.T) {
	f := setup(t)
	if _, status := f.makeKey("fleet", false); status != 200 {
		t.Fatal(status)
	}
	before := f.home()
	shown := before.Keys[0].Code
	if shown == "" {
		t.Fatal("the page shows no code")
	}
	// The key is made anew while the page is open.
	if _, status := f.makeKey("fleet", false); status != 200 {
		t.Fatal(status)
	}
	if f.home().State == before.State {
		t.Error("the open page does not notice that the key is another one")
	}
	begin := func(code string) (int, string) {
		status, body := f.reply("act.begin", wire.UIRequest{Token: f.token, Action: "confirm_key", ID: "fleet", Code: code})
		return status, body
	}
	if status, body := begin(shown); status != 409 || !strings.Contains(body, "replaced") {
		t.Errorf("under the old key's code: %d %s", status, body)
	}
	// A page from before the code was sent is told what to do.
	if status, body := begin(""); status != 409 || !strings.Contains(body, "reload") {
		t.Errorf("without a code: %d %s", status, body)
	}
	if status := f.act(wire.UIRequest{Action: "confirm_key", ID: "fleet", Code: f.home().Keys[0].Code}); status != 200 {
		t.Errorf("under its own code: %d", status)
	}
}
