package frontend

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Every state of every page must render: a template error would cut the page short on the
// approver's phone, with the buttons below it missing.
func TestPagesRenderInEveryState(t *testing.T) {
	u := newUI("", &settings{})
	now := time.Now()
	hosts := []wire.HostAddr{{Name: "keya", Address: "127.0.0.1", Port: 2221}, {Name: "keyb", Address: "127.0.0.1", Port: 2222}}
	key := func(name, status string) wire.UIKey {
		k := wire.UIKey{KeyView: wire.KeyView{Name: name, Agent: "mac", Status: status, Fingerprint: "SHA256:TQ8JJ+9c9TXyhFNTWJlwXWJ8hVLRY+SUO9SmGncbIcA", Hosts: hosts, Users: []string{"root"}, MaxTTL: "2h0m0s", Created: now}}
		k.Code = wire.KeyCode(k.Fingerprint)
		k.Online, k.Seen = true, now
		return k
	}
	unlocked := key("unlocked", "ready")
	unlocked.Unlocked, unlocked.Grant, unlocked.Ends, unlocked.Since, unlocked.By, unlocked.Logins, unlocked.Online, unlocked.Seen = true, "g1", now.Add(time.Hour), now, "admin", 3, true, now
	byYou := key("byyou", "ready")
	byYou.Unlocked, byYou.ByYou, byYou.Grant, byYou.Ends, byYou.Since, byYou.Note = true, true, "g2", now.Add(time.Hour), now, "morning"
	byYou.Limited = []string{"keya"}
	waiting := key("waiting", "ready")
	waiting.Waiting, waiting.ByYou, waiting.Grant, waiting.Ends, waiting.Since = true, true, "g3", now.Add(time.Hour), now
	// Three Macs: one that answers, one that stopped an hour ago, one never heard from.
	offline := key("offline", "ready")
	offline.Agent, offline.Online, offline.Seen, offline.OpenOnly = "air", false, now.Add(-time.Hour), true
	never := key("missing", "missing")
	never.Agent, never.Online, never.Seen = "old", false, time.Time{}
	// Where the password is kept: whole with the signer (from before the split), split with the
	// signer, or with passkeys, for a passkey with no copy yet and for one that asked for one.
	whole, split, hold, soon := key("whole", "ready"), key("split", "ready"), key("hold", "ready"), key("soon", "ready")
	split.Split, split.CanSeal = true, true
	hold.Split, hold.Sealed, hold.Hold = true, true, true
	soon.Split, soon.Sealed, soon.HoldSoon = true, true, true
	// A key that logs in as different users on its servers, locked and unlocked.
	mixedHosts := []wire.HostAddr{{Name: "keya", Address: "127.0.0.1", Port: 2221, Users: []string{"root"}}, {Name: "proxy", Address: "127.0.0.1", Port: 2223, Users: []string{"ubuntu"}}}
	mixed, mixedOpen := key("mixed", "ready"), key("mixedopen", "ready")
	mixed.Hosts, mixed.Users, mixedOpen.Hosts, mixedOpen.Users = mixedHosts, []string{"root", "ubuntu"}, mixedHosts, []string{"root", "ubuntu"}
	mixedOpen.Unlocked, mixedOpen.Grant, mixedOpen.Ends, mixedOpen.Since, mixedOpen.By = true, "g4", now.Add(time.Hour), now, "admin"
	home := wire.UIHome{
		Approver: "admin",
		Findings: []wire.Finding{
			{ID: "f1", Kind: "outside", Key: "fleet", Agent: "mac", Host: "keya", User: "root", From: "203.0.113.7", Time: now.Add(-time.Hour), Found: now.Add(-time.Minute)},
			{ID: "f2", Kind: "uncovered", Key: "fleet", Agent: "mac", Host: "keyb", User: "root", Time: now.Add(-time.Hour), Found: now.Add(-time.Minute)},
		},
		Pending: []wire.RequestView{
			{ID: "r4", Status: "pending", Agent: "mac", Hosts: []string{"keya", "proxy"}, User: "root@keya,ubuntu@proxy", Mode: "key", Key: "mixed", Fingerprint: "SHA256:TQ8JJ+9c9TXyhFNTWJlwXWJ8hVLRY+SUO9SmGncbIcA", Duration: "10m0s", Created: now},
			{ID: "r5", Status: "pending", Agent: "mac", Hosts: []string{"proxy"}, User: "root@keya,ubuntu@proxy", Mode: "key", Key: "mixed", Fingerprint: "SHA256:TQ8JJ+9c9TXyhFNTWJlwXWJ8hVLRY+SUO9SmGncbIcA", Duration: "10m0s", Created: now},
			{ID: "r1", Status: "pending", Agent: "mac", Hosts: []string{"keya", "keyb"}, User: "root", Mode: "key", Key: "fleet", Fingerprint: "SHA256:TQ8JJ+9c9TXyhFNTWJlwXWJ8hVLRY+SUO9SmGncbIcA", Duration: "10m0s", Reason: "why", Created: now},
			{ID: "r2", Status: "pending", Agent: "ops", Hosts: []string{"a"}, User: "root", Mode: "command", Command: "uptime", Duration: "10m0s", Created: now},
			{ID: "r3", Status: "pending", Agent: "ops", Hosts: []string{"a", "b", "c", "d", "e"}, User: "root", Mode: "session", Duration: "2h0m0s", Created: now},
		},
		Keys: []wire.UIKey{key("locked", "ready"), unlocked, byYou, waiting, offline, key("new", "unconfirmed"), never, whole, split, hold, soon, mixed, mixedOpen},
		Grants: []wire.GrantView{
			{ID: "g7", Agent: "ops", Hosts: hosts, User: "root", Mode: "session", Open: true, Ends: now.Add(time.Hour), Approver: "admin", Note: "n"},
			{ID: "g8", Agent: "ops", Hosts: hosts, User: "root", Mode: "session", Parent: "g7", Ends: now.Add(time.Hour), Approver: "admin"},
			{ID: "g9", Agent: "ops", Hosts: hosts, User: "root", Mode: "command", Command: "uptime", Ends: now.Add(time.Hour), Approver: "admin"},
		},
		Rules: []wire.UIRule{{Agent: "ops", User: "root", Hosts: []string{"a", "b"}, Scope: "label:guest", MaxTTL: "2h0m0s"}},
	}
	servers := wire.UIHosts{Approver: "admin", Keys: []wire.KeyView{{Name: "fleet"}, {Name: "crown"}}, Hosts: []wire.UIHost{
		{Name: "keya", Address: "127.0.0.1", Port: 2221, Keys: []string{"fleet", "crown"}, As: []wire.UIHostAs{{Key: "fleet", User: "root"}, {Key: "crown", User: "deploy"}}, Checks: []wire.UIHostCheck{{Key: "fleet", User: "root", State: "installed", Checked: now}}, LastLogin: now, LastUser: "root"},
		{Name: "keyb", Address: "127.0.0.1", Port: 22, Keys: []string{"fleet"}, As: []wire.UIHostAs{{Key: "fleet", User: "root"}}, Added: true, Checks: []wire.UIHostCheck{{Key: "fleet", User: "root", State: "refused", Checked: now}}},
		{Name: "gone", Address: "10.0.0.9", Port: 22, Keys: []string{"fleet"}, As: []wire.UIHostAs{{Key: "fleet", User: "root"}}, Checks: []wire.UIHostCheck{{Key: "fleet", User: "root", State: "unreachable", Checked: now}}, LogRead: now},
		{Name: "fresh", Address: "10.0.0.10", Port: 22, Keys: []string{"fleet"}, As: []wire.UIHostAs{{Key: "fleet", User: "root"}}},
		{Name: "certonly", Address: "10.0.0.11", Port: 22},
	}}
	passkeys := wire.UIPasskeys{Approver: "admin", Passkeys: []wire.UIPasskey{
		{Code: "0f21-b65c-6a3e-0d1e-2f3a", Name: "iPhone", Added: now, Used: now, Current: true, Holds: []string{"fleet", "crown"}, Phones: []string{"ipad"}, Macs: []string{"laptop"}, Accepted: true, AcceptedBy: []string{"mac"}},
		{Code: "1c6b-fe41-a57b-0d1e-2f3a", Added: now},
	}, Reported: true, ReportedBy: []string{"mac"}, ReportedAt: now, Unknown: []string{"9d3e-0a11-77c2-0d1e-2f3a"},
		PushKey: "BPushKey", Pushes: []wire.UIPush{{ID: "p1", Added: now, Service: "Apple", By: "0f21-b65c-6a3e-0d1e-2f3a", ByName: "iPhone", Shown: now},
			{ID: "p2", Added: now, Service: "Apple", By: "0f21-b65c-6a3e-0d1e-2f3a", Missed: 3}},
		TouchID: []wire.UITouchID{{Agent: "mac", Code: "aa11-bb22-cc33-0d1e-2f3a", Offered: now}, {Agent: "laptop", Code: "dd44-ee55-ff66-0d1e-2f3a", Offered: now, Allowed: true, AllowedBy: "admin"}},
		Phones:  []wire.UIPhone{{Name: "ivans-iphone", Code: "1a2b-3c4d-5e6f-0d1e-2f3a", Added: now}, {Name: "ipad", Code: "7a8b-9c0d-1e2f-0d1e-2f3a", Added: now, Allowed: true, AllowedBy: "admin"}}}
	activity := wire.UIActivity{Approver: "admin", Keys: []string{"fleet"}, Stories: []wire.Story{
		{ID: "s1", Time: now, Agent: "mac", User: "root", Mode: "key", Key: "fleet", Fingerprint: "SHA256:abc", Hosts: []string{"keya"}, Status: "live", Requested: "20m0s", Scope: "session", Program: "claude (process 4121) in T3 Code", Approver: "admin", Passkey: true, Decided: now, Granted: "10m0s", Ends: now, Released: true, Signatures: 2, SignedHosts: []string{"keya"}, Logins: []wire.Login{{Time: now, Host: "keya", User: "root"}, {Time: now}}},
		{ID: "s2", Time: now, Agent: "mac", User: "root", Mode: "key", Key: "fleet", Hosts: []string{"keya"}, Status: "revoked", Opened: true, Ended: now, EndedBy: "admin"},
		{ID: "s3", Time: now, Agent: "ops", User: "root", Mode: "command", Command: "uptime", Hosts: []string{"a"}, Status: "ended", Certificates: 2, FirstSerial: 1, LastSerial: 2, Ended: now},
		{ID: "s4", Time: now, Agent: "mac", User: "root", Mode: "key", Key: "fleet", Hosts: []string{"keya"}, Status: "revoked", Approver: "admin", Passkey: true, Decided: now, Ended: now, EndedBy: "the agent machine, which refused the unlock", Refused: wire.RefusedUnknown},
		// Approved for fewer servers than asked: the history says which.
		{ID: "s5", Time: now, Agent: "mac", User: "root", Mode: "key", Key: "fleet", Hosts: []string{"web1", "web2"}, Limited: []string{"web1"}, Status: "live", Approver: "Face ID on iphone", Passkey: true, Decided: now, Granted: "15m0s", Ends: now},
		{ID: "s6", Time: now, Agent: "mac", User: "sign", Mode: "key", Key: "release", Hosts: []string{"sign-git", "sign-release"}, Limited: []string{"sign-release"}, Status: "live", Approver: "admin", Passkey: true, Decided: now, Granted: "15m0s", Ends: now},
	}}
	dumped := 0
	render := func(page string, data map[string]any) string {
		t.Helper()
		var b bytes.Buffer
		data["Title"], data["SignedIn"], data["Page"], data["Approver"], data["Pending"] = page, true, page, "admin", 1
		if err := u.pages[page].Execute(&b, data); err != nil {
			t.Errorf("%s: %v", page, err)
		}
		if !strings.Contains(b.String(), "</html>") {
			t.Errorf("%s: the page was cut short", page)
		}
		// SK_UI_DUMP=DIR keeps each page this test renders, to look at in a browser beside a
		// copy of assets/: every state at once, with no broker running.
		if dir := os.Getenv("SK_UI_DUMP"); dir != "" {
			dumped++
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%02d-%s.html", dumped, page)), b.Bytes(), 0o644); err != nil {
				t.Error(err)
			}
		}
		return b.String()
	}
	out := render("home", map[string]any{"V": home, "State": "x", "Focus": "r1"})
	for _, want := range []string{
		`id="r-r1"`, "Unlock request", `<p class="k">Key</p><p class="v">fleet</p>`, `<p class="k">Mac</p><p class="v">mac</p>`, "Untick servers to allow fewer", `name="only" value="keya"`, "Approve with Passkey", // a key request
		"Only some servers", "1 of its 2 servers",
		// Users that differ by server: beside each server, for one server in the sentence, and
		// on the key's card. The signed text itself is never printed raw.
		"<b>Any command</b> on <b>2 servers</b>, as the user named for each", `value="proxy" checked> proxy <span class="as">as ubuntu</span>`,
		`value="keya" checked> keya <span class="as">as root</span>`, `<b>Any command</b> as <b>ubuntu</b> on <b class="mono">proxy</b>`,
		"Opens keya as root; proxy as ubuntu ·", "each as the user the key names for it: keya as root; proxy as ubuntu.",
		"<b>Any command</b> as <b>root</b> on <b>2 servers</b>", "Opens 2 servers as root ·", "not unlocked yet",
		// A locked key is one short row that opens; the agent is named once, at the top.
		`<details class="keyfold" data-fold><summary>`, `<p class="agents">`,
		// Every button that signs carries the passkey icon; only Approve spells it out.
		"Unlock<span class=\"vh\"> with passkey</span>", "Lock Now<span class=\"vh\"> with passkey</span>", "Cancel<span class=\"vh\"> with passkey</span>", "Confirm<span class=\"vh\"> with passkey</span>", "Not created yet", `<use href="#i-passkey"/></svg>Approve with Passkey`,
		"is online", "was last heard from", "has not been heard from", "data-countdown", "<b>Locking.</b>",
		"3 logins so far", wire.KeyCode("SHA256:TQ8JJ+9c9TXyhFNTWJlwXWJ8hVLRY+SUO9SmGncbIcA"),
		"End Now<span class=\"vh\"> with passkey</span>", "Access in advance",
		"still holds this key's whole password", "Keep Only with My Passkeys", `data-act="seal_key" data-id="split"`,
		`data-act="hold_key" data-id="hold"`, "gets its copy at the key's next unlock", "Neither half opens the key alone",
		// A login no unlock accounts for, of both kinds, with what to do about it.
		"<h2 class=\"section\">Alerts</h2>", "while it was locked", "outside what was unlocked", "from 203.0.113.7", "secondkey key rotate fleet", `data-act="dismiss_finding"`,
		// What only explains is said once, at the foot of the page.
		`<details class="how">`, "How it works",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("home: %q is missing", want)
		}
	}
	// A key waiting to be confirmed is with the requests at the top, not at the end of the keys.
	confirm, keysAt := strings.Index(out, `data-act="confirm_key" data-id="new"`), strings.Index(out, `<h2 class="section">Keys</h2>`)
	if confirm < 0 || keysAt < 0 || confirm > keysAt || strings.Count(out, `data-act="confirm_key"`) != 1 {
		t.Errorf("home: the new key's Confirm button is at %d and the Keys heading at %d", confirm, keysAt)
	}
	if strings.Index(out, `id="r-r1"`) > confirm {
		t.Error("home: a new key comes before a request that is waiting")
	}
	alone := render("home", map[string]any{"V": wire.UIHome{Approver: "admin", Keys: []wire.UIKey{key("new", "unconfirmed")}}, "State": "x"})
	if !strings.Contains(alone, "Waiting for approval") || strings.Contains(alone, `<h2 class="section">Keys</h2>`) || !strings.Contains(alone, "Confirm<span class=\"vh\"> with passkey</span>") {
		t.Error("home: with only a new key to confirm, it is not under Waiting for approval")
	}
	// A new key that can go to the passkeys asks who keeps its other half, the passkeys chosen.
	pick := key("new", "unconfirmed")
	pick.CanSeal, pick.Split, pick.LonePasskey = true, true, true
	chooser := render("home", map[string]any{"V": wire.UIHome{Approver: "admin", Keys: []wire.UIKey{pick}}, "State": "x"})
	for _, want := range []string{"Other half of its password", `value="passkeys" checked`, `value="broker">`, "Recommended", "all such keys have to be made again", "Less secure.", "add a second on the Passkeys page"} {
		if !strings.Contains(chooser, want) {
			t.Errorf("home: the new key's chooser lacks %q", want)
		}
	}
	if strings.Contains(alone, `name="keep"`) {
		t.Error("home: a key that cannot go to the passkeys offers the choice")
	}
	// One unlock is one card with one button: the access under a grant you opened has none.
	if n := strings.Count(out, `data-act="revoke"`); n != 6 {
		t.Errorf("home: %d revoke buttons, want 6 (three unlocked keys, one waiting, an opened grant, a command)", n)
	}
	if strings.Contains(out, "root@keya") {
		t.Error("home: the users are shown as the signed text spells them, not in words")
	}
	out = render("hosts", map[string]any{"V": servers, "State": "x", "Summary": hostSummary(servers.Hosts)})
	for _, want := range []string{"5 servers", "1 have the key", "1 do not", "1 unreachable", "2 not checked", "Check Now", `data-act="remove_host"`, `data-act="add_hosts"`, "fleet: not installed for root", "no key",
		// Every key on a server with its user, checked or not; the remove link names its server.
		"✓ fleet as root", "crown as deploy: not checked", "fleet as root: unreachable", `data-act="remove_host" data-id="keyb"`,
		`<details class="more fold" data-fold><summary>Add servers</summary>`} {
		if !strings.Contains(out, want) {
			t.Errorf("hosts: %q is missing", want)
		}
	}
	if strings.Count(out, `data-act="remove_host"`) != 1 {
		t.Error("hosts: only a server added on the pages can be removed there")
	}
	out = render("passkeys", map[string]any{"V": passkeys})
	for _, want := range []string{"iPhone", "0f21-b65c-6a3e-0d1e-2f3a", "signed in with this one", `data-act="add_passkey"`, `data-act="remove_passkey"`, `data-act="rename_passkey"`,
		"holds a copy for fleet, crown", "It allowed Face ID on the phone <b>ipad</b>, Touch ID on the Mac <b>laptop</b>. That stops approving when this passkey is removed", `name="code"`, "sudo secondkey admin approver code admin",
		"This Mac accepts it", "Not yet accepted by the Mac", "sudo secondkey trust add",
		"Passkey accepted by the Mac, not on this page", "9d3e-0a11-77c2-0d1e-2f3a", "sudo secondkey trust remove CODE",
		// Touch ID: the code to compare, a passkey to allow, and what it lets through, in words.
		"Touch ID on the Mac", "aa11-bb22-cc33-0d1e-2f3a", `data-act="allow_touch_id" data-code="aa11-bb22-cc33-0d1e-2f3a"`, "shows this same code, all five groups", "shows only the first three groups",
		"A key kept only with passkeys needs a passkey once more", "sudo secondkey trust add</code> on that Mac", `data-act="remove_touch_id" data-code="dd44-ee55-ff66-0d1e-2f3a"`, "allowed by admin",
		// Face ID on an iPhone: the same, and that the app is closed and whose face counts.
		"Face ID on the iPhone", "ivans-iphone", `data-act="allow_phone" data-code="1a2b-3c4d-5e6f-0d1e-2f3a"`, `data-act="remove_phone" data-code="1a2b-3c4d-5e6f-0d1e-2f3a"`,
		"Anyone whose face opens that phone", "you just paired it at the Mac", `data-act="remove_phone" data-code="7a8b-9c0d-1e2f-0d1e-2f3a"`,
		"The app is not open source", "the Mac still checks every approval", "sudo secondkey trust remove 7a8b-9c0d-1e2f-0d1e-2f3a",
		"the Mac still checks every approval"} {
		if !strings.Contains(out, want) {
			t.Errorf("passkeys: %q is missing", want)
		}
	}
	// Notifications have a page of their own, drawn from the same answer of the signer.
	if strings.Contains(out, "data-push-key") {
		t.Error("passkeys: the notifications are still on this page")
	}
	note := render("notifications", map[string]any{"V": passkeys})
	for _, want := range []string{"<h1>Notifications</h1>", `data-push-key="BPushKey"`, `data-act="add_push"`, "Add to Home Screen",
		"A device on Apple's push service", "with iPhone", `data-act="remove_push" data-id="p1"`,
		`data-push-test="p1"`, "Last notification shown", "Last 3 notifications not confirmed as shown", "turn notifications on again",
		`<a href="/notifications" aria-current="page">`} {
		if !strings.Contains(note, want) {
			t.Errorf("notifications: %q is missing", want)
		}
	}
	if strings.Contains(note, `data-act="remove_passkey"`) {
		t.Error("notifications: the passkeys are on this page too")
	}
	if !strings.Contains(out, `<details class="more fold" data-fold><summary>Add a passkey</summary>`) {
		t.Error("passkeys: adding a passkey is not folded behind its name")
	}
	// With no report from any Mac, the page says nothing either way.
	quiet := passkeys
	quiet.Reported, quiet.Unknown, quiet.Phones = false, nil, nil
	quiet.Passkeys = slices.Clone(passkeys.Passkeys)
	quiet.Passkeys[0].Phones = nil
	if out = render("passkeys", map[string]any{"V": quiet}); strings.Contains(out, "accepted by the Mac") || strings.Contains(out, "This Mac accepts") {
		t.Error("passkeys: says what the Mac accepts without a report from it")
	}
	if strings.Contains(out, "Face ID") {
		t.Error("passkeys: speaks of Face ID with no phone paired")
	}
	link := "https://mac.example.ts.net:9443/enrol/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg"
	out = render("passkey_add", map[string]any{"Link": link, "Path": "/enrol/x", "QR": qrSVG(link)})
	if !strings.Contains(out, "<svg") || !strings.Contains(out, link) {
		t.Error("passkey_add: no QR code or no link")
	}
	out = render("activity", map[string]any{"V": activity, "Filter": map[string]string{"Agent": "", "Host": "", "Status": "", "Key": ""}, "Statuses": []string{"live"}})
	for _, want := range []string{"2 logins", "a server it could not name", "All keys",
		"Not unlocked because", "signed by a passkey the Mac does not accept",
		// A line says who, where, how long and who approved without being opened; times are in words.
		"claude (process 4121) in T3 Code on mac · keya · 10 min · approved by admin", "claude (process 4121) in T3 Code and the programs it starts",
		"<dd>20 min</dd>", "mac · keya",
		// An unlock approved for fewer servers than asked says so, on the line and opened.
		"mac · web1 of 2 servers · 15 min · approved by Face ID on iphone", "web1, web2<br><b>Approved for web1 only, of 2 servers asked</b>",
		"Approved to sign as release only, of 2 names asked", "mac · release of 2 names · 15 min"} {
		if !strings.Contains(out, want) {
			t.Errorf("activity: %q is missing", want)
		}
	}
}

func TestDurationButtons(t *testing.T) {
	labels := func(o []option) string {
		var s []string
		for _, x := range o {
			l := x.Label
			if x.Selected {
				l = "[" + l + "]"
			}
			s = append(s, l)
		}
		return strings.Join(s, " ")
	}
	if got := labels(shorter("10m0s")); got != "[10 min]" {
		t.Errorf("shorter 10m: %s", got)
	}
	if got := labels(shorter("2h0m0s")); got != "[2 h] 1 h 30 min 15 min" {
		t.Errorf("shorter 2h: %s", got)
	}
	if got := labels(upto("2h0m0s")); got != "15 min 30 min [1 h] 2 h" {
		t.Errorf("upto 2h: %s", got)
	}
	// A week asked by a key that stays until it is locked, and a day opened here for any
	// program, whose usual week is longer than the day and so not offered.
	if got := labels(shorter("168h0m0s")); got != "[7 days] 24 h 12 h 8 h" {
		t.Errorf("shorter a week: %s", got)
	}
	if got := labels(upto("24h0m0s", "168h0m0s")); got != "2 h 4 h 8 h [24 h]" {
		t.Errorf("upto a day, usually a week: %s", got)
	}
	// The pages' own unlock of a key that stays unlocked until it is locked: a week is there
	// to pick, and a day is picked.
	if got := labels(upto("168h0m0s", openUsual(true, "168h0m0s"))); got != "4 h 8 h [24 h] 7 days" {
		t.Errorf("a key that stays until locked, opened on the pages: %s", got)
	}
	if got := openUsual(false, "1h0m0s"); got != "1h0m0s" {
		t.Errorf("another key's usual time: %s", got)
	}
	if got := labels(upto("30m0s")); got != "15 min [30 min]" {
		t.Errorf("upto 30m: %s", got)
	}
	// A key's usual time is always offered, and picked first.
	if got := labels(upto("8h0m0s", "15m0s")); got != "[15 min] 2 h 4 h 8 h" {
		t.Errorf("upto 8h, usually 15m: %s", got)
	}
	if got := labels(upto("8h0m0s", "1h30m0s")); got != "[1 h 30 min] 2 h 4 h 8 h" {
		t.Errorf("upto 8h, usually 90m: %s", got)
	}
	if got := labels(upto("2h0m0s", "2h0m0s")); got != "15 min 30 min 1 h [2 h]" {
		t.Errorf("upto 2h, usually 2h: %s", got)
	}
}

func TestTheServiceWorkerIsServedFromTheTopOfTheSiteAndThePagesMayStartIt(t *testing.T) {
	mux := http.NewServeMux()
	newUI("", &settings{}).routes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/sw.js", nil))
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "javascript") || !strings.Contains(rec.Body.String(), "showNotification") {
		t.Fatalf("GET /sw.js: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	h := httptest.NewRecorder()
	headers(h)
	if !strings.Contains(h.Header().Get("Content-Security-Policy"), "worker-src 'self'") {
		t.Fatal("the pages' policy does not allow the service worker")
	}
}

func TestTheKeysInUseComeFirst(t *testing.T) {
	now := time.Now()
	keys := []wire.UIKey{
		{KeyView: wire.KeyView{Name: "never", Status: "ready"}},
		{KeyView: wire.KeyView{Name: "notmade", Status: "missing"}},
		{KeyView: wire.KeyView{Name: "lastweek", Status: "ready"}, LastUnlocked: now.Add(-7 * 24 * time.Hour)},
		{KeyView: wire.KeyView{Name: "starting", Status: "ready"}, Waiting: true, LastUnlocked: now.Add(-time.Hour)},
		{KeyView: wire.KeyView{Name: "another", Status: "ready"}},
		{KeyView: wire.KeyView{Name: "today", Status: "ready"}, LastUnlocked: now.Add(-time.Hour)},
		{KeyView: wire.KeyView{Name: "open-older", Status: "ready"}, Unlocked: true, LastUnlocked: now.Add(-20 * time.Minute)},
		{KeyView: wire.KeyView{Name: "open-newer", Status: "ready"}, Unlocked: true, LastUnlocked: now.Add(-time.Minute)},
	}
	var got []string
	for _, k := range inUseFirst(keys) {
		got = append(got, k.Name)
	}
	if want := "open-newer open-older starting today lastweek another never notmade"; strings.Join(got, " ") != want {
		t.Errorf("the keys come as %v, want %s", got, want)
	}
	if keys[0].Name != "never" {
		t.Error("ordering changed the list it was given")
	}
}

// A key for git hosts is described as git: what it can do there, and what SecondKey cannot
// narrow. The words come from the users the passkey signs, git and nobody else.
func TestAGitKeySaysPushAndPullAndThatItCoversEveryRepository(t *testing.T) {
	u := newUI("", &settings{})
	now := time.Now()
	gh := []wire.HostAddr{{Name: "github.com", Address: "github.com", Port: 22}}
	key := func(name string) wire.UIKey {
		return wire.UIKey{KeyView: wire.KeyView{Name: name, Agent: "mac", Status: "ready", Fingerprint: "SHA256:TQ8JJ+9c9TXyhFNTWJlwXWJ8hVLRY+SUO9SmGncbIcA", Hosts: gh, Users: []string{"git"}, MaxTTL: "8h0m0s", Created: now}}
	}
	open := key("github")
	open.Unlocked, open.Grant, open.Ends, open.Since, open.By, open.Online = true, "g1", now.Add(time.Hour), now, "admin", true
	home := wire.UIHome{Approver: "admin", Keys: []wire.UIKey{open, key("locked")}, Pending: []wire.RequestView{
		{ID: "r1", Status: "pending", Agent: "mac", Hosts: []string{"github.com"}, User: "git", Mode: "key", Key: "github", Fingerprint: "SHA256:TQ8JJ+9c9TXyhFNTWJlwXWJ8hVLRY+SUO9SmGncbIcA", Duration: "2h0m0s", Created: now, Scope: "session", Program: "claude (process 4121) in T3 Code"},
	}}
	var b bytes.Buffer
	if err := u.pages["home"].Execute(&b, map[string]any{"V": home, "State": "x", "Title": "home", "SignedIn": true, "Page": "home", "Approver": "admin", "Pending": 1}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"<b>Push and pull in every repository</b> your account on github.com can reach", "SecondKey cannot limit it to one repository",
		"mac can push to and pull from every repository your account can reach on github.com.", "Opens github.com, for git ·",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("home: %q is missing", want)
		}
	}
	if strings.Contains(out, "as <b>git</b>") || strings.Contains(out, "<b>Any command</b>") {
		t.Error("home: a git key is described as a login that runs anything")
	}
	var s bytes.Buffer
	servers := wire.UIHosts{Approver: "admin", Keys: []wire.KeyView{{Name: "github"}}, Hosts: []wire.UIHost{{Name: "github.com", Address: "github.com", Port: 22, Keys: []string{"github"}, As: []wire.UIHostAs{{Key: "github", User: "git"}}}}}
	if err := u.pages["hosts"].Execute(&s, map[string]any{"V": servers, "Summary": map[string]int{"total": 1}, "Title": "hosts", "SignedIn": true, "Page": "hosts", "Approver": "admin", "Pending": 1}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.String(), "a git host: it keeps no log SecondKey can read") {
		t.Error("servers: a git host does not say that its use is not noticed")
	}
}

// A key that stays unlocked until it is locked offers that on the pages too, where an unlock is
// for any program: a week is there to pick and a day is picked. Unlocked, it reads as staying
// only when the unlock is a long one, and says who can use it meanwhile.
func TestAKeyThatStaysUntilLockedOffersAWeekOnThePagesAndSaysWhoCanUseIt(t *testing.T) {
	u := newUI("", &settings{})
	now := time.Now()
	key := func(name string) wire.UIKey {
		return wire.UIKey{KeyView: wire.KeyView{Name: name, Agent: "mac", Status: "ready", Fingerprint: "SHA256:TQ8JJ+9c9TXyhFNTWJlwXWJ8hVLRY+SUO9SmGncbIcA",
			Hosts: []wire.HostAddr{{Name: "github.com", Address: "github.com", Port: 22}}, Users: []string{"git"},
			MaxTTL: "168h0m0s", DefaultTTL: "168h0m0s", UntilLocked: true, Created: now}, OpenTTL: "168h0m0s", Online: true}
	}
	page := func(k wire.UIKey) string {
		var b bytes.Buffer
		if err := u.pages["home"].Execute(&b, map[string]any{"V": wire.UIHome{Approver: "admin", Keys: []wire.UIKey{k}}, "State": "x", "Title": "home", "SignedIn": true, "Page": "home", "Approver": "admin"}); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	locked := page(key("github"))
	for _, want := range []string{
		`aria-checked="true" data-value="24h0m0s"`, `aria-checked="false" data-value="168h0m0s">7 days<`,
		"Unlocked from here, it is for any program on mac, for the time you pick. Pick 7 days to have it stay until you lock it.",
	} {
		if !strings.Contains(locked, want) {
			t.Errorf("locked: %q is missing", want)
		}
	}
	week := key("github")
	week.Unlocked, week.Grant, week.Since, week.Ends, week.By, week.ByYou, week.Programs = true, "g1", now, now.Add(7*24*time.Hour), "admin", true, []string{"any program"}
	if out := page(week); !strings.Contains(out, "Until then, any program on mac can use it, without asking you again.") {
		t.Error("unlocked for a week for any program: the page does not say that any program can use it until it is locked")
	}
	app := week
	app.ByYou, app.Programs = false, []string{"programs started by T3 Code"}
	if out := page(app); !strings.Contains(out, "Until then, anything that runs in the app or terminal it is for can use it") {
		t.Error("unlocked for a week for one app: the page does not say so")
	}
	hour := week
	hour.Ends = now.Add(time.Hour)
	if out := page(hour); strings.Contains(out, "It stays unlocked until you lock it") {
		t.Error("unlocked for an hour: the page says it stays unlocked until it is locked")
	}
}

// A key for a DigitalOcean team says that the program gets no token, and that the answers it
// does get can hold secrets of their own.
func TestADigitalOceanKeySaysTheProgramGetsNoTokenButTheAnswers(t *testing.T) {
	u := newUI("", &settings{})
	now := time.Now()
	const team = "11111111-2222-3333-4444-555555555555"
	acct := []wire.HostAddr{{Name: "digitalocean-" + team, Address: wire.DigitalOceanAddress, Port: wire.DigitalOceanPort}}
	key := func(name string) wire.UIKey {
		return wire.UIKey{KeyView: wire.KeyView{Name: name, Agent: "mac", Status: "ready", Fingerprint: "SHA256:TQ8JJ+9c9TXyhFNTWJlwXWJ8hVLRY+SUO9SmGncbIcA", Hosts: acct, Users: []string{"digitalocean"}, MaxTTL: "1h0m0s", Created: now}}
	}
	open := key("do-work")
	open.Unlocked, open.Grant, open.Ends, open.Since, open.By, open.Online, open.Logins = true, "g1", now.Add(time.Hour), now, "admin", true, 2
	home := wire.UIHome{Approver: "admin", Keys: []wire.UIKey{open, key("do-locked")}, Pending: []wire.RequestView{
		{ID: "r1", Status: "pending", Agent: "mac", Hosts: []string{"digitalocean-" + team}, User: "digitalocean", Mode: "key", Key: "do-work", Fingerprint: "SHA256:TQ8JJ+9c9TXyhFNTWJlwXWJ8hVLRY+SUO9SmGncbIcA", Duration: "1h0m0s", Created: now, Scope: "session", Program: "claude (process 4121) in T3 Code"},
	}}
	var b bytes.Buffer
	if err := u.pages["home"].Execute(&b, map[string]any{"V": home, "State": "x", "Title": "home", "SignedIn": true, "Page": "home", "Approver": "admin", "Pending": 1}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	dump(t, "home-digitalocean", b.Bytes())
	for _, want := range []string{
		"<b>DigitalOcean API</b> for team <b>" + team + "</b>", "The program gets no token: mac makes each call, and stops when the time is up or you lock the key.",
		"some hold secrets of their own", "Opens DigitalOcean team " + team + " ·", "left</b> · DigitalOcean team " + team, "in use, reported 2 times",
		"locking the key ends its use at once", "Its DigitalOcean team and the key's code",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("home: %q is missing", want)
		}
	}
	if strings.Contains(out, "as <b>digitalocean</b>") || strings.Contains(out, "1 server") || strings.Contains(out, "AWS") || strings.Contains(out, "Azure") {
		t.Error("home: a DigitalOcean key is described as a login to a server, or as another cloud")
	}
	var s bytes.Buffer
	rows := []wire.UIHost{
		{Name: "digitalocean-" + team, Address: wire.DigitalOceanAddress, Port: wire.DigitalOceanPort, Keys: []string{"do-work"}, As: []wire.UIHostAs{{Key: "do-work", User: "digitalocean"}}},
		{Name: "web1", Address: "10.0.0.1", Port: 22, Keys: []string{"fleet"}, As: []wire.UIHostAs{{Key: "fleet", User: "digitalocean"}}},
	}
	servers := wire.UIHosts{Approver: "admin", Keys: []wire.KeyView{{Name: "do-work"}, {Name: "fleet"}}, Hosts: rows}
	if err := u.pages["hosts"].Execute(&s, map[string]any{"V": servers, "Summary": hostSummary(rows), "Title": "hosts", "SignedIn": true, "Page": "hosts", "Approver": "admin", "Pending": 1}); err != nil {
		t.Fatal(err)
	}
	page := s.String()
	if !strings.Contains(page, "a DigitalOcean team, not a server") || !strings.Contains(page, "do-work: DigitalOcean team") {
		t.Error("servers: a DigitalOcean team does not say what it is")
	}
	if !strings.Contains(page, "fleet as digitalocean: not checked") || !strings.Contains(page, ">1 server") {
		t.Error("servers: a server with a user called digitalocean is not shown as a server, or the team is counted as one")
	}
}

// A key for an Azure tenant says tokens for the tenant, and that a copy works for about an hour
// whatever the unlock's time: Microsoft sets that, and the page does not promise less.
func TestAnAzureKeySaysTokensForTheTenantAndHowLongACopyWorks(t *testing.T) {
	u := newUI("", &settings{})
	now := time.Now()
	const tenant = "11111111-2222-3333-4444-555555555555"
	acct := []wire.HostAddr{{Name: "azure-" + tenant, Address: wire.AzureAddress, Port: wire.AzurePort}}
	key := func(name string) wire.UIKey {
		return wire.UIKey{KeyView: wire.KeyView{Name: name, Agent: "mac", Status: "ready", Fingerprint: "SHA256:TQ8JJ+9c9TXyhFNTWJlwXWJ8hVLRY+SUO9SmGncbIcA", Hosts: acct, Users: []string{"azure"}, MaxTTL: "1h0m0s", Created: now}}
	}
	open := key("azure-work")
	open.Unlocked, open.Grant, open.Ends, open.Since, open.By, open.Online, open.Logins = true, "g1", now.Add(time.Hour), now, "admin", true, 2
	home := wire.UIHome{Approver: "admin", Keys: []wire.UIKey{open, key("azure-locked")}, Pending: []wire.RequestView{
		{ID: "r1", Status: "pending", Agent: "mac", Hosts: []string{"azure-" + tenant}, User: "azure", Mode: "key", Key: "azure-work", Fingerprint: "SHA256:TQ8JJ+9c9TXyhFNTWJlwXWJ8hVLRY+SUO9SmGncbIcA", Duration: "1h0m0s", Created: now, Scope: "session", Program: "claude (process 4121) in T3 Code"},
	}}
	var b bytes.Buffer
	if err := u.pages["home"].Execute(&b, map[string]any{"V": home, "State": "x", "Title": "home", "SignedIn": true, "Page": "home", "Approver": "admin", "Pending": 1}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	dump(t, "home-azure", b.Bytes())
	for _, want := range []string{
		"<b>Azure tokens</b> for tenant <b>" + tenant + "</b>", "A copy works for about an hour after it was made, even if the time is up or you lock the key before then.",
		"Opens Azure tenant " + tenant + " ·", "left</b> · Azure tenant " + tenant, "credentials given 2 times",
		"Locking the key does not end a token a program has taken already.", "Its Azure tenant and the key's code",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("home: %q is missing", want)
		}
	}
	if strings.Contains(out, "as <b>azure</b>") || strings.Contains(out, "<b>Any command</b>") || strings.Contains(out, "1 server") || strings.Contains(out, "AWS") {
		t.Error("home: an Azure key is described as a login to a server, or as AWS")
	}
	var s bytes.Buffer
	rows := []wire.UIHost{
		{Name: "azure-" + tenant, Address: wire.AzureAddress, Port: wire.AzurePort, Keys: []string{"azure-work"}, As: []wire.UIHostAs{{Key: "azure-work", User: "azure"}}},
		{Name: "web1", Address: "10.0.0.1", Port: 22, Keys: []string{"fleet"}, As: []wire.UIHostAs{{Key: "fleet", User: "azure"}}},
	}
	servers := wire.UIHosts{Approver: "admin", Keys: []wire.KeyView{{Name: "azure-work"}, {Name: "fleet"}}, Hosts: rows}
	if err := u.pages["hosts"].Execute(&s, map[string]any{"V": servers, "Summary": hostSummary(rows), "Title": "hosts", "SignedIn": true, "Page": "hosts", "Approver": "admin", "Pending": 1}); err != nil {
		t.Fatal(err)
	}
	dump(t, "hosts-azure", s.Bytes())
	page := s.String()
	if !strings.Contains(page, "an Azure tenant, not a server") || !strings.Contains(page, "azure-work: Azure tenant") {
		t.Error("servers: an Azure tenant does not say what it is")
	}
	// A server whose user happens to be called azure is still a server.
	if !strings.Contains(page, "fleet as azure: not checked") || !strings.Contains(page, ">1 server") {
		t.Error("servers: a server with a user called azure is not shown as a server, or the tenant is counted as one")
	}
}

// A key for an AWS account is described as that: what the program gets, and that a copy of it
// outlasts a lock. The words come from what the passkey signs: the user aws, and servers that
// are named as AWS accounts.
func TestAnAWSKeySaysCredentialsForTheAccountAndThatACopyOutlastsALock(t *testing.T) {
	u := newUI("", &settings{})
	now := time.Now()
	acct := []wire.HostAddr{{Name: "aws-111122223333", Address: wire.AWSAddress, Port: wire.AWSPort}}
	key := func(name string) wire.UIKey {
		return wire.UIKey{KeyView: wire.KeyView{Name: name, Agent: "mac", Status: "ready", Fingerprint: "SHA256:TQ8JJ+9c9TXyhFNTWJlwXWJ8hVLRY+SUO9SmGncbIcA", Hosts: acct, Users: []string{"aws"}, MaxTTL: "1h0m0s", Created: now}}
	}
	open := key("aws-prod")
	open.Unlocked, open.Grant, open.Ends, open.Since, open.By, open.Online, open.Logins = true, "g1", now.Add(time.Hour), now, "admin", true, 2
	home := wire.UIHome{Approver: "admin", Keys: []wire.UIKey{open, key("aws-locked")}, Pending: []wire.RequestView{
		{ID: "r1", Status: "pending", Agent: "mac", Hosts: []string{"aws-111122223333"}, User: "aws", Mode: "key", Key: "aws-prod", Fingerprint: "SHA256:TQ8JJ+9c9TXyhFNTWJlwXWJ8hVLRY+SUO9SmGncbIcA", Duration: "1h0m0s", Created: now, Scope: "session", Program: "claude (process 4121) in T3 Code"},
	}}
	var b bytes.Buffer
	if err := u.pages["home"].Execute(&b, map[string]any{"V": home, "State": "x", "Title": "home", "SignedIn": true, "Page": "home", "Approver": "admin", "Pending": 1}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	dump(t, "home-aws", b.Bytes())
	for _, want := range []string{
		"<b>AWS credentials</b> for account <b>111122223333</b>", "A copy works until the time is up, and for at least 15 minutes, even if you lock the key before then.",
		"Opens AWS account 111122223333 ·", "left</b> · AWS account 111122223333", "credentials given 2 times",
		"Locking the key does not end a copy a program has taken already.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("home: %q is missing", want)
		}
	}
	if strings.Contains(out, "as <b>aws</b>") || strings.Contains(out, "<b>Any command</b>") || strings.Contains(out, "1 server") {
		t.Error("home: an AWS key is described as a login to a server")
	}
	var s bytes.Buffer
	rows := []wire.UIHost{
		{Name: "aws-111122223333", Address: wire.AWSAddress, Port: wire.AWSPort, Keys: []string{"aws-prod"}, As: []wire.UIHostAs{{Key: "aws-prod", User: "aws"}}},
		{Name: "web1", Address: "10.0.0.1", Port: 22, Keys: []string{"fleet"}, As: []wire.UIHostAs{{Key: "fleet", User: "aws"}}},
	}
	servers := wire.UIHosts{Approver: "admin", Keys: []wire.KeyView{{Name: "aws-prod"}, {Name: "fleet"}}, Hosts: rows}
	if err := u.pages["hosts"].Execute(&s, map[string]any{"V": servers, "Summary": hostSummary(rows), "Title": "hosts", "SignedIn": true, "Page": "hosts", "Approver": "admin", "Pending": 1}); err != nil {
		t.Fatal(err)
	}
	dump(t, "hosts-aws", s.Bytes())
	page := s.String()
	if !strings.Contains(page, "an AWS account, not a server") || !strings.Contains(page, "aws-prod: AWS account") {
		t.Error("servers: an AWS account does not say what it is")
	}
	// A server whose user happens to be called aws is still a server.
	if !strings.Contains(page, "fleet as aws: not checked") || !strings.Contains(page, ">1 server") {
		t.Error("servers: a server with a user called aws is not shown as a server, or the account is counted as one")
	}
}

// A key that signs files is described as that: any file, nobody shown which, and no taking
// back. The words come from what the passkey signs: the user sign, and servers that are named
// as namespaces.
func TestAKeyThatSignsFilesSaysAnyFileAsItsNamespaceAndThatASignatureCannotBeTakenBack(t *testing.T) {
	u := newUI("", &settings{})
	now := time.Now()
	fp := "SHA256:TQ8JJ+9c9TXyhFNTWJlwXWJ8hVLRY+SUO9SmGncbIcA"
	as := []wire.HostAddr{{Name: "sign-secondkey-release", Address: wire.SignAddress, Port: wire.SignPort}}
	key := func(name string) wire.UIKey {
		return wire.UIKey{KeyView: wire.KeyView{Name: name, Agent: "mac", Status: "ready", Fingerprint: fp, Hosts: as, Users: []string{"sign"}, MaxTTL: "30m0s", Created: now}}
	}
	open := key("release")
	open.Unlocked, open.Grant, open.Ends, open.Since, open.By, open.Online, open.Logins = true, "g1", now.Add(5*time.Minute), now, "admin", true, 4
	open.Programs = []string{"zsh (process 4121) in Terminal"}
	home := wire.UIHome{Approver: "admin", Keys: []wire.UIKey{open, key("release-locked")}, Pending: []wire.RequestView{
		{ID: "r1", Status: "pending", Agent: "mac", Hosts: []string{"sign-secondkey-release"}, User: "sign", Mode: "key", Key: "release", Fingerprint: fp, Duration: "5m0s", Created: now, Scope: "session", Program: "claude (process 4121) in T3 Code"},
		{ID: "r2", Status: "pending", Agent: "mac", Hosts: []string{"sign-notes", "sign-git"}, User: "sign", Mode: "key", Key: "two", Fingerprint: fp, Duration: "5m0s", Created: now, Scope: "session", Program: "claude (process 4121) in T3 Code"},
	}}
	var b bytes.Buffer
	if err := u.pages["home"].Execute(&b, map[string]any{"V": home, "State": "x", "Title": "home", "SignedIn": true, "Page": "home", "Approver": "admin", "Pending": 2}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	dump(t, "home-sign", b.Bytes())
	for _, want := range []string{
		"<b>Sign files</b> as <b>secondkey-release</b>: any file", "You are not shown the files.", "A signature cannot be taken back, even if you lock the key afterwards.",
		`value="sign-notes" checked> as notes<`, "Untick what it should not sign as.",
		"Signs files as secondkey-release ·", "left</b> · signs files as secondkey-release", "4 files signed so far",
		"It does not take back one that was made.", "It is on no server and logs in nowhere.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("home: %q is missing", want)
		}
	}
	if strings.Contains(out, "as <b>sign</b>") || strings.Contains(out, "<b>Any command</b>") || strings.Contains(out, "1 server") || strings.Contains(out, "Untick servers") {
		t.Error("home: a key that signs files is described as a login to a server")
	}
	var s bytes.Buffer
	rows := []wire.UIHost{
		{Name: "sign-secondkey-release", Address: wire.SignAddress, Port: wire.SignPort, Keys: []string{"release"}, As: []wire.UIHostAs{{Key: "release", User: "sign"}}, LastLogin: now, LastUser: "sign"},
		{Name: "sign-in", Address: "10.0.0.1", Port: 22, Keys: []string{"fleet"}, As: []wire.UIHostAs{{Key: "fleet", User: "root"}}},
	}
	servers := wire.UIHosts{Approver: "admin", Keys: []wire.KeyView{{Name: "release"}, {Name: "fleet"}}, Hosts: rows}
	if err := u.pages["hosts"].Execute(&s, map[string]any{"V": servers, "Summary": hostSummary(rows), "Title": "hosts", "SignedIn": true, "Page": "hosts", "Approver": "admin", "Pending": 1}); err != nil {
		t.Fatal(err)
	}
	dump(t, "hosts-sign", s.Bytes())
	page := s.String()
	if !strings.Contains(page, "what a key signs files as, not a server") || !strings.Contains(page, "release: signs files") || !strings.Contains(page, "last signed") || strings.Contains(page, `mono">ssh-keygen`) {
		t.Error("servers: what a key signs as does not say what it is")
	}
	// A server whose name happens to start with sign- is still a server.
	if !strings.Contains(page, "fleet as root: not checked") || !strings.Contains(page, ">1 server") {
		t.Error("servers: a server called sign-in is not shown as a server, or the namespace is counted as one")
	}
}

// dump keeps a page a test rendered, when SK_UI_DUMP names a directory, to look at in a browser.
func dump(t *testing.T, name string, page []byte) {
	t.Helper()
	if dir := os.Getenv("SK_UI_DUMP"); dir != "" {
		if err := os.WriteFile(filepath.Join(dir, name+".html"), page, 0o644); err != nil {
			t.Error(err)
		}
	}
}

// The Mac app opens the site at a new key's card (#k-NAME) for confirming it in Safari on the
// Mac. The card carries that id, the page marks the card a link names, and the way through the
// sign-in keeps the name: the page's own redirect on a lapsed sign-in, and the sign-in itself.
func TestANewKeysCardOpensByItsNameInTheAddressAndTheLinkSurvivesTheSignIn(t *testing.T) {
	u := newUI("", &settings{})
	now := time.Now()
	fresh := wire.UIKey{KeyView: wire.KeyView{Name: "web-new.1", Agent: "mac", Status: "unconfirmed", Fingerprint: "SHA256:TQ8JJ+9c9TXyhFNTWJlwXWJ8hVLRY+SUO9SmGncbIcA", Created: now}}
	fresh.Code = wire.KeyCode(fresh.Fingerprint)
	old := wire.UIKey{KeyView: wire.KeyView{Name: "fleet", Agent: "mac", Status: "ready"}}
	var b bytes.Buffer
	data := map[string]any{"V": wire.UIHome{Approver: "admin", Keys: []wire.UIKey{fresh, old}}, "State": "x", "Title": "Home", "SignedIn": true, "Page": "home"}
	if err := u.pages["home"].Execute(&b, data); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	at := strings.Index(out, `id="k-web-new.1"`)
	confirm := strings.Index(out, `data-act="confirm_key" data-id="web-new.1"`)
	next := strings.Index(out[max(at, 0):], "</article>")
	if at < 0 || strings.Count(out, `id="k-web-new.1"`) != 1 || confirm < at || next < 0 || confirm > at+next {
		t.Errorf("the new key's card is not k-web-new.1, once, around its Confirm button (id at %d, Confirm at %d)", at, confirm)
	}
	if !strings.Contains(out, `id="k-fleet"`) {
		t.Error("a confirmed key's card has no id either")
	}
	// The button carries the code its card shows, and the script sends it, so the signer can
	// refuse when the key was replaced since the page was opened.
	if !strings.Contains(out, `data-id="web-new.1" data-code="`+fresh.Code+`"`) {
		t.Error("the Confirm button does not carry the code of the key it confirms")
	}

	js, err := files.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if _, confirm, ok := strings.Cut(string(js), `action === 'confirm_key') {`); !ok || !strings.Contains(confirm[:min(len(confirm), 300)], `req.code = button.dataset.code;`) {
		t.Error("app.js: confirming a key does not send the code the page shows")
	}
	for _, want := range []string{
		// The card the address names is marked and brought into view.
		`/^#[rk]-/.test(location.hash)`, `decodeURIComponent(location.hash.slice(1))`, `card.classList.add('focus')`,
		// The sign-in goes back to the page with the card's name.
		`location.href = to + location.hash`, `next.origin === location.origin`,
		// The page that finds its sign-in over goes to the sign-in with its query and the card's name.
		`'/signin?next=' + encodeURIComponent(location.pathname + location.search) + location.hash; return;`,
	} {
		if !strings.Contains(string(js), want) {
			t.Errorf("app.js: %q is missing", want)
		}
	}
	if strings.Contains(string(js), `encodeURIComponent(location.pathname); return;`) {
		t.Error("app.js: a lapsed sign-in still drops the page's query and the card it named")
	}

	// The sign-in page carries where to go back to; the browser keeps the #k-NAME of the
	// address through the redirect to it and on that page.
	mux := http.NewServeMux()
	u.routes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/signin?next=%2F", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `data-next="/"`) {
		t.Errorf("GET /signin?next=/: %d, no data-next", rec.Code)
	}
}

func TestASignInSendsOnlyToAPlaceOnThisSite(t *testing.T) {
	for _, bad := range []string{"//evil.example/x", "/\t/evil.example/x", "/\n/evil.example", "/\r/evil.example", "/\\evil.example", "https://evil.example", "evil", "/a\x00b", "/\x7f"} {
		if got := safeNext(bad); got != "/" {
			t.Errorf("safeNext(%q) = %q", bad, got)
		}
	}
	for _, ok := range []string{"/", "/activity?x=1", "/passkeys/add/abc"} {
		if got := safeNext(ok); got != ok {
			t.Errorf("safeNext(%q) = %q", ok, got)
		}
	}
}

// The approval page must show nothing of a request that the passkey does not sign (rule 3).
// This draws the real card for a request whose every field is a marker of its own, in each
// shape the card takes, and fails on a marker of a field that the request hash lacks.
func TestNothingOnTheApprovalCardIsOutsideTheRequestHash(t *testing.T) {
	hashed := map[string]bool{}
	facts := reflect.TypeOf(wire.RequestFacts{})
	for i := range facts.NumField() {
		hashed[facts.Field(i).Name] = true
	}
	// Hash is the hash itself, which the page keeps for the passkey to sign.
	derived := map[string]bool{"Hash": true}
	// Words the template chooses by, so they are real values, not markers.
	real := map[string]bool{"Mode": true, "Scope": true, "Duration": true}
	typ := reflect.TypeOf(wire.RequestView{})
	for i := range typ.NumField() {
		f := typ.Field(i)
		if !hashed[f.Name] && !derived[f.Name] {
			switch f.Name {
			case "Status", "Grant", "Repeated", "NotifyAfter":
			default:
				t.Errorf("RequestView.%s is neither in the request hash nor listed here as not shown: decide which", f.Name)
			}
		}
	}
	marker := func(name string) string { return "MARK" + strings.ToUpper(name) + "ZZ" }
	u := newUI("", &settings{})
	shown := map[string]bool{}
	for _, mode := range []string{"key", "session", "command", "auto"} {
		for _, scope := range []string{"", "session", "app", "any"} {
			for _, user := range []string{"MARKUSERZZ", "root@MARKHOSTSZZ", "aws", "azure", "digitalocean", "sign", "git"} {
				v := wire.RequestView{Mode: mode, Scope: scope, Duration: "10m0s", Created: time.Now(), Repeat: true, Repeated: true, NotifyAfter: 987654}
				rv := reflect.ValueOf(&v).Elem()
				for i := range typ.NumField() {
					f := typ.Field(i)
					if real[f.Name] {
						continue
					}
					switch rv.Field(i).Kind() {
					case reflect.String:
						rv.Field(i).SetString(marker(f.Name))
					case reflect.Slice:
						if f.Name == "Hosts" {
							rv.Field(i).Set(reflect.ValueOf([]string{marker("Hosts"), "sign-" + marker("Hosts")}))
						}
					}
				}
				v.User = user
				v.Status = "pending"
				v.Grant = &wire.GrantView{ID: "MARKGRANTIDZZ", Agent: "MARKGRANTAGENTZZ", Approver: "MARKGRANTAPPROVERZZ", Note: "MARKGRANTNOTEZZ", Certificate: "MARKGRANTCERTZZ", Command: "MARKGRANTCOMMANDZZ"}
				var b bytes.Buffer
				data := map[string]any{"V": wire.UIHome{Approver: "admin", Pending: []wire.RequestView{v}}, "Title": "Home", "SignedIn": true, "Page": "home", "Approver": "admin", "Pending": 1, "State": "x"}
				if err := u.pages["home"].Execute(&b, data); err != nil {
					t.Fatal(err)
				}
				html := b.String()
				for _, m := range regexp.MustCompile(`MARK[A-Z]+ZZ`).FindAllString(html, -1) {
					shown[m] = true
				}
				for _, bad := range []string{"987654", "MARKGRANT"} {
					if strings.Contains(html, bad) {
						t.Errorf("the card for a %s request shows %s, which the hash does not cover", mode, bad)
					}
				}
			}
		}
	}
	for m := range shown {
		name := strings.TrimSuffix(strings.TrimPrefix(m, "MARK"), "ZZ")
		ok := false
		for f := range hashed {
			if strings.ToUpper(f) == name {
				ok = true
			}
		}
		if name == "HASH" {
			ok = true
		}
		if !ok {
			t.Errorf("the approval card shows %s, which the request hash does not cover", m)
		}
	}
	for _, must := range []string{"MARKREASONZZ", "MARKCOMMANDZZ", "MARKAGENTZZ", "MARKKEYZZ", "MARKPROGRAMZZ"} {
		if !shown[must] {
			t.Errorf("the card never showed %s: the test is not reading the card", must)
		}
	}
}
