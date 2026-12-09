package wire

import (
	"bytes"
	"encoding/hex"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

func facts() *RequestFacts {
	return &RequestFacts{
		ID: "0123456789ab", Agent: "claude", Hosts: []string{"web1", "web2"}, User: "deploy",
		Mode: "key", Command: "", Repeat: false, Duration: 10 * time.Minute, Reason: "restart nginx",
		Created: time.Unix(1700000000, 5), Key: "fleet", Fingerprint: "SHA256:abc", Recipient: []byte{1, 2, 3},
		Scope: "session", Program: "claude (process 4121) in T3 Code",
	}
}

// changes is one change to each fact, by the name the approval page uses for it.
var changes = map[string]func(*RequestFacts){
	"ID":          func(r *RequestFacts) { r.ID = "0123456789ac" },
	"Agent":       func(r *RequestFacts) { r.Agent = "other" },
	"Hosts":       func(r *RequestFacts) { r.Hosts = []string{"web1"} },
	"User":        func(r *RequestFacts) { r.User = "root" },
	"Mode":        func(r *RequestFacts) { r.Mode = "session" },
	"Command":     func(r *RequestFacts) { r.Command = "id" },
	"Repeat":      func(r *RequestFacts) { r.Repeat = true },
	"Duration":    func(r *RequestFacts) { r.Duration = 11 * time.Minute },
	"Reason":      func(r *RequestFacts) { r.Reason = "restart nginx." },
	"Created":     func(r *RequestFacts) { r.Created = r.Created.Add(time.Nanosecond) },
	"Key":         func(r *RequestFacts) { r.Key = "other" },
	"Fingerprint": func(r *RequestFacts) { r.Fingerprint = "SHA256:abd" },
	"Recipient":   func(r *RequestFacts) { r.Recipient = []byte{1, 2, 4} },
	"Scope":       func(r *RequestFacts) { r.Scope = "app" },
	"Program":     func(r *RequestFacts) { r.Program = "claude (process 4122) in T3 Code" },
}

// An agent from before scopes, or a broker that does not know them, must still agree with the
// other side on the hash of a request that has none. The value is what the hash was then.
func TestARequestWithNoScopeHashesAsItDidBeforeScopes(t *testing.T) {
	r := facts()
	r.Scope, r.Program = "", ""
	if got := hex.EncodeToString(RequestHash(r)); got != "82f239f4f4617b3c6449fd97d73c78bfaee64ce11f8be4ae2fcaf0009b2d73f0" {
		t.Fatalf("a request with no scope hashes to %s now", got)
	}
	r.Scope = "any"
	if bytes.Equal(RequestHash(r), RequestHash(facts())) {
		t.Fatal("two scopes hash alike")
	}
}

func TestOnlyTheKnownScopesPass(t *testing.T) {
	for _, c := range []struct {
		scope, program string
		ok             bool
	}{
		{"", "", true}, {"any", "", true}, {"session", "zsh (process 9)", true}, {"app", "Terminal", true},
		{"", "zsh", false}, {"any", "zsh", false}, {"session", "", false}, {"app", "", false},
		{"session", "zsh\nscope", false}, {"session", strings.Repeat("x", 201), false}, {"everyone", "", false},
	} {
		if err := ValidScope(c.scope, c.program); (err == nil) != c.ok {
			t.Errorf("ValidScope(%q, %q) = %v", c.scope, c.program, err)
		}
	}
}

func TestChangingAnyOneFactOfARequestChangesItsHash(t *testing.T) {
	base := RequestHash(facts())
	if !bytes.Equal(base, RequestHash(facts())) {
		t.Fatal("the same facts gave two hashes")
	}
	fields := reflect.TypeOf(RequestFacts{})
	for i := range fields.NumField() {
		name := fields.Field(i).Name
		change := changes[name]
		if change == nil {
			t.Fatalf("RequestFacts.%s has no entry in this test: add one, and add the field to RequestHash", name)
		}
		r := facts()
		change(r)
		if bytes.Equal(base, RequestHash(r)) {
			t.Errorf("a different %s gives the same hash, so a passkey would sign both alike", name)
		}
	}
}

func TestTextCannotMoveFromOneFactOfARequestToTheNext(t *testing.T) {
	a, b := facts(), facts()
	a.Command, a.Reason = "id", "\ntrue"
	b.Command, b.Reason = "id\n", "true"
	if bytes.Equal(RequestHash(a), RequestHash(b)) {
		t.Fatal("a line break moved between the command and the reason without changing the hash")
	}
	a, b = facts(), facts()
	a.Hosts = []string{"web1,web2"}
	if bytes.Equal(RequestHash(a), RequestHash(b)) {
		t.Fatal("one server with a comma hashes like two servers")
	}
}

// The approval page must show nothing of a request that the passkey does not sign (rule 3).
// This reads the card for a waiting request and fails on a field the hash does not cover.
func TestEverythingTheApprovalPageShowsOfARequestIsInItsHash(t *testing.T) {
	page, err := os.ReadFile("../frontend/templates/home.html")
	if err != nil {
		t.Fatal(err)
	}
	_, card, found := strings.Cut(string(page), "{{range .V.Pending}}")
	if !found {
		t.Fatal("the page no longer has a card for waiting requests where this test looks")
	}
	card, _, found = strings.Cut(card, "</article>")
	if !found {
		t.Fatal("the card for a waiting request has no end")
	}
	// What the duration chips are made of: values worked out from Duration, not request fields.
	chips := map[string]bool{"Selected": true, "Value": true, "Label": true}
	seen := 0
	for _, m := range regexp.MustCompile(`\.([A-Z][A-Za-z]*)`).FindAllStringSubmatch(card, -1) {
		if chips[m[1]] {
			continue
		}
		seen++
		if changes[m[1]] == nil {
			t.Errorf("the approval page shows a request's %s, which the request hash does not cover", m[1])
		}
	}
	if seen < 8 {
		t.Fatalf("found only %d fields on the card; the test is reading the wrong part of the page", seen)
	}
}

func TestAnApprovalReadsBackAsItWasWritten(t *testing.T) {
	hash := RequestHash(facts())
	unlock := &UIUnlock{Key: "fleet", Recipient: "cmVjaXBpZW50"}
	for _, c := range []struct {
		name   string
		only   []string
		unlock *UIUnlock
	}{
		{"plain", nil, nil},
		{"for fewer servers", []string{"web1"}, nil},
		{"locked by the browser", nil, unlock},
		{"both", []string{"web1", "web2"}, unlock},
	} {
		text := ApproveIntent("approve", "0123456789ab", hash, 5*time.Minute, c.only) + UnlockSuffix(c.unlock)
		in, err := ParseIntent(text)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if in.Action != "approve" || in.Request != "0123456789ab" || !bytes.Equal(in.Hash, hash) || in.Duration != 5*time.Minute {
			t.Errorf("%s: read back as %+v", c.name, in)
		}
		if in.Only != (c.only != nil) || !reflect.DeepEqual(in.Hosts, c.only) {
			t.Errorf("%s: servers read back as %v (only=%v)", c.name, in.Hosts, in.Only)
		}
		if (c.unlock != nil) != (in.UnlockKey != "") || (c.unlock != nil && (in.UnlockKey != "fleet" || in.UnlockRecipient != "cmVjaXBpZW50")) {
			t.Errorf("%s: unlock lines read back as %q %q", c.name, in.UnlockKey, in.UnlockRecipient)
		}
	}
}

func openKey() *OpenKey {
	return &OpenKey{
		Agent: "claude", Key: "fleet", Fingerprint: "SHA256:abc", User: "deploy,root",
		Hosts: []string{"web1", "web2"}, Duration: time.Hour, Issued: time.Unix(1700000000, 0),
		All: true, Note: "evening deploy",
	}
}

func TestAnUnlockStartedFromThePhoneReadsBackAsItWasWritten(t *testing.T) {
	o := openKey()
	in, err := ParseIntent(OpenKeyIntent(o))
	if err != nil {
		t.Fatal(err)
	}
	if in.Action != "open-key" || in.Agent != o.Agent || in.Key != o.Key || in.Fingerprint != o.Fingerprint ||
		in.User != o.User || !reflect.DeepEqual(in.Hosts, o.Hosts) || in.Duration != o.Duration ||
		!in.Issued.Equal(o.Issued) || !in.All || in.Note != o.Note || in.UnlockKey != "" {
		t.Fatalf("read back as %+v", in)
	}
	o.All, o.Note = false, ""
	in, err = ParseIntent(OpenKeyIntent(o) + UnlockSuffix(&UIUnlock{Key: "fleet", Recipient: "cmVj"}))
	if err != nil {
		t.Fatal(err)
	}
	if in.All || in.Note != "" || in.UnlockKey != "fleet" || in.UnlockRecipient != "cmVj" {
		t.Fatalf("read back as %+v", in)
	}
}

func TestANoteCannotPassForTheLinesThatNameTheRecipient(t *testing.T) {
	o := openKey()
	o.Note = "x\nunlock\nfleet\nYXR0YWNrZXI="
	if ValidNote(o.Note) {
		t.Fatal("a note with line breaks was accepted")
	}
	// Even if a signer let such a note through, the agent must not read a recipient out of it
	// beside the real one.
	text := OpenKeyIntent(o) + UnlockSuffix(&UIUnlock{Key: "fleet", Recipient: "cmVj"})
	if in, err := ParseIntent(text); err == nil {
		t.Fatalf("an approval with extra lines was read as %+v", in)
	}
}

func TestOddApprovalsAreNotRead(t *testing.T) {
	hash := RequestHash(facts())
	good := ApproveIntent("approve", "0123456789ab", hash, time.Minute, nil)
	if _, err := ParseIntent(good); err != nil {
		t.Fatal(err)
	}
	open := OpenKeyIntent(openKey())
	for name, text := range map[string]string{
		"nothing":                 "",
		"another product's text":  strings.Replace(good, "secondkey-intent-v1", "secondkey-intent-v0", 1),
		"another action":          "secondkey-intent-v1\nrevoke\n0123456789ab",
		"a sign-in":               "secondkey-intent-v1\nsignin",
		"cut short":               strings.TrimSuffix(good, "\n60"),
		"a path as the id":        strings.Replace(good, "0123456789ab", "../../../../x", 1),
		"a short hash":            strings.Replace(good, strings.Split(good, "\n")[3], strings.Split(good, "\n")[3][:62], 1),
		"an upper-case hash":      strings.Replace(good, strings.Split(good, "\n")[3], strings.ToUpper(strings.Split(good, "\n")[3]), 1),
		"no time":                 strings.TrimSuffix(good, "60") + "0",
		"a time with a plus sign": strings.TrimSuffix(good, "60") + "+60",
		"only, with no servers":   good + "\nonly\n",
		"only, with an odd name":  good + "\nonly\nweb1,we b2",
		"a trailing line":         good + "\n",
		"unlock with no key":      good + "\nunlock\n\ncmVj",
		"two unlock suffixes":     good + "\nunlock\nfleet\ncmVj\nunlock\nfleet\nb3RoZXI=",
		"open-key cut short":      strings.TrimSuffix(open, "\nevening deploy"),
		"open-key for neither":    strings.Replace(open, "\nall\n", "\nmost\n", 1),
		"open-key with no time":   strings.Replace(open, "\n1700000000\n", "\n\n", 1),
		"open-key odd user":       strings.Replace(open, "deploy,root", "deploy,ro ot", 1),
		"open-key with no hosts":  strings.Replace(open, "\nweb1,web2\n", "\n\n", 1),
	} {
		if in, err := ParseIntent(text); err == nil {
			t.Errorf("%s: read as %+v", name, in)
		}
	}
}

func TestTheChallengeIsTheHashOfTheNonceAndTheIntent(t *testing.T) {
	a := Challenge([]byte{1, 2}, "secondkey-intent-v1\nsignin")
	if len(a) != 32 || bytes.Equal(a, Challenge([]byte{1, 3}, "secondkey-intent-v1\nsignin")) ||
		bytes.Equal(a, Challenge([]byte{1, 2}, "secondkey-intent-v1\nsignin2")) {
		t.Fatal("the challenge does not depend on both the nonce and the intent")
	}
}

func TestNamesThatCouldCarrySSHSettingsOrPathsAreRefused(t *testing.T) {
	for _, s := range []string{"web1", "db-1.example.com", "a_b", "A9"} {
		if !ValidName(s) {
			t.Errorf("name %q refused", s)
		}
	}
	for _, s := range []string{"", "web 1", "web\n  ProxyCommand x", "-oProxyCommand=x", "../keys", "a/b", "a%h", "a\"b", "a'b", "a,b", "*", strings.Repeat("a", 65)} {
		if ValidName(s) {
			t.Errorf("name %q accepted", s)
		}
		if ValidUser(s) {
			t.Errorf("user %q accepted", s)
		}
	}
	for _, s := range []string{"10.0.0.1", "fd00::1", "host.example.com"} {
		if !ValidAddress(s) {
			t.Errorf("address %q refused", s)
		}
	}
	for _, s := range []string{"", "-oProxyCommand=x", "10.0.0.1\nMatch exec x", "a b", "a/b", "a%b", "[::1]"} {
		if ValidAddress(s) {
			t.Errorf("address %q accepted", s)
		}
	}
	for _, s := range []string{"deploy", "_secondkey", "root"} {
		if !ValidUser(s) {
			t.Errorf("user %q refused", s)
		}
	}
	for _, s := range []string{"0123456789ab"} {
		if !ValidID(s) {
			t.Errorf("id %q refused", s)
		}
	}
	for _, s := range []string{"", "..", "../keys", "0123456789AB", "0123456789a", "0123456789abc", "0123456789a/"} {
		if ValidID(s) {
			t.Errorf("id %q accepted", s)
		}
	}
	if ValidPort(0) || ValidPort(65536) || !ValidPort(22) {
		t.Error("ports are not checked")
	}
	if err := ValidHostAddr(HostAddr{Name: "web1", Address: "10.0.0.1", Port: 22}); err != nil {
		t.Error(err)
	}
	if ValidHostAddr(HostAddr{Name: "web1", Address: "10.0.0.1\n  ProxyCommand x", Port: 22}) == nil {
		t.Error("a server whose address carries an ssh setting was accepted")
	}
}

func TestAKeysUsersAreWrittenOneWayAndReadBackTheSame(t *testing.T) {
	same := NewKeyUsers([]string{"web1", "web2"}, func(string) []string { return []string{"root", "deploy"} })
	if same.String() != "deploy,root" || same.PerServer() {
		t.Fatalf("the same users on every server are written %q", same.String())
	}
	mixed := NewKeyUsers([]string{"proxy", "web1", "web2"}, func(s string) []string {
		if s == "proxy" {
			return []string{"ubuntu", "admin"}
		}
		return []string{"root"}
	})
	const text = "admin@proxy,ubuntu@proxy,root@web1,root@web2"
	if mixed.String() != text || !mixed.PerServer() {
		t.Fatalf("users that differ by server are written %q", mixed.String())
	}
	back, err := ParseKeyUsers(text)
	if err != nil || back.String() != text {
		t.Fatalf("read back as %v: %v", back, err)
	}
	for _, c := range []struct {
		server, user string
		want         bool
	}{
		{"web1", "root", true}, {"proxy", "ubuntu", true}, {"proxy", "admin", true},
		{"proxy", "root", false}, {"web1", "ubuntu", false}, {"other", "root", false}, {"", "root", false}, {"web1", "", false},
	} {
		if got := back.Allows(c.server, c.user); got != c.want {
			t.Errorf("a login to %q as %q: allowed %v, want %v", c.server, c.user, got, c.want)
		}
	}
	if u, _ := ParseKeyUsers("deploy,root"); !u.Allows("anywhere", "root") || !u.Allows("", "deploy") || u.Allows("web1", "ubuntu") {
		t.Error("users for every server are not allowed on every server, or others are")
	}
	if got := strings.Join(back.Union(), ","); got != "admin,root,ubuntu" {
		t.Errorf("every user of the key: %s", got)
	}
	if got := back.Words(); got != "admin on proxy; root on web1, web2; ubuntu on proxy" {
		t.Errorf("in words: %s", got)
	}
}

func TestUsersWrittenAnotherWayAreRefused(t *testing.T) {
	for what, text := range map[string]string{
		"nothing":                         "",
		"an empty name":                   "root,,deploy",
		"not sorted":                      "root,deploy",
		"a user twice":                    "root,root",
		"both forms":                      "root,ubuntu@proxy",
		"a server's users apart":          "root@web1,root@web2,ubuntu@web1",
		"a server's users not sorted":     "ubuntu@proxy,admin@proxy,root@web1",
		"the long form for the same":      "root@web1,root@web2",
		"no server":                       "root@",
		"no user":                         "@web1",
		"a server that is not a name":     "root@web 1",
		"a user that is not a name":       "ro ot@web1,ubuntu@web2",
		"two servers in one":              "root@web1@web2,ubuntu@proxy",
		"a line break":                    "root@web1\n,ubuntu@proxy",
		"a user twice on the same server": "root@web1,root@web1,ubuntu@proxy",
	} {
		if u, err := ParseKeyUsers(text); err == nil {
			t.Errorf("%s (%q) was read as %q", what, text, u.String())
		}
	}
}

func TestAnUnlockFromThePhoneCanNameUsersByServer(t *testing.T) {
	o := &OpenKey{
		Agent: "mac", Key: "fleet", Fingerprint: "SHA256:abc", User: "ubuntu@proxy,root@web1",
		Hosts: []string{"proxy", "web1"}, Duration: time.Hour, Issued: time.Unix(1700000000, 0), All: true,
	}
	in, err := ParseIntent(OpenKeyIntent(o))
	if err != nil || in.User != o.User {
		t.Fatalf("read back %+v: %v", in, err)
	}
	o.User = "root,ubuntu@proxy"
	if _, err := ParseIntent(OpenKeyIntent(o)); err == nil {
		t.Fatal("users written both ways were accepted in an unlock")
	}
}
