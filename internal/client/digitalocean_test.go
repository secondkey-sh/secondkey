package client

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

const (
	testTeam  = "22222222-3333-4444-5555-666666666666"
	testToken = "dop_v1_" + "0123456789abcdef0123456789abcdef" + "0123456789abcdef0123456789abcdef"
)

// fakeDO stands in for DigitalOcean's API: it knows one token, in one team.
type fakeDO struct {
	mu    sync.Mutex
	team  string
	calls []string
	sent  []string // the bodies it was sent
	// A call to /v2/slow says on arrived that it came, and is answered once release closes.
	arrived, release chan struct{}
}

func (d *fakeDO) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v2/slow" {
		d.arrived <- struct{}{}
		select {
		case <-d.release:
		case <-r.Context().Done():
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	d.calls = append(d.calls, r.Method+" "+r.URL.RequestURI())
	d.sent = append(d.sent, string(body))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Ratelimit-Remaining", "4999")
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"id":"Unauthorized","message":"Unable to authenticate you"}`))
		return
	}
	switch {
	case r.URL.Path == "/v2/account":
		_ = json.NewEncoder(w).Encode(map[string]any{"account": map[string]any{"email": "ivan@example.com", "uuid": "99999999-9999-9999-9999-999999999999",
			"team": map[string]string{"uuid": d.team, "name": "Works"}}})
	case r.URL.Path == "/v2/droplets" && r.Method == "POST":
		w.WriteHeader(202)
		_, _ = w.Write([]byte(`{"droplet":{"id":7,"made_from":` + string(body) + `}}`))
	case r.URL.Path == "/v2/elsewhere":
		w.Header().Set("Location", "https://example.com/v2/account")
		w.WriteHeader(302)
	case r.URL.Path == "/v2/nothing":
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"id":"not_found","message":"The resource you were accessing could not be found."}`))
	default:
		_, _ = w.Write([]byte(`{"droplets":[{"id":7}],"meta":{"total":1}}`))
	}
}

func (d *fakeDO) made() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.calls...)
}

// doAgent is cloudAgent with its key declared for a DigitalOcean team, and the API stood in for.
func doAgent(t *testing.T) (*KeyAgent, *fakeBroker, *fakeDO) {
	t.Helper()
	a, b, _ := cloudAgent(t)
	d := &fakeDO{team: testTeam}
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	t.Setenv(doTestEnv, srv.URL)
	b.mu.Lock()
	b.keys = wire.KeyList{Keys: []wire.KeyView{{Name: "fleet", Agent: "mac", Users: []string{wire.DigitalOceanUser},
		Hosts: []wire.HostAddr{{Name: wire.DigitalOceanServer(testTeam), Address: wire.DigitalOceanAddress, Port: wire.DigitalOceanPort}}}}}
	b.mu.Unlock()
	return a, b, d
}

func addToken(t *testing.T, a *KeyAgent) {
	t.Helper()
	if rep := a.cloudAdd(&AgentRequest{Key: "fleet", Secret: []byte(testToken)}); rep.Error != "" {
		t.Fatal(rep.Error)
	}
}

func doUnlock(grant string, d time.Duration) *heldKey {
	return &heldKey{name: "fleet", grant: grant, secret: []byte("password"), until: contNow() + d,
		users: &wire.KeyUsers{All: []string{wire.DigitalOceanUser}}, servers: []string{wire.DigitalOceanServer(testTeam)}, cloud: wire.CloudDigitalOcean}
}

func TestWhatMarksAKeyForDigitalOcean(t *testing.T) {
	do := "digitalocean-" + testTeam
	for _, c := range []struct {
		users, servers []string
		want           string
	}{
		{[]string{"digitalocean"}, []string{do}, wire.CloudDigitalOcean},
		{[]string{"digitalocean"}, []string{"web1"}, ""},
		{[]string{"digitalocean"}, []string{do, "azure-" + testTenant}, ""},
		{[]string{"azure"}, []string{do}, ""},
		{[]string{"digitalocean", "root"}, []string{do}, ""},
		{[]string{"digitalocean"}, []string{"digitalocean-1234"}, ""},
	} {
		if got := wire.CloudOf(c.users, c.servers); got != c.want {
			t.Errorf("users %v, servers %v: %q, want %q", c.users, c.servers, got, c.want)
		}
	}
	if wire.CloudAccount(do) != testTeam || wire.CloudWord(wire.CloudDigitalOcean) != "DigitalOcean team" {
		t.Error("the team a server's name stands for, and its word")
	}
}

func TestOnlyAnAddressOnThisMachineStandsInForDigitalOcean(t *testing.T) {
	t.Setenv(doTestEnv, "https://api.example.com")
	if _, err := doAPI(); err == nil {
		t.Fatal("another machine was taken for DigitalOcean")
	}
	t.Setenv(doTestEnv, "")
	if base, err := doAPI(); err != nil || base != "https://api.digitalocean.com" {
		t.Fatalf("DigitalOcean's own address: %q %v", base, err)
	}
}

func TestACallIsCheckedBeforeTheTokenGoesAnywhereWithIt(t *testing.T) {
	for _, ok := range []wire.CloudCall{
		{Method: "GET", Path: "/v2/droplets?page=2&per_page=200&tag_name=web"},
		{Method: "POST", Path: "/v2/droplets", ContentType: "application/json", Body: []byte(`{}`)},
		{Method: "DELETE", Path: "/v2/droplets/7"},
		{Method: "GET", Path: "/v2/registry/my-reg/repositories/a%2Fb/tags"},
		{Method: "GET", Path: "/v2"},
		{Method: "GET", Path: "/v2/tags/a%3Ab?name=a..b"},
	} {
		if err := validDOCall(&ok); err != nil {
			t.Errorf("%s %s was refused: %v", ok.Method, ok.Path, err)
		}
	}
	for _, bad := range []wire.CloudCall{
		{Method: "GET", Path: "/v1/droplets"},
		{Method: "GET", Path: "v2/droplets"},
		{Method: "GET", Path: "//example.com/v2/account"},
		{Method: "GET", Path: "/v2/../../somewhere"},
		{Method: "GET", Path: "/v2/%2e%2e/somewhere"},
		{Method: "GET", Path: "/v2/%2E%2e%2fsomewhere"},
		{Method: "GET", Path: "/v2/a b"},
		{Method: "GET", Path: "/v2/a#b"},
		{Method: "GET", Path: "/v2@example.com/"},
		{Method: "CONNECT", Path: "/v2/droplets"},
		{Method: "GET", Path: "/v2/x", ContentType: "a\nb"},
		{Method: "POST", Path: "/v2/x", Body: make([]byte, doCallMost+1)},
	} {
		if err := validDOCall(&bad); err == nil {
			t.Errorf("%s %q was taken", bad.Method, bad.Path)
		}
	}
	if validDOCall(nil) == nil {
		t.Error("no call at all was taken")
	}
}

func TestAskedWhoseATokenIsTheAgentSaysWhatDigitalOceanSaysAndStoresNothing(t *testing.T) {
	a, _, _ := doAgent(t)
	rep := a.doWho(&AgentRequest{Secret: []byte(testToken)})
	if rep.Error != "" || rep.Cloud == nil || rep.Cloud.Cloud != wire.CloudDigitalOcean || rep.Cloud.Account != testTeam || rep.Cloud.Identity != "ivan@example.com, team Works" {
		t.Fatalf("whose it is: %+v %s", rep.Cloud, rep.Error)
	}
	if out, _ := json.Marshal(rep); bytes.Contains(out, []byte(testToken)) {
		t.Fatal("the answer holds the token")
	}
	if rep := a.doWho(&AgentRequest{Secret: []byte("dop_v1_" + strings.Repeat("f", 64))}); !strings.Contains(rep.Error, "does not know this API token") {
		t.Errorf("a token DigitalOcean does not know: %q", rep.Error)
	}
	if rep := a.doWho(&AgentRequest{Secret: []byte("not a token")}); !strings.Contains(rep.Error, "not a DigitalOcean API token") {
		t.Errorf("what is no token: %q", rep.Error)
	}
	if _, err := os.Stat(a.c.keyPath("fleet", "sealed")); err == nil {
		t.Fatal("asking whose it is stored it")
	}
}

func TestATokenIsStoredEncryptedAndOnlyForTheTeamItsKeyIsDeclaredFor(t *testing.T) {
	a, _, d := doAgent(t)
	d.team = "99999999-0000-0000-0000-000000000000"
	rep := a.cloudAdd(&AgentRequest{Key: "fleet", Secret: []byte(testToken)})
	if !strings.Contains(rep.Error, d.team) || !strings.Contains(rep.Error, testTeam) {
		t.Fatalf("a token for another team: %q", rep.Error)
	}
	if _, err := os.Stat(a.c.keyPath("fleet", "sealed")); err == nil {
		t.Fatal("it was stored all the same")
	}
	d.team = testTeam
	addToken(t, a)
	files, _ := filepath.Glob(filepath.Join(a.c.Home, "keys", "*"))
	for _, f := range files {
		if b, _ := os.ReadFile(f); bytes.Contains(b, []byte(testToken)) || bytes.Contains(b, []byte(testToken[7:])) {
			t.Errorf("%s holds the token in the clear", filepath.Base(f))
		}
	}
	cm := a.c.cloudMeta("fleet")
	if cm == nil || cm.Cloud != wire.CloudDigitalOcean || cm.Account != testTeam || cm.Identity != "ivan@example.com, team Works" || cm.KeyID != doTokenID(testToken) {
		t.Fatalf("this Mac's record: %+v", cm)
	}
}

func TestTheAgentMakesTheCallItselfAndTheProgramNeverGetsTheToken(t *testing.T) {
	a, b, d := doAgent(t)
	addToken(t, a)
	ac := &agentConn{a: a}
	list := &wire.CloudCall{Method: "GET", Path: "/v2/droplets?page=1"}
	if rep := a.cloudCall("fleet", list, ac, false); rep.Answer != nil || !strings.Contains(rep.Error, "is locked") {
		t.Fatalf("a locked key: %+v", rep)
	}
	if rep := a.cloudCreds("fleet", ac, false); rep.Credentials != nil || rep.Error == "" {
		t.Fatalf("AWS credentials from a key for DigitalOcean: %+v", rep)
	}
	if rep := a.cloudToken("fleet", "", ac, false); rep.Token != nil || rep.Error == "" {
		t.Fatalf("an Azure token from a key for DigitalOcean: %+v", rep)
	}
	before := len(d.made())
	a.held["aaaaaaaaaaaa"] = doUnlock("aaaaaaaaaaaa", 10*time.Minute)
	rep := a.cloudCall("fleet", list, ac, false)
	if rep.Error != "" || rep.Answer == nil || rep.Answer.Status != 200 || !strings.Contains(string(rep.Answer.Body), `"droplets"`) ||
		!strings.HasPrefix(rep.Answer.ContentType, "application/json") || rep.Answer.Headers["Ratelimit-Remaining"] != "4999" {
		t.Fatalf("the answer: %+v %s", rep.Answer, rep.Error)
	}
	if out, _ := json.Marshal(rep); bytes.Contains(out, []byte(testToken)) || bytes.Contains(out, []byte(testToken[7:])) {
		t.Fatal("the token was handed out")
	}
	made := d.made()[before:]
	if len(made) != 1 || made[0] != "GET /v2/droplets?page=1" {
		t.Fatalf("DigitalOcean was called %v", made)
	}
	// What a program sends goes as it is, and DigitalOcean's own status comes back as it is.
	post := a.cloudCall("fleet", &wire.CloudCall{Method: "POST", Path: "/v2/droplets", ContentType: "application/json", Body: []byte(`{"name":"web"}`)}, ac, false)
	if post.Answer == nil || post.Answer.Status != 202 || !strings.Contains(string(post.Answer.Body), `"made_from":{"name":"web"}`) {
		t.Fatalf("a call with a body: %+v %s", post.Answer, post.Error)
	}
	if missing := a.cloudCall("fleet", &wire.CloudCall{Method: "GET", Path: "/v2/nothing"}, ac, false); missing.Answer == nil || missing.Answer.Status != 404 {
		t.Fatalf("a refusal from DigitalOcean is an answer too: %+v %s", missing.Answer, missing.Error)
	}
	// A redirect is handed back, not followed: the token goes to no other address.
	if moved := a.cloudCall("fleet", &wire.CloudCall{Method: "GET", Path: "/v2/elsewhere"}, ac, false); moved.Answer == nil || moved.Answer.Status != 302 {
		t.Fatalf("a redirect: %+v %s", moved.Answer, moved.Error)
	}
	if rep := a.cloudCall("fleet", &wire.CloudCall{Method: "GET", Path: "/v1/other"}, ac, false); rep.Answer != nil || rep.Error == "" {
		t.Fatalf("a path that is not the API's: %+v", rep)
	}
	// The broker is told once that the key is in use, not at every call.
	var told wire.KeySigned
	if err := json.Unmarshal(b.waitFor(t, "POST /v1/keys/fleet/signed"), &told); err != nil || told.Grant != "aaaaaaaaaaaa" || told.Host != wire.DigitalOceanServer(testTeam) || told.User != wire.DigitalOceanUser {
		t.Errorf("the broker was told %+v %v", told, err)
	}
	a.mu.Lock()
	h := a.held["aaaaaaaaaaaa"]
	first := h.toldAt
	held := h.apiToken != nil
	a.forgetLocked(h, "the test locks it")
	a.mu.Unlock()
	if first == 0 || !held {
		t.Error("the unlock did not note when the broker was told, or did not keep the token for its calls")
	}
	if h.apiToken != nil {
		t.Error("the token outlived the unlock in the agent")
	}
	// Locked: no further call is made.
	n := len(d.made())
	if rep := a.cloudCall("fleet", list, ac, false); rep.Answer != nil || !strings.Contains(rep.Error, "is locked") {
		t.Fatalf("after the lock: %+v", rep)
	}
	if len(d.made()) != n {
		t.Error("DigitalOcean was called after the lock")
	}
}

func TestACallNeedsAnApprovalThatNamesTheTeam(t *testing.T) {
	a, _, d := doAgent(t)
	addToken(t, a)
	ac := &agentConn{a: a}
	n := len(d.made())
	call := &wire.CloudCall{Method: "GET", Path: "/v2/droplets"}
	a.held["aaaaaaaaaaaa"] = azureUnlock("aaaaaaaaaaaa", time.Hour)
	if rep := a.cloudCall("fleet", call, ac, false); rep.Answer != nil || !strings.Contains(rep.Error, "not for a DigitalOcean team") {
		t.Fatalf("under an approval for Azure: %+v", rep)
	}
	h := doUnlock("aaaaaaaaaaaa", time.Hour)
	h.servers = []string{wire.DigitalOceanServer("99999999-0000-0000-0000-000000000000")}
	a.held["aaaaaaaaaaaa"] = h
	if rep := a.cloudCall("fleet", call, ac, false); rep.Answer != nil || !strings.Contains(rep.Error, "does not name DigitalOcean team "+testTeam) {
		t.Fatalf("under an approval for another team: %+v", rep)
	}
	if len(d.made()) != n {
		t.Error("DigitalOcean was called without an approval for the team")
	}
}

func TestAProgramOutsideTheUnlocksProgramMakesNoCall(t *testing.T) {
	fakeProcs(t, append(t3, proc{pid: 990, ppid: 800, uid: me, start: 99}, proc{pid: 995, ppid: 1, uid: me, start: 98})...)
	a, _, _ := doAgent(t)
	addToken(t, a)
	h := doUnlock("aaaaaaaaaaaa", time.Hour)
	h.who = &anchor{pid: 700, start: 7, scope: ScopeSession, label: "claude (process 700)"}
	a.held[h.grant] = h
	call := &wire.CloudCall{Method: "GET", Path: "/v2/droplets"}
	if rep := a.cloudCall("fleet", call, &agentConn{a: a, peer: 995, peerStart: 98}, false); rep.Answer != nil || !strings.Contains(rep.Error, "only for another program") {
		t.Fatalf("a program outside the session: %+v", rep)
	}
	if rep := a.cloudCall("fleet", call, &agentConn{a: a, peer: 990, peerStart: 99}, false); rep.Error != "" || rep.Answer == nil {
		t.Fatalf("a program inside the session: %+v", rep)
	}
}

// E-C: a lock ends the use at once, also of a call that is on its way.
func TestALockCutsOffACallThatIsOnItsWay(t *testing.T) {
	a, _, d := doAgent(t)
	d.arrived, d.release = make(chan struct{}, 2), make(chan struct{})
	defer close(d.release)
	addToken(t, a)
	a.held["aaaaaaaaaaaa"] = doUnlock("aaaaaaaaaaaa", 10*time.Minute)
	done := make(chan AgentReply, 1)
	go func() {
		done <- a.cloudCall("fleet", &wire.CloudCall{Method: "GET", Path: "/v2/slow"}, &agentConn{a: a}, false)
	}()
	select {
	case <-d.arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the call did not reach DigitalOcean")
	}
	a.mu.Lock()
	a.forgetLocked(a.held["aaaaaaaaaaaa"], "locked on this machine")
	a.mu.Unlock()
	select {
	case rep := <-done:
		if rep.Answer != nil || !strings.Contains(rep.Error, "was locked while DigitalOcean was being called") {
			t.Fatalf("after the lock: %+v", rep)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the call went on after the lock")
	}
	// The next unlock starts afresh.
	a.held["bbbbbbbbbbbb"] = doUnlock("bbbbbbbbbbbb", 10*time.Minute)
	if rep := a.cloudCall("fleet", &wire.CloudCall{Method: "GET", Path: "/v2/droplets"}, &agentConn{a: a}, false); rep.Error != "" || rep.Answer == nil {
		t.Fatalf("under the next unlock: %+v", rep)
	}
}
