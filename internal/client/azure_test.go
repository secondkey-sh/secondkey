package client

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

const (
	testTenant = "11111111-2222-3333-4444-555555555555"
	testPerson = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
)

// fakeEntra stands in for Microsoft's sign-in service: it takes a code for the challenge it
// was shown, and a sign-in for a token and a newer sign-in.
type fakeEntra struct {
	mu        sync.Mutex
	tenant    string // what it says the sign-in is in
	person    string
	challenge string // of the link the test "opened"
	turn      int    // how many sign-ins it has given out
	asked     []url.Values
	refuse    string // an error to answer a refresh with
}

func (e *fakeEntra) idToken() string {
	b, _ := json.Marshal(map[string]string{"tid": e.tenant, "oid": e.person, "preferred_username": "ivan@example.com"})
	return "e30." + base64.RawURLEncoding.EncodeToString(b) + ".sig"
}

func (e *fakeEntra) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = r.ParseForm()
	e.asked = append(e.asked, r.PostForm)
	w.Header().Set("Content-Type", "application/json")
	no := func(code, why string) {
		w.WriteHeader(400)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": why + "\r\nTrace ID: 1"})
	}
	if !strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") || r.PostForm.Get("client_id") != azureClient {
		no("invalid_request", "not the token address")
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if r.PostForm.Get("code") != "the-code-from-the-browser" || base64.RawURLEncoding.EncodeToString(sum[:]) != e.challenge {
			no("invalid_grant", "AADSTS70008: the code is wrong or was used")
			return
		}
	case "refresh_token":
		if e.refuse != "" {
			no(e.refuse, "AADSTS700082: The refresh token has expired due to inactivity.")
			return
		}
		if r.PostForm.Get("refresh_token") != fmt.Sprintf("sign-in-%d", e.turn) {
			no("invalid_grant", "AADSTS70000: not the newest sign-in")
			return
		}
	default:
		no("unsupported_grant_type", "")
		return
	}
	e.turn++
	resource := strings.TrimSuffix(strings.Fields(r.PostForm.Get("scope"))[0], "/.default")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": fmt.Sprintf("token-%d-for-%s", e.turn, resource), "expires_in": 3600,
		"refresh_token": fmt.Sprintf("sign-in-%d", e.turn), "id_token": e.idToken(),
	})
}

func (e *fakeEntra) refreshes() []url.Values {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []url.Values
	for _, f := range e.asked {
		if f.Get("grant_type") == "refresh_token" {
			out = append(out, f)
		}
	}
	return out
}

// azureAgent is cloudAgent with its key declared for an Azure tenant, and Microsoft stood in for.
func azureAgent(t *testing.T) (*KeyAgent, *fakeBroker, *fakeEntra) {
	t.Helper()
	a, b, _ := cloudAgent(t)
	e := &fakeEntra{tenant: testTenant, person: testPerson}
	srv := httptest.NewServer(e)
	t.Cleanup(srv.Close)
	t.Setenv(azureTestEnv, srv.URL)
	b.mu.Lock()
	b.keys = wire.KeyList{Keys: []wire.KeyView{{Name: "fleet", Agent: "mac", Users: []string{wire.AzureUser},
		Hosts: []wire.HostAddr{{Name: wire.AzureServer(testTenant), Address: wire.AzureAddress, Port: wire.AzurePort}}}}}
	b.mu.Unlock()
	return a, b, e
}

// signIn does what a person and their browser do: opens the link, signs in, and comes back
// with a code.
func signIn(t *testing.T, a *KeyAgent, e *fakeEntra) (state string, who *AgentCloud) {
	t.Helper()
	started := a.azureSignInStart(&AgentRequest{Port: 51234})
	if started.Error != "" {
		t.Fatal(started.Error)
	}
	u, err := url.Parse(started.URL)
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.challenge = u.Query().Get("code_challenge")
	e.mu.Unlock()
	done := a.azureSignInCode(&AgentRequest{State: started.State, Code: "the-code-from-the-browser"})
	if done.Error != "" {
		t.Fatal(done.Error)
	}
	return started.State, done.Cloud
}

func addSignIn(t *testing.T, a *KeyAgent, e *fakeEntra) {
	t.Helper()
	state, _ := signIn(t, a, e)
	if rep := a.cloudAdd(&AgentRequest{Key: "fleet", State: state}); rep.Error != "" {
		t.Fatal(rep.Error)
	}
}

// azureUnlock is an unlock as accept makes it from an approval for the Azure tenant.
func azureUnlock(grant string, d time.Duration) *heldKey {
	return &heldKey{name: "fleet", grant: grant, secret: []byte("password"), until: contNow() + d,
		users: &wire.KeyUsers{All: []string{wire.AzureUser}}, servers: []string{wire.AzureServer(testTenant)}, cloud: wire.CloudAzure}
}

func TestWhatMarksAKeyForAzure(t *testing.T) {
	az := "azure-" + testTenant
	for _, c := range []struct {
		users, servers []string
		want           string
	}{
		{[]string{"azure"}, []string{az}, wire.CloudAzure},
		{[]string{"azure"}, []string{"web1"}, ""}, // a server with a user called azure
		{[]string{"azure"}, []string{az, "web1"}, ""},
		{[]string{"azure"}, []string{az, "aws-111122223333"}, ""}, // one cloud to a key
		{[]string{"aws"}, []string{az}, ""},
		{[]string{"azure", "root"}, []string{az}, ""},
		{[]string{"azure"}, []string{"azure-1234"}, ""},
		{[]string{"azure"}, []string{"azure-" + strings.ToUpper(testPerson)}, ""},
		{[]string{"azure"}, nil, ""},
	} {
		if got := wire.CloudOf(c.users, c.servers); got != c.want {
			t.Errorf("users %v, servers %v: %q, want %q", c.users, c.servers, got, c.want)
		}
	}
	if wire.CloudAccount(az) != testTenant || wire.CloudAccount("aws-111122223333") != "111122223333" || wire.CloudAccount("web1") != "" {
		t.Error("the account a server's name stands for")
	}
}

func TestOnlyAnAddressOnThisMachineStandsInForMicrosoft(t *testing.T) {
	t.Setenv(azureTestEnv, "https://login.example.com")
	if _, err := azureLogin(); err == nil {
		t.Fatal("another machine was taken for Microsoft")
	}
	t.Setenv(azureTestEnv, "")
	if base, err := azureLogin(); err != nil || base != "https://login.microsoftonline.com" {
		t.Fatalf("Microsoft's own address: %q %v", base, err)
	}
}

func TestATokenIsAskedOnlyForWhatLooksLikeAResource(t *testing.T) {
	for _, ok := range []string{AzureDefaultResource, "https://graph.microsoft.com/", "https://vault.azure.net", "https://storage.azure.com",
		"499b84ac-1321-427f-aa17-267ca6975798", "api://my-app/thing"} {
		if !ValidAzureResource(ok) {
			t.Errorf("%q was refused", ok)
		}
	}
	for _, bad := range []string{"", "http://graph.microsoft.com/", "https://graph.microsoft.com/ offline_access", "https://x/?a=b", "https://x/a&scope=y",
		"graph", "https://" + strings.Repeat("a", 400) + ".com"} {
		if ValidAzureResource(bad) {
			t.Errorf("%q was taken", bad)
		}
	}
}

func TestSigningInLeavesTheSignInInTheAgentAndSaysWhoseItIs(t *testing.T) {
	a, _, e := azureAgent(t)
	if rep := a.azureSignInStart(&AgentRequest{Port: 80}); rep.Error == "" {
		t.Error("a port no program of a person's listens on was taken")
	}
	if rep := a.azureSignInStart(&AgentRequest{Port: 51234, Tenant: "not a tenant"}); rep.Error == "" {
		t.Error("a tenant with a space in it was taken")
	}
	started := a.azureSignInStart(&AgentRequest{Port: 51234, Tenant: "Contoso.onmicrosoft.com"})
	if started.Error != "" {
		t.Fatal(started.Error)
	}
	u, _ := url.Parse(started.URL)
	q := u.Query()
	if !strings.HasSuffix(u.Path, "/contoso.onmicrosoft.com/oauth2/v2.0/authorize") || q.Get("client_id") != azureClient ||
		q.Get("redirect_uri") != "http://localhost:51234" || q.Get("state") != started.State ||
		q.Get("code_challenge_method") != "S256" || !strings.Contains(q.Get("scope"), "offline_access") {
		t.Fatalf("the link: %s", started.URL)
	}
	azurePendingMu.Lock()
	verifier := azurePending[started.State].verifier
	azurePendingMu.Unlock()
	if verifier == "" || strings.Contains(started.URL, verifier) {
		t.Fatal("the agent's secret is in the link")
	}
	// A code for a sign-in this Mac did not start, and a code Microsoft does not take.
	if rep := a.azureSignInCode(&AgentRequest{State: "nobody-started-this-sign-in", Code: "the-code-from-the-browser"}); rep.Error == "" {
		t.Error("a sign-in nobody started was finished")
	}
	e.challenge = q.Get("code_challenge")
	if rep := a.azureSignInCode(&AgentRequest{State: started.State, Code: "another-code-entirely"}); !strings.Contains(rep.Error, "Microsoft says: AADSTS70008") {
		t.Errorf("a wrong code: %q", rep.Error)
	}
	if rep := a.azureSignInCode(&AgentRequest{State: started.State, Code: "the-code-from-the-browser"}); rep.Error == "" {
		t.Error("a sign-in went on after Microsoft refused its code")
	}
	state, who := signIn(t, a, e)
	if who == nil || who.Cloud != wire.CloudAzure || who.Account != testTenant || who.Identity != "ivan@example.com" || who.Subject != testPerson {
		t.Fatalf("whose it is: %+v", who)
	}
	if b, _ := json.Marshal(a.azureSignInCode(&AgentRequest{State: state, Code: "the-code-from-the-browser"})); bytes.Contains(b, []byte("sign-in-")) || bytes.Contains(b, []byte("token-")) {
		t.Fatalf("the sign-in left the agent: %s", b)
	}
}

func TestASignInIsStoredEncryptedAndOnlyForTheTenantItsKeyIsDeclaredFor(t *testing.T) {
	a, _, e := azureAgent(t)
	if rep := a.cloudAdd(&AgentRequest{Key: "fleet"}); !strings.Contains(rep.Error, "secondkey azure signin fleet") {
		t.Fatalf("no sign-in given: %q", rep.Error)
	}
	other := "99999999-0000-0000-0000-000000000000"
	e.tenant = other
	state, _ := signIn(t, a, e)
	rep := a.cloudAdd(&AgentRequest{Key: "fleet", State: state})
	if !strings.Contains(rep.Error, other) || !strings.Contains(rep.Error, testTenant) {
		t.Fatalf("a sign-in in another tenant: %q", rep.Error)
	}
	if _, err := os.Stat(a.c.keyPath("fleet", "sealed")); err == nil {
		t.Fatal("it was stored all the same")
	}
	e.tenant = testTenant
	state, _ = signIn(t, a, e)
	if rep := a.cloudAdd(&AgentRequest{Key: "fleet", State: state}); rep.Error != "" {
		t.Fatal(rep.Error)
	}
	files, _ := filepath.Glob(filepath.Join(a.c.Home, "keys", "*"))
	for _, f := range files {
		if b, _ := os.ReadFile(f); bytes.Contains(b, []byte("sign-in-")) {
			t.Errorf("%s holds the sign-in in the clear", filepath.Base(f))
		}
	}
	cm := a.c.cloudMeta("fleet")
	if cm == nil || cm.Cloud != wire.CloudAzure || cm.Account != testTenant || cm.Identity != "ivan@example.com" || cm.Subject != testPerson {
		t.Fatalf("this Mac's record: %+v", cm)
	}
	azurePendingMu.Lock()
	left := azurePending[state]
	azurePendingMu.Unlock()
	if left != nil {
		t.Error("the sign-in is still in memory after it was stored")
	}
	if st := a.c.agentCloud(a.localKey("fleet")); st == nil || !st.Stored || st.Account != testTenant || st.Identity != "ivan@example.com" {
		t.Errorf("what the app is told: %+v", st)
	}
}

func TestTokensComeOnlyWhileUnlockedAndTheNewerSignInIsKept(t *testing.T) {
	a, b, e := azureAgent(t)
	addSignIn(t, a, e)
	ac := &agentConn{a: a}
	if rep := a.cloudToken("fleet", "", ac, false); !strings.Contains(rep.Error, "is locked") {
		t.Fatalf("a locked key: %+v", rep)
	}
	if rep := a.cloudCreds("fleet", ac, false); rep.Credentials != nil || rep.Error == "" {
		t.Fatalf("AWS credentials from a key for Azure: %+v", rep)
	}
	a.held["aaaaaaaaaaaa"] = azureUnlock("aaaaaaaaaaaa", 10*time.Minute)
	if rep := a.cloudToken("fleet", "https://x/?steal=1", ac, false); rep.Token != nil || rep.Error == "" {
		t.Fatalf("a resource that is none: %+v", rep)
	}
	sealedBefore, _ := os.ReadFile(a.c.keyPath("fleet", "sealed"))
	rep := a.cloudToken("fleet", "", ac, false)
	if rep.Error != "" {
		t.Fatal(rep.Error)
	}
	tok := rep.Token
	if tok == nil || tok.AccessToken != "token-2-for-"+AzureDefaultResource || tok.Resource != AzureDefaultResource ||
		tok.ExpiresOn < time.Now().Add(50*time.Minute).Unix() {
		t.Fatalf("handed out: %+v", tok)
	}
	if out, _ := json.Marshal(rep); bytes.Contains(out, []byte("sign-in-")) {
		t.Fatal("the sign-in was handed out")
	}
	asked := e.refreshes()
	if len(asked) != 1 || asked[0].Get("refresh_token") != "sign-in-1" || !strings.HasPrefix(asked[0].Get("scope"), AzureDefaultResource+"/.default ") {
		t.Fatalf("Microsoft was asked %v", asked)
	}
	var told wire.KeySigned
	if err := json.Unmarshal(b.waitFor(t, "POST /v1/keys/fleet/signed"), &told); err != nil || told.Grant != "aaaaaaaaaaaa" || told.Host != wire.AzureServer(testTenant) || told.User != wire.AzureUser {
		t.Errorf("the broker was told %+v %v", told, err)
	}
	// Microsoft gave a newer sign-in with the token, and that one is kept now.
	if sealedAfter, _ := os.ReadFile(a.c.keyPath("fleet", "sealed")); bytes.Equal(sealedBefore, sealedAfter) {
		t.Error("the newer sign-in was not kept")
	}
	// The same resource again: the same token, and Microsoft is not asked.
	if again := a.cloudToken("fleet", AzureDefaultResource, ac, false); again.Token == nil || *again.Token != *tok {
		t.Errorf("asked again: %+v", again)
	}
	// Another resource: another token, from the newer sign-in.
	graph := a.cloudToken("fleet", "https://graph.microsoft.com/", ac, false)
	if graph.Token == nil || graph.Token.AccessToken != "token-3-for-https://graph.microsoft.com/" {
		t.Fatalf("a token for another resource: %+v", graph)
	}
	if asked := e.refreshes(); len(asked) != 2 || asked[1].Get("refresh_token") != "sign-in-2" {
		t.Errorf("Microsoft was asked %d times, last with %q", len(asked), asked[len(asked)-1].Get("refresh_token"))
	}
	// Locked: what was made for the unlock is forgotten with it.
	a.mu.Lock()
	h := a.held["aaaaaaaaaaaa"]
	a.forgetLocked(h, "the test locks it")
	a.mu.Unlock()
	if h.tokens != nil {
		t.Error("the tokens outlived the unlock in the agent")
	}
	if rep := a.cloudToken("fleet", "", ac, false); rep.Token != nil || !strings.Contains(rep.Error, "is locked") {
		t.Fatalf("after the lock: %+v", rep)
	}
}

func TestATokenNeedsAnApprovalThatNamesTheTenant(t *testing.T) {
	a, _, e := azureAgent(t)
	addSignIn(t, a, e)
	ac := &agentConn{a: a}
	// An approval shown as a login to servers, and one for an AWS account.
	a.held["aaaaaaaaaaaa"] = &heldKey{name: "fleet", grant: "aaaaaaaaaaaa", secret: []byte("password"), until: contNow() + time.Hour,
		users: &wire.KeyUsers{All: []string{"root"}}, servers: []string{"web1"}}
	if rep := a.cloudToken("fleet", "", ac, false); rep.Token != nil || !strings.Contains(rep.Error, "not for an Azure tenant") {
		t.Fatalf("under an approval for servers: %+v", rep)
	}
	a.held["aaaaaaaaaaaa"] = awsUnlock("aaaaaaaaaaaa", time.Hour)
	if rep := a.cloudToken("fleet", "", ac, false); rep.Token != nil || !strings.Contains(rep.Error, "not for an Azure tenant") {
		t.Fatalf("under an approval for AWS: %+v", rep)
	}
	// One for another tenant.
	h := azureUnlock("aaaaaaaaaaaa", time.Hour)
	h.servers = []string{wire.AzureServer("99999999-0000-0000-0000-000000000000")}
	a.held["aaaaaaaaaaaa"] = h
	if rep := a.cloudToken("fleet", "", ac, false); rep.Token != nil || !strings.Contains(rep.Error, "does not name Azure tenant "+testTenant) {
		t.Fatalf("under an approval for another tenant: %+v", rep)
	}
	if n := len(e.refreshes()); n != 0 {
		t.Errorf("Microsoft was asked %d times", n)
	}
}

func TestAnAnswerForAnotherPersonIsHandedToNobody(t *testing.T) {
	a, _, e := azureAgent(t)
	addSignIn(t, a, e)
	a.held["aaaaaaaaaaaa"] = azureUnlock("aaaaaaaaaaaa", time.Hour)
	e.mu.Lock()
	e.person = "ffffffff-0000-0000-0000-000000000000"
	e.mu.Unlock()
	rep := a.cloudToken("fleet", "", &agentConn{a: a}, false)
	if rep.Token != nil || !strings.Contains(rep.Error, "another person or tenant") {
		t.Fatalf("an answer for another person: %+v", rep)
	}
}

func TestWhenMicrosoftNoLongerTakesTheSignInThePersonIsToldToSignInAgain(t *testing.T) {
	a, _, e := azureAgent(t)
	addSignIn(t, a, e)
	a.held["aaaaaaaaaaaa"] = azureUnlock("aaaaaaaaaaaa", time.Hour)
	e.mu.Lock()
	e.refuse = "invalid_grant"
	e.mu.Unlock()
	rep := a.cloudToken("fleet", "", &agentConn{a: a}, false)
	if rep.Token != nil || !strings.Contains(rep.Error, "secondkey azure signin fleet") || !strings.Contains(rep.Error, "Microsoft says: AADSTS700082") || strings.Contains(rep.Error, "Trace ID") {
		t.Fatalf("a sign-in that ended: %+v", rep)
	}
}

func TestAProgramOutsideTheUnlocksProgramGetsNoToken(t *testing.T) {
	fakeProcs(t, append(t3, proc{pid: 990, ppid: 800, uid: me, start: 99}, proc{pid: 995, ppid: 1, uid: me, start: 98})...)
	a, _, e := azureAgent(t)
	addSignIn(t, a, e)
	h := azureUnlock("aaaaaaaaaaaa", time.Hour)
	h.who = &anchor{pid: 700, start: 7, scope: ScopeSession, label: "claude (process 700)"}
	a.held[h.grant] = h
	if rep := a.cloudToken("fleet", "", &agentConn{a: a, peer: 995, peerStart: 98}, false); rep.Token != nil || !strings.Contains(rep.Error, "only for another program") {
		t.Fatalf("a program outside the session: %+v", rep)
	}
	if rep := a.cloudToken("fleet", "", &agentConn{a: a, peer: 990, peerStart: 99}, false); rep.Error != "" || rep.Token == nil {
		t.Fatalf("a program inside the session: %+v", rep)
	}
}
