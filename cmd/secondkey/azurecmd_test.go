package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

const azTenant = "11111111-2222-3333-4444-555555555555"

// azureServed answers on a socket as a local agent with keys for Azure would.
type azureServed struct {
	agent.Agent
	mu     sync.Mutex
	keys   []string
	got    []client.AgentRequest
	refuse string
}

func (s *azureServed) SignWithFlags(ssh.PublicKey, []byte, agent.SignatureFlags) (*ssh.Signature, error) {
	return nil, errors.New("no")
}

func (s *azureServed) Extension(_ string, b []byte) ([]byte, error) {
	var in client.AgentRequest
	_ = json.Unmarshal(b, &in)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, in)
	rep := client.AgentReply{Error: "unknown operation"}
	switch in.Op {
	case "status":
		rep = client.AgentReply{}
		for _, name := range s.keys {
			rep.Keys = append(rep.Keys, client.AgentKey{Status: "ready", Cloud: &client.AgentCloud{Cloud: wire.CloudAzure, Account: azTenant, Stored: true},
				KeyMeta: client.KeyMeta{Name: name, Users: []string{wire.AzureUser}, Hosts: []wire.HostAddr{{Name: wire.AzureServer(azTenant), Address: wire.AzureAddress, Port: 443}}}})
		}
	case "cloud.token":
		rep = client.AgentReply{Token: &wire.CloudToken{AccessToken: "a-token-for-" + in.Key, ExpiresOn: 2000000000, Resource: in.Resource}}
		if s.refuse != "" {
			rep = client.AgentReply{Error: s.refuse}
		}
	case "azure.signin":
		rep = client.AgentReply{URL: "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize?redirect_uri=" +
			url.QueryEscape("http://localhost:"+itoa(in.Port)) + "&state=the-state-of-this-sign-in", State: "the-state-of-this-sign-in"}
	case "azure.code":
		rep = client.AgentReply{State: in.State, Cloud: &client.AgentCloud{Cloud: wire.CloudAzure, Account: azTenant, Identity: "ivan@example.com", Subject: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}}
	}
	return json.Marshal(&rep)
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func (s *azureServed) asked(op string) []client.AgentRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []client.AgentRequest
	for _, r := range s.got {
		if r.Op == op {
			out = append(out, r)
		}
	}
	return out
}

// azurePerson is a person with keys for Azure, and a program called az that writes down how it
// was run, asks for a token as az does, and keeps its account in its folder.
func azurePerson(t *testing.T, keys ...string) (*client.Front, *azureServed, func() string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "sk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	s := &azureServed{keys: keys}
	sock := filepath.Join(dir, "a.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _ = agent.ServeAgent(s, c) }()
		}
	}()
	az := `#!/bin/sh
echo "az $* in $AZURE_CONFIG_DIR" >>'` + dir + `/log'
if [ "$1" = login ]; then
  printf '\357\273\277{"subscriptions":[{"id":"s"}]}' >"$AZURE_CONFIG_DIR/azureProfile.json"
  exit 0
fi
/usr/bin/curl -s -H "X-IDENTITY-HEADER: $IDENTITY_HEADER" "$IDENTITY_ENDPOINT?api-version=2019-08-01&resource=https%3A%2F%2Fmanagement.core.windows.net%2F" >>'` + dir + `/log'
echo >>'` + dir + `/log'
[ "$1" = fail ] && exit 3
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "az"), []byte(az), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	t.Setenv("SECONDKEY_AZURE_KEY", "")
	t.Setenv("AZURE_CONFIG_DIR", "/the/persons/own/folder")
	log := func() string {
		b, _ := os.ReadFile(filepath.Join(dir, "log"))
		return strings.ReplaceAll(string(b), dir+"/", "")
	}
	return &client.Front{Home: filepath.Join(dir, "home"), Sock: sock}, s, log
}

func TestAzRunsInAFolderOfItsOwnAndGetsItsTokensFromTheLocalAgent(t *testing.T) {
	f, s, log := azurePerson(t, "work")
	if err := azureRun(f, "", []string{"az", "group", "list"}); err != nil {
		t.Fatal(err)
	}
	got := log()
	lines := strings.Split(strings.TrimSpace(got), "\n")
	if len(lines) != 3 || lines[0] != "az login --identity --allow-no-subscriptions --output none in home/azure/work" || lines[1] != "az group list in home/azure/work" {
		t.Fatalf("az was run as:\n%s", got)
	}
	var tok map[string]string
	if err := json.Unmarshal([]byte(lines[2]), &tok); err != nil || tok["access_token"] != "a-token-for-work" || tok["expires_on"] != "2000000000" || tok["token_type"] != "Bearer" {
		t.Fatalf("az was answered %q", lines[2])
	}
	if asked := s.asked("cloud.token"); len(asked) != 1 || asked[0].Key != "work" || asked[0].Resource != "https://management.core.windows.net/" {
		t.Fatalf("the local agent was asked %+v", asked)
	}
	// Its account is there now: az is not set up a second time.
	if err := azureRun(f, "work", []string{"az", "account", "show"}); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(log(), "az login"); n != 1 {
		t.Errorf("az was set up %d times", n)
	}
}

func TestACommandThatFailsEndsWithItsOwnExitCode(t *testing.T) {
	f, _, _ := azurePerson(t, "work")
	old := cloudExit
	t.Cleanup(func() { cloudExit = old })
	code := -1
	cloudExit = func(c int) { code = c }
	if err := azureRun(f, "", []string{"az", "fail"}); err != nil || code != 3 {
		t.Fatalf("exit code %d, %v", code, err)
	}
}

func TestWithSeveralKeysForAzureOneIsNamed(t *testing.T) {
	f, _, _ := azurePerson(t, "work", "home")
	if err := azureRun(f, "", []string{"az", "group", "list"}); err == nil || !strings.Contains(err.Error(), "work, home") {
		t.Fatalf("no key named: %v", err)
	}
	if err := azureRun(f, "other", []string{"az", "group", "list"}); err == nil || !strings.Contains(err.Error(), "no key other for Azure") {
		t.Fatalf("a key that is not there: %v", err)
	}
	t.Setenv("SECONDKEY_AZURE_KEY", "home")
	if err := azureRun(f, "", []string{"az", "group", "list"}); err != nil {
		t.Fatal(err)
	}
	none, _, _ := azurePerson(t)
	if err := azureRun(none, "", []string{"az", "group", "list"}); err == nil || !strings.Contains(err.Error(), "secondkey azure add") {
		t.Fatalf("no key for Azure: %v", err)
	}
}

func TestTheEndpointAnswersOnlyWhoHasTheSecretOfThisRun(t *testing.T) {
	f, s, _ := azurePerson(t, "work")
	srv := httptest.NewServer(azureEndpoint(f, "work", "the-secret-of-this-run"))
	defer srv.Close()
	get := func(path, secret string) (int, string) {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		if secret != "" {
			req.Header.Set("X-IDENTITY-HEADER", secret)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	for _, secret := range []string{"", "another-secret", "the-secret-of-this-ru"} {
		if code, body := get("/token?resource=https://graph.microsoft.com/", secret); code != 403 || strings.Contains(body, "a-token") {
			t.Errorf("with the secret %q: %d %s", secret, code, body)
		}
	}
	if code, _ := get("/other", "the-secret-of-this-run"); code != 403 {
		t.Errorf("another path: %d", code)
	}
	if n := len(s.asked("cloud.token")); n != 0 {
		t.Fatalf("the local agent was asked %d times for callers without the secret", n)
	}
	if code, body := get("/token?resource=https://graph.microsoft.com/", "the-secret-of-this-run"); code != 200 || !strings.Contains(body, `"resource":"https://graph.microsoft.com/"`) {
		t.Fatalf("the command itself: %d %s", code, body)
	}
	// What the local agent says, a locked key say, reaches the person through az's own error.
	s.mu.Lock()
	s.refuse = "key work is locked. Unlock it first: secondkey unlock work"
	s.mu.Unlock()
	code, body := get("/token?resource=https://graph.microsoft.com/", "the-secret-of-this-run")
	var said struct {
		Message string `json:"message"`
	}
	if code != 400 || json.Unmarshal([]byte(body), &said) != nil || said.Message != "SecondKey: key work is locked. Unlock it first: secondkey unlock work" {
		t.Fatalf("a locked key: %d %s", code, body)
	}
}

func TestSigningInCarriesOnlyTheCodeFromTheBrowserToTheLocalAgent(t *testing.T) {
	f, s, _ := azurePerson(t, "work")
	oldOpen, oldWait := azureOpen, azureWait
	t.Cleanup(func() { azureOpen, azureWait = oldOpen, oldWait })
	azureWait = 5 * time.Second
	// The browser: Microsoft sends it back to this Mac, once with a state that is not this
	// sign-in's, then with the code.
	azureOpen = func(link string) error {
		u, _ := url.Parse(link)
		back := u.Query().Get("redirect_uri")
		go func() {
			if resp, err := http.Get(back + "/?state=some-other-state&code=a-code-from-somewhere-else"); err == nil {
				if resp.StatusCode != 400 {
					t.Errorf("a state that is not this sign-in's was answered %d", resp.StatusCode)
				}
				resp.Body.Close()
			}
			resp, err := http.Get(back + "/?state=" + u.Query().Get("state") + "&code=the-code-from-microsoft")
			if err != nil {
				t.Error(err)
				return
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if !strings.Contains(string(b), "Signed in") || strings.Contains(string(b), "the-code-from-microsoft") {
				t.Errorf("the page the browser shows: %s", b)
			}
		}()
		return nil
	}
	out, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	defer out.Close()
	state, who, err := azureSignIn(f, "contoso.onmicrosoft.com", out)
	if err != nil {
		t.Fatal(err)
	}
	if state != "the-state-of-this-sign-in" || who.Account != azTenant || who.Identity != "ivan@example.com" {
		t.Fatalf("the sign-in: %q %+v", state, who)
	}
	if started := s.asked("azure.signin"); len(started) != 1 || started[0].Port < 1024 || started[0].Tenant != "contoso.onmicrosoft.com" {
		t.Fatalf("the local agent was asked to start %+v", started)
	}
	if codes := s.asked("azure.code"); len(codes) != 1 || codes[0].Code != "the-code-from-microsoft" || codes[0].State != state {
		t.Fatalf("the local agent was given %+v", codes)
	}
}

func TestNobodySigningInEndsTheWait(t *testing.T) {
	f, s, _ := azurePerson(t, "work")
	oldOpen, oldWait := azureOpen, azureWait
	t.Cleanup(func() { azureOpen, azureWait = oldOpen, oldWait })
	azureOpen, azureWait = func(string) error { return nil }, 50*time.Millisecond
	out, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	defer out.Close()
	if _, _, err := azureSignIn(f, "", out); err == nil || !strings.Contains(err.Error(), "Nothing was stored") {
		t.Fatalf("nobody signed in: %v", err)
	}
	if n := len(s.asked("azure.code")); n != 0 {
		t.Errorf("the local agent was given %d codes", n)
	}
}
