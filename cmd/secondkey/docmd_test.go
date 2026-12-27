package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

const doTeamID = "22222222-3333-4444-5555-666666666666"

// doServed answers on a socket as a local agent with a key for DigitalOcean would: it "makes"
// each call it is asked for, and says what it was asked.
type doServed struct {
	agent.Agent
	mu     sync.Mutex
	calls  []wire.CloudCall
	refuse string
}

func (s *doServed) SignWithFlags(ssh.PublicKey, []byte, agent.SignatureFlags) (*ssh.Signature, error) {
	return nil, errors.New("no")
}

func (s *doServed) Extension(_ string, b []byte) ([]byte, error) {
	var in client.AgentRequest
	_ = json.Unmarshal(b, &in)
	s.mu.Lock()
	defer s.mu.Unlock()
	rep := client.AgentReply{Error: "unknown operation"}
	switch in.Op {
	case "status":
		rep = client.AgentReply{Keys: []client.AgentKey{{Status: "ready", Cloud: &client.AgentCloud{Cloud: wire.CloudDigitalOcean, Account: doTeamID, Stored: true},
			KeyMeta: client.KeyMeta{Name: "ocean", Users: []string{wire.DigitalOceanUser}, Hosts: []wire.HostAddr{{Name: wire.DigitalOceanServer(doTeamID), Address: wire.DigitalOceanAddress, Port: 443}}}}}}
	case "cloud.call":
		s.calls = append(s.calls, *in.Call)
		rep = client.AgentReply{Answer: &wire.CloudAnswer{Status: 200, ContentType: "application/json", Headers: map[string]string{"Ratelimit-Remaining": "4999"},
			Body: []byte(`{"asked":"` + in.Call.Method + " " + in.Call.Path + `","for":"` + in.Key + `"}`)}}
		if in.Call.Path == "/v2/nothing" {
			rep.Answer.Status = 404
		}
		if s.refuse != "" {
			rep = client.AgentReply{Error: s.refuse}
		}
	}
	return json.Marshal(&rep)
}

// doPerson is a person with a key for DigitalOcean, and a program called doctl that writes down
// what it was given and calls the API where it was told to, as doctl does.
func doPerson(t *testing.T) (*client.Front, *doServed, func() string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "sk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	s := &doServed{}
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
	doctl := `#!/bin/sh
echo "doctl $* proxy=$NO_PROXY context=$DIGITALOCEAN_CONTEXT" >>'` + dir + `/log'
/usr/bin/curl -s -H "Authorization: Bearer $DIGITALOCEAN_ACCESS_TOKEN" "$DIGITALOCEAN_API_URL/v2/droplets?page=1" >>'` + dir + `/log'
echo >>'` + dir + `/log'
[ "$DIGITALOCEAN_ACCESS_TOKEN" = "$DIGITALOCEAN_TOKEN" ] || echo "the two token variables differ" >>'` + dir + `/log'
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "doctl"), []byte(doctl), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	t.Setenv("SECONDKEY_DIGITALOCEAN_KEY", "")
	t.Setenv("DIGITALOCEAN_ACCESS_TOKEN", "the-persons-own-token-from-before")
	t.Setenv("DIGITALOCEAN_CONTEXT", "work")
	t.Setenv("NO_PROXY", "corp.example")
	log := func() string {
		b, _ := os.ReadFile(filepath.Join(dir, "log"))
		return string(b)
	}
	return &client.Front{Home: filepath.Join(dir, "home"), Sock: sock}, s, log
}

func TestDoctlCallsThisMacAndTheLocalAgentMakesTheCall(t *testing.T) {
	f, s, log := doPerson(t)
	if err := doRun(f, "", []string{"doctl", "compute", "droplet", "list"}); err != nil {
		t.Fatal(err)
	}
	got := log()
	lines := strings.Split(strings.TrimSpace(got), "\n")
	if len(lines) != 2 || lines[0] != "doctl compute droplet list proxy=corp.example,127.0.0.1,localhost context=" {
		t.Fatalf("doctl was run as:\n%s", got)
	}
	if lines[1] != `{"asked":"GET /v2/droplets?page=1","for":"ocean"}` {
		t.Fatalf("doctl was answered %q", lines[1])
	}
	if strings.Contains(got, "the-persons-own-token-from-before") {
		t.Error("the token the person had in the environment reached the command")
	}
	if len(s.calls) != 1 || s.calls[0].Method != "GET" || s.calls[0].Path != "/v2/droplets?page=1" {
		t.Fatalf("the local agent was asked %+v", s.calls)
	}
}

func TestTheAddressOnThisMacPassesOnOnlyCallsWithTheSecretOfThisRun(t *testing.T) {
	f, s, _ := doPerson(t)
	srv := httptest.NewServer(doEndpoint(f, "ocean", "dop_v1_the-secret-of-this-run"))
	defer srv.Close()
	do := func(method, path, auth, body string) (int, string, http.Header) {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), resp.Header
	}
	for _, auth := range []string{"", "Bearer another-secret", "dop_v1_the-secret-of-this-run", "Bearer dop_v1_the-secret-of-this-ru"} {
		if code, body, _ := do("GET", "/v2/droplets", auth, ""); code != 401 || strings.Contains(body, "asked") {
			t.Errorf("with %q: %d %s", auth, code, body)
		}
	}
	if len(s.calls) != 0 {
		t.Fatalf("the local agent was asked %d times for callers without the secret", len(s.calls))
	}
	const auth = "Bearer dop_v1_the-secret-of-this-run"
	code, body, h := do("POST", "/v2/droplets?x=1", auth, `{"name":"web"}`)
	if code != 200 || body != `{"asked":"POST /v2/droplets?x=1","for":"ocean"}` || h.Get("Ratelimit-Remaining") != "4999" || h.Get("Content-Type") != "application/json" {
		t.Fatalf("the command itself: %d %s %v", code, body, h)
	}
	if len(s.calls) != 1 || string(s.calls[0].Body) != `{"name":"web"}` || s.calls[0].ContentType != "application/json" {
		t.Fatalf("what the local agent was given: %+v", s.calls)
	}
	// DigitalOcean's own refusal comes through as it is.
	if code, _, _ := do("GET", "/v2/nothing", auth, ""); code != 404 {
		t.Errorf("a refusal from DigitalOcean: %d", code)
	}
	// What the local agent says, a locked key say, reaches the person in the shape of the API's
	// own errors, which doctl prints.
	s.mu.Lock()
	s.refuse = "key ocean is locked. Unlock it first: secondkey unlock ocean"
	s.mu.Unlock()
	code, body, _ = do("GET", "/v2/droplets", auth, "")
	var said struct {
		Message string `json:"message"`
	}
	if code != 502 || json.Unmarshal([]byte(body), &said) != nil || said.Message != "SecondKey: key ocean is locked. Unlock it first: secondkey unlock ocean" {
		t.Fatalf("a locked key: %d %s", code, body)
	}
}

func TestWithNoKeyForDigitalOceanThePersonIsToldHowToMakeOne(t *testing.T) {
	f, _, _ := azurePerson(t, "work") // a Mac with a key for Azure and none for DigitalOcean
	if err := doRun(f, "", []string{"doctl", "account", "get"}); err == nil || !strings.Contains(err.Error(), "secondkey digitalocean add") {
		t.Fatalf("no key for DigitalOcean: %v", err)
	}
}
