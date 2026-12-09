package signer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/audit"
	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/passkey/softkey"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

var testRP = passkey.RP{ID: "localhost", Origin: "http://localhost:8443"}

type fixture struct {
	t     *testing.T
	core  *Core
	dir   string
	agent ssh.Signer
	other ssh.Signer // the enrolment key of the agent named "other"
	clock time.Time
	key   *softkey.Key // ivan's passkey
	token string       // ivan's view session
}

const testPolicy = `
[broker]
public_url  = "http://localhost:8443"
cert_ttl    = "5m"
pending_ttl = "10m"
read_users  = ["sk-read"]

[[approver]]
name = "ivan"

[[approver]]
name = "maria"

[audit]
local_only = true

[[agent]]
name             = "ops-agent"
pubkey           = "%s"
source_addresses = ["10.0.5.6"]
max_pending      = 2

[[agent]]
name             = "other"
pubkey           = "%s"
source_addresses = ["10.0.5.7/32"]

[[host]]
name = "vm1"
address = "10.1.0.1"
labels = ["guest"]

[[host]]
name = "vm2"
address = "10.1.0.2"
labels = ["guest"]

[[host]]
name = "pve1"
address = "10.1.0.9"
labels = ["crown"]

[[rule]]
agent = "ops-agent"
hosts = "label:guest"
user = "sk-read"
modes = ["auto"]
max_ttl = "1h"

[[rule]]
agent = "ops-agent"
hosts = "label:guest"
user = "root"
modes = ["session", "command"]
max_ttl = "2h"

[[rule]]
agent = "ops-agent"
hosts = "label:crown"
user = "root"
modes = ["command"]
max_ttl = "5m"

[[key]]
name = "fleet"
agent = "ops-agent"
hosts = "label:guest"
users = ["root"]
max_ttl = "2h"

[[key]]
name = "crown"
agent = "ops-agent"
hosts = "pve1"
users = ["root"]
max_ttl = "30m"
`

func newKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

func setup(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	if _, err := Init(dir); err != nil {
		t.Fatal(err)
	}
	agent, agentPub := newKey(t)
	other, otherPub := newKey(t)
	pol := filepath.Join(dir, "policy.toml")
	if err := os.WriteFile(pol, []byte(fmt.Sprintf(testPolicy, agentPub, otherPub)), 0o600); err != nil {
		t.Fatal(err)
	}
	core, _, err := Open(pol, dir)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, core: core, dir: dir, agent: agent, other: other, clock: time.Now()}
	core.now = func() time.Time { return f.clock }
	t.Cleanup(func() { core.Close() })
	f.key = f.enrol("ivan", true)
	f.token = f.signin(f.key)
	return f
}

func (f *fixture) envelope(agent string, key ssh.Signer, method, path string, body any) *wire.Envelope {
	f.t.Helper()
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	nb := make([]byte, 16)
	rand.Read(nb)
	env := &wire.Envelope{Agent: agent, Method: method, Path: path, Body: b, Timestamp: f.clock.Unix(), Nonce: hex.EncodeToString(nb)}
	sig, err := key.Sign(rand.Reader, env.SigningBytes())
	if err != nil {
		f.t.Fatal(err)
	}
	env.Signature = ssh.Marshal(sig)
	return env
}

// call makes a correctly signed call as ops-agent and decodes the reply into out.
func (f *fixture) call(method, path string, body, out any) int {
	f.t.Helper()
	status, resp := f.core.HandleAPI(context.Background(), f.envelope("ops-agent", f.agent, method, path, body))
	b, _ := json.Marshal(resp)
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			f.t.Fatal(err)
		}
	}
	return status
}

func (f *fixture) request(mode, user, command string, hosts ...string) (int, wire.RequestView) {
	f.t.Helper()
	_, pub := newKey(f.t)
	var v wire.RequestView
	status := f.call("POST", "/v1/requests", wire.RequestCreate{Hosts: hosts, User: user, Mode: mode, Command: command, PublicKey: pub}, &v)
	return status, v
}

func parseCert(t *testing.T, line string) *ssh.Certificate {
	t.Helper()
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	cert, ok := pk.(*ssh.Certificate)
	if !ok {
		t.Fatal("not a certificate")
	}
	return cert
}

func TestRejectsForgedReplayedAndStaleCalls(t *testing.T) {
	f := setup(t)
	stranger, _ := newKey(t)

	// A front end that makes up a request cannot sign it as the agent.
	if status, _ := f.core.HandleAPI(context.Background(), f.envelope("ops-agent", stranger, "GET", "/v1/scopes", nil)); status != 401 {
		t.Errorf("forged signature: got %d, want 401", status)
	}
	// Changing any signed field breaks the signature.
	env := f.envelope("ops-agent", f.agent, "GET", "/v1/scopes", nil)
	env.Path = "/v1/grants"
	if status, _ := f.core.HandleAPI(context.Background(), env); status != 401 {
		t.Errorf("altered path: got %d, want 401", status)
	}
	// The same call twice is a replay.
	env = f.envelope("ops-agent", f.agent, "GET", "/v1/scopes", nil)
	if status, _ := f.core.HandleAPI(context.Background(), env); status != 200 {
		t.Fatalf("first call: got %d, want 200", status)
	}
	if status, _ := f.core.HandleAPI(context.Background(), env); status != 401 {
		t.Errorf("replay: got %d, want 401", status)
	}
	// A call more than 60 s old is refused.
	env = f.envelope("ops-agent", f.agent, "GET", "/v1/scopes", nil)
	f.clock = f.clock.Add(61 * time.Second)
	if status, _ := f.core.HandleAPI(context.Background(), env); status != 401 {
		t.Errorf("stale call: got %d, want 401", status)
	}
	if status, _ := f.core.HandleAPI(context.Background(), f.envelope("nobody", f.agent, "GET", "/v1/scopes", nil)); status != 401 {
		t.Errorf("unknown agent: got %d, want 401", status)
	}
}

func TestOutOfPolicyIsRefusedAndLeavesNothingPending(t *testing.T) {
	f := setup(t)
	cases := []struct {
		name, mode, user, command string
		hosts                     []string
	}{
		{"unknown host", "session", "root", "", []string{"nowhere"}},
		{"session on a command-only host", "session", "root", "", []string{"pve1"}},
		{"auto as root", "auto", "root", "", []string{"vm1"}},
		{"auto on a host without an auto rule", "auto", "sk-read", "", []string{"pve1"}},
		{"one uncovered host spoils the request", "session", "root", "", []string{"vm1", "pve1"}},
		{"command mode without a command", "command", "root", "", []string{"vm1"}},
		{"command in session mode", "session", "root", "id", []string{"vm1"}},
	}
	for _, tc := range cases {
		if status, _ := f.request(tc.mode, tc.user, tc.command, tc.hosts...); status != 403 {
			t.Errorf("%s: got %d, want 403", tc.name, status)
		}
	}
	_, pub := newKey(t)
	if status := f.call("POST", "/v1/requests", wire.RequestCreate{Hosts: []string{"vm1"}, User: "root", Mode: "session", Duration: "3h", PublicKey: pub}, nil); status != 403 {
		t.Errorf("duration over max_ttl: got %d, want 403", status)
	}
	if n := len(f.core.Pending()); n != 0 {
		t.Errorf("%d pending requests after refusals, want 0", n)
	}
}

func TestAutoIssuesAReadCertificateWithoutApproval(t *testing.T) {
	f := setup(t)
	status, v := f.request("auto", "sk-read", "", "label:guest")
	if status != 200 || v.Status != StatusApproved || v.Grant == nil {
		t.Fatalf("got %d %s, want 200 approved", status, v.Status)
	}
	cert := parseCert(t, v.Grant.Certificate)
	if got := strings.Join(cert.ValidPrincipals, ","); got != "vm1:sk-read,vm2:sk-read" {
		t.Errorf("principals = %s", got)
	}
	if cert.KeyId != v.ID+"/ops-agent/auto" {
		t.Errorf("key id = %s", cert.KeyId)
	}
	if got := cert.CriticalOptions["source-address"]; got != "10.0.5.6/32" {
		t.Errorf("source-address = %q", got)
	}
	if len(cert.Extensions) != 0 {
		t.Errorf("auto certificate has extensions: %v", cert.Extensions)
	}
	if life := int64(cert.ValidBefore) - f.clock.Unix(); life != 300 {
		t.Errorf("certificate lasts %ds, want cert_ttl (300s)", life)
	}
}

func TestSessionNeedsApprovalAndCannotBeLengthened(t *testing.T) {
	f := setup(t)
	status, v := f.request("session", "root", "", "vm1")
	if status != 202 || v.Status != StatusPending || v.Grant != nil {
		t.Fatalf("got %d %s, want 202 pending and no grant", status, v.Status)
	}
	if status := f.approve(v.ID, "3h"); status != 400 {
		t.Errorf("lengthening the duration: got %d, want 400", status)
	}
	if status := f.approve(v.ID, "30m"); status != 200 {
		t.Fatalf("approve: got %d", status)
	}
	if status := f.approve(v.ID, ""); status != 409 {
		t.Errorf("approving twice: got %d, want 409", status)
	}
	var got wire.RequestView
	f.call("GET", "/v1/requests/"+v.ID, nil, &got)
	if got.Status != StatusApproved || got.Grant == nil {
		t.Fatalf("status = %s", got.Status)
	}
	if left := got.Grant.Ends.Sub(f.clock); left != 30*time.Minute {
		t.Errorf("grant lasts %s, want the shortened 30m", left)
	}
	cert := parseCert(t, got.Grant.Certificate)
	if _, ok := cert.Extensions["permit-pty"]; !ok || len(cert.Extensions) != 1 {
		t.Errorf("session extensions = %v, want only permit-pty", cert.Extensions)
	}
	if cert.KeyId != v.ID+"/ops-agent/ivan" {
		t.Errorf("key id = %s", cert.KeyId)
	}
	if _, ok := cert.CriticalOptions["force-command"]; ok {
		t.Error("session certificate carries a force-command")
	}
}

func TestCommandCertificateIsPinnedToTheCommand(t *testing.T) {
	f := setup(t)
	_, v := f.request("command", "root", "qm reboot 117", "pve1")
	if status := f.approve(v.ID, ""); status != 200 {
		t.Fatalf("approve: got %d", status)
	}
	var got wire.RequestView
	f.call("GET", "/v1/requests/"+v.ID, nil, &got)
	cert := parseCert(t, got.Grant.Certificate)
	// By default the command is guarded so each host runs it at most once.
	want := "exec </dev/null\n" +
		"[ -d /var/lib/secondkey-once/root ] || { echo 'secondkey: /var/lib/secondkey-once/root is missing on this host; run host-setup again' >&2; exit 78; }\n" +
		"mkdir /var/lib/secondkey-once/root/" + v.ID + " 2>/dev/null || { echo 'secondkey: this grant has already run its command on this host' >&2; exit 75; }\n" +
		"qm reboot 117"
	if fc := cert.CriticalOptions["force-command"]; fc != want {
		t.Errorf("force-command = %q", fc)
	}
	// A renewal carries the same guard, so it cannot be used for a second run.
	var renewed wire.GrantView
	f.call("POST", "/v1/grants/"+v.ID+"/renew", nil, &renewed)
	if fc := parseCert(t, renewed.Certificate).CriticalOptions["force-command"]; fc != want {
		t.Errorf("renewed force-command = %q", fc)
	}

	// --repeat drops the guard, and the approver signs for that difference.
	_, pub := newKey(t)
	var rep wire.RequestView
	f.call("POST", "/v1/requests", wire.RequestCreate{Hosts: []string{"vm1"}, User: "root", Mode: "command", Command: "uptime", Repeat: true, PublicKey: pub}, &rep)
	if !rep.Repeat {
		t.Fatal("repeat was not recorded")
	}
	once := *f.core.st.Requests[rep.ID]
	once.Repeat = false
	if string(requestHash(&once)) == string(requestHash(f.core.st.Requests[rep.ID])) {
		t.Error("the approval hash does not cover the repeat flag")
	}
	f.approve(rep.ID, "")
	f.call("GET", "/v1/requests/"+rep.ID, nil, &got)
	if fc := parseCert(t, got.Grant.Certificate).CriticalOptions["force-command"]; fc != "exec </dev/null\nuptime" {
		t.Errorf("repeatable force-command = %q", fc)
	}
	if status := f.call("POST", "/v1/requests", wire.RequestCreate{Hosts: []string{"vm1"}, User: "root", Mode: "session", Repeat: true, PublicKey: pub}, nil); status != 403 {
		t.Errorf("repeat on a session request: got %d, want 403", status)
	}
	if len(cert.Extensions) != 0 {
		t.Errorf("command certificate has extensions: %v", cert.Extensions)
	}
}

func TestRenewalStopsWhenTheGrantEnds(t *testing.T) {
	f := setup(t)
	_, v := f.request("session", "root", "", "vm1")
	if status := f.approve(v.ID, ""); status != 200 {
		t.Fatalf("approve: got %d", status)
	}
	renew := "/v1/grants/" + v.ID + "/renew"
	var g wire.GrantView
	if status := f.call("POST", renew, nil, &g); status != 200 {
		t.Fatalf("renew of a live grant: got %d", status)
	}
	// The last certificate of a grant never outlives the grant.
	f.clock = f.clock.Add(2*time.Hour - time.Minute)
	f.call("POST", renew, nil, &g)
	if cert := parseCert(t, g.Certificate); int64(cert.ValidBefore) != g.Ends.Unix() {
		t.Errorf("certificate ends %d, grant ends %d", cert.ValidBefore, g.Ends.Unix())
	}
	f.clock = f.clock.Add(2 * time.Minute)
	if status := f.call("POST", renew, nil, nil); status != 410 {
		t.Errorf("renew after the end: got %d, want 410", status)
	}

	// Release and revoke both stop renewal at once.
	_, v = f.request("session", "root", "", "vm2")
	f.approve(v.ID, "")
	if status := f.call("DELETE", "/v1/requests/"+v.ID, nil, nil); status != 200 {
		t.Fatalf("release: got %d", status)
	}
	if status := f.call("POST", "/v1/grants/"+v.ID+"/renew", nil, nil); status != 410 {
		t.Errorf("renew after release: got %d, want 410", status)
	}
	_, v = f.request("session", "root", "", "vm2")
	f.approve(v.ID, "")
	if err := f.core.Revoke(v.ID, "console:root"); err != nil {
		t.Fatal(err)
	}
	if status := f.call("POST", "/v1/grants/"+v.ID+"/renew", nil, nil); status != 410 {
		t.Errorf("renew after revoke: got %d, want 410", status)
	}
}

func TestLimitsAndDenials(t *testing.T) {
	f := setup(t)
	_, a := f.request("session", "root", "", "vm1")
	f.request("session", "root", "", "vm2")
	if status, _ := f.request("command", "root", "uptime", "vm1"); status != 429 {
		t.Errorf("third pending request: got %d, want 429 (max_pending = 2)", status)
	}
	if _, err := f.core.Deny(a.ID, "console:root"); err != nil {
		t.Fatal(err)
	}
	if status, _ := f.request("session", "root", "", "vm1"); status != 403 {
		t.Errorf("repeat of a denied request: got %d, want 403", status)
	}
	// An unanswered request expires.
	f.clock = f.clock.Add(11 * time.Minute)
	f.core.Tick()
	if n := len(f.core.Pending()); n != 0 {
		t.Errorf("%d pending after pending_ttl, want 0", n)
	}
}

func TestAnAgentSeesOnlyItsOwnRequests(t *testing.T) {
	f := setup(t)
	_, v := f.request("session", "root", "", "vm1")
	// "other" is a valid agent, but this call is signed with the wrong key for it, and even a
	// correctly signed call from another agent must not find the request.
	otherKey, otherPub := newKey(t)
	pol, _ := os.ReadFile(filepath.Join(f.dir, "policy.toml"))
	lines := strings.Split(string(pol), "\n")
	seen := 0
	for i, l := range lines {
		if strings.HasPrefix(l, "pubkey") {
			if seen++; seen == 2 {
				lines[i] = fmt.Sprintf("pubkey = %q", otherPub)
			}
		}
	}
	os.WriteFile(filepath.Join(f.dir, "policy.toml"), []byte(strings.Join(lines, "\n")), 0o600)
	if _, err := f.core.Reload(); err != nil {
		t.Fatal(err)
	}
	status, _ := f.core.HandleAPI(context.Background(), f.envelope("other", otherKey, "GET", "/v1/requests/"+v.ID, nil))
	if status != 404 {
		t.Errorf("another agent reading the request: got %d, want 404", status)
	}
	status, _ = f.core.HandleAPI(context.Background(), f.envelope("other", otherKey, "DELETE", "/v1/requests/"+v.ID, nil))
	if status != 404 {
		t.Errorf("another agent cancelling the request: got %d, want 404", status)
	}
}

func TestEveryCertificateIsInTheAuditLog(t *testing.T) {
	f := setup(t)
	f.request("auto", "sk-read", "", "vm1")
	_, v := f.request("session", "root", "", "vm1")
	f.approve(v.ID, "")
	f.call("POST", "/v1/grants/"+v.ID+"/renew", nil, nil)
	n, _, err := audit.Verify(LogPath(f.dir))
	if err != nil {
		t.Fatal(err)
	}
	log, _ := os.ReadFile(LogPath(f.dir))
	if got := strings.Count(string(log), `certificate_issued`); got != 3 {
		t.Errorf("%d certificate_issued entries in %d log lines, want 3", got, n)
	}
}

func TestInvalidPolicyReloadKeepsTheOldPolicy(t *testing.T) {
	f := setup(t)
	path := filepath.Join(f.dir, "policy.toml")
	good, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.Replace(string(good), `user = "sk-read"`, `user = "root"`, 1)), 0o600)
	if _, err := f.core.Reload(); err == nil {
		t.Fatal("a policy with auto on root was accepted")
	}
	if status, _ := f.request("auto", "sk-read", "", "vm1"); status != 200 {
		t.Errorf("old policy no longer in force: got %d", status)
	}
}

// The signer must stay free of HTTP so it can be reviewed on its own.
func TestSignerHasNoHTTP(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Skip("go list not available:", err)
	}
	for _, dep := range strings.Fields(string(out)) {
		if dep == "net/http" || strings.HasPrefix(dep, "github.com/secondkey-sh/secondkey/internal/frontend") {
			t.Errorf("package signer depends on %s", dep)
		}
	}
}

func TestARetryJoinsTheWaitingRequest(t *testing.T) {
	f := setup(t)
	_, first := f.request("command", "root", "touch /root/x", "vm1")
	status, again := f.request("command", "root", "touch /root/x", "vm1")
	if status != 202 || again.ID != first.ID || !again.Repeated {
		t.Fatalf("retry: got %d id=%s repeated=%v, want the waiting request %s", status, again.ID, again.Repeated, first.ID)
	}
	if n := len(f.core.Pending()); n != 1 {
		t.Errorf("%d pending, want 1", n)
	}
	// Anything different is a new request.
	if _, other := f.request("command", "root", "touch /root/y", "vm1"); other.ID == first.ID || other.Repeated {
		t.Error("a different command joined the waiting request")
	}
	// Once answered, the same request again is new work.
	f.approve(first.ID, "")
	if _, later := f.request("command", "root", "touch /root/x", "vm1"); later.ID == first.ID {
		t.Error("a request after the approval reused the answered one")
	}
}
