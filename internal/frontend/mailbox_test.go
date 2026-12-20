package frontend

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/passkey/softkey"
	"github.com/secondkey-sh/secondkey/internal/phone/softphone"
	"github.com/secondkey-sh/secondkey/internal/signer"
	"github.com/secondkey-sh/secondkey/internal/signerd"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// realRelay runs the relay itself (relay/src) on this machine in Node, so the front end is held
// against the code that runs at Cloudflare.
func realRelay(t *testing.T) string {
	t.Helper()
	// SK_TEST_RELAY names a relay that runs already, such as `npx wrangler dev` in relay/:
	// Cloudflare's own runtime on this machine, where the Durable Object is the real one.
	if at := os.Getenv("SK_TEST_RELAY"); at != "" {
		return at
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed; the relay is not checked")
	}
	cmd := exec.Command(node, "../../relay/test/serve.mjs", "0", filepath.Join(t.TempDir(), "sent.jsonl"))
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "ready ") {
		t.Fatalf("the relay did not start: %q %v", line, err)
	}
	return "http://127.0.0.1:" + strings.TrimSpace(strings.TrimPrefix(line, "ready "))
}

const mailboxPolicy = `
[broker]
public_url = "http://localhost:8443"
relay = "%s"
%s
[[approver]]
name = "ivan"

[audit]
local_only = true

[[agent]]
name   = "mac"
pubkey = "%s"
`

// aSigner is a real signer behind its two sockets, with one passkey enrolled.
type aSigner struct {
	t            *testing.T
	ctx          context.Context
	front, admin string
	policy       string
	agentKey     string
	relay        string
}

func (s *aSigner) call(socket string, req *wire.RPCRequest, out any) int {
	s.t.Helper()
	resp, err := signerd.Call(s.ctx, socket, req)
	if err != nil {
		s.t.Fatalf("%s: %v", req.Op, err)
	}
	if out != nil && resp.Status == 200 {
		if err := json.Unmarshal(resp.Body, out); err != nil {
			s.t.Fatalf("%s: %v: %s", req.Op, err, resp.Body)
		}
	}
	return resp.Status
}

// setPolicy writes the policy with one more line in [broker], and has the signer read it.
func (s *aSigner) setPolicy(line string) {
	s.t.Helper()
	if err := os.WriteFile(s.policy, []byte(fmt.Sprintf(mailboxPolicy, s.relay, line, s.agentKey)), 0o600); err != nil {
		s.t.Fatal(err)
	}
	if s.admin != "" {
		if status := s.call(s.admin, &wire.RPCRequest{Op: "reload"}, nil); status != 200 {
			s.t.Fatalf("reload: %d", status)
		}
	}
}

func startSigner(t *testing.T, relay string) *aSigner {
	t.Helper()
	// Socket paths are short on macOS.
	dir, err := os.MkdirTemp("", "sk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if _, err := signer.Init(dir); err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := &aSigner{t: t, ctx: ctx, policy: filepath.Join(dir, "policy.toml"), relay: relay, agentKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))}
	s.setPolicy("")
	core, _, err := signer.Open(s.policy, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { core.Close() })
	go signerd.Serve(ctx, core, dir, "")
	s.front, s.admin = filepath.Join(dir, signerd.FrontSocket), filepath.Join(dir, signerd.AdminSocket)
	for i := 0; ; i++ {
		if _, err := os.Stat(s.admin); err == nil {
			break
		}
		if i > 300 {
			t.Fatal("the signer's sockets did not appear")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// One passkey, enrolled as a person does it: a link from the console, the page, the console.
	var link map[string]string
	s.call(s.admin, &wire.RPCRequest{Op: "approver.add", Args: map[string]string{"name": "ivan"}}, &link)
	token := link["link"][strings.LastIndex(link["link"], "/")+1:]
	ui := func(op string, in wire.UIRequest, out any) {
		t.Helper()
		payload, _ := json.Marshal(in)
		if status := s.call(s.front, &wire.RPCRequest{Op: "ui", Args: map[string]string{"op": op}, Payload: payload}, out); status != 200 {
			t.Fatalf("%s: %d", op, status)
		}
	}
	var ch wire.UIChallenge
	ui("enrol.begin", wire.UIRequest{EnrolToken: token}, &ch)
	challenge, _ := base64.RawURLEncoding.DecodeString(ch.Challenge)
	key := softkey.New(passkey.RP{ID: "localhost", Origin: "http://localhost:8443"})
	var done map[string]string
	ui("enrol.finish", wire.UIRequest{EnrolToken: token, ChallengeID: ch.ChallengeID, Attestation: key.Register(challenge)}, &done)
	if status := s.call(s.admin, &wire.RPCRequest{Op: "approver.confirm", Args: map[string]string{"name": "ivan", "fingerprint": done["fingerprint"]}}, nil); status != 200 {
		t.Fatalf("approver.confirm: %d", status)
	}
	return s
}

// post sends bytes to a mailbox at the relay, as a phone does, and returns the status.
func post(relay, box string, frame []byte) (int, string) {
	resp, err := http.Post(relay+"/v1/mailbox/"+box, "application/octet-stream", bytes.NewReader(frame))
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal(what)
}

func quickMailbox(t *testing.T) {
	ask, ping := mailboxAsk.get(), mailboxPing.get()
	mailboxAsk.set(30 * time.Millisecond)
	mailboxPing.set(100 * time.Millisecond)
	t.Cleanup(func() { mailboxAsk.set(ask); mailboxPing.set(ping) })
}

// The whole second way: a phone that can reach only the relay pairs and calls through it, the
// front end listens only while the signer says to, and what the relay could do with the frames
// it carries gets it nothing.
func TestAPhoneThatReachesOnlyTheRelayPairsAndCallsAndTheRelayCanDoNothingWithItsFrames(t *testing.T) {
	relay := realRelay(t)
	quickMailbox(t)
	s := startSigner(t, relay)
	go listenAtRelay(s.ctx, s.front, &phoneLimits{})

	// With no phone and no pairing code out, the front end is told not to listen.
	var pass wire.MailboxPass
	if s.call(s.front, &wire.RPCRequest{Op: "mailbox.pass"}, &pass); !pass.Off || pass.Pass != "" {
		t.Fatalf("a pass with no phone to listen for: %+v", pass)
	}

	// A pairing code names the relay and the mailbox, and brings the front end to listen.
	var code wire.PhonePairing
	if status := s.call(s.admin, &wire.RPCRequest{Op: "phone.pair", Args: map[string]string{"name": "iphone", "url": "https://mac.example.ts.net"}}, &code); status != 200 {
		t.Fatalf("pairing code: %d", status)
	}
	pair, err := softphone.ParseLink(code.Link())
	if err != nil || pair.Relay != relay || pair.Mailbox == "" {
		t.Fatalf("the pairing code says %+v, %v", pair, err)
	}
	eventually(t, "the front end did not start to listen at the relay", func() bool {
		status, _ := post(relay, pair.Mailbox, []byte("not a frame"))
		return status != http.StatusServiceUnavailable
	})

	// The phone never touches the Mac's own address: every frame goes to the relay.
	p, err := softphone.New(pair)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var frames, answers [][]byte
	send := softphone.Relayed(p.Relay, p.Mailbox)
	p.Send = func(frame []byte) ([]byte, error) {
		out, err := send(frame)
		mu.Lock()
		frames, answers = append(frames, bytes.Clone(frame)), append(answers, bytes.Clone(out))
		mu.Unlock()
		return out, err
	}
	if _, err := p.Enrol(pair.Token); err != nil {
		t.Fatalf("pairing through the relay: %v", err)
	}
	st, err := p.Status()
	if err != nil || st.FullCode != p.Code() || st.Relay != relay || st.Mailbox != pair.Mailbox {
		t.Fatalf("status through the relay: %+v %v", st, err)
	}
	if list, err := p.List("", 0); err != nil || len(list.Requests) != 0 {
		t.Fatalf("list through the relay: %+v %v", list, err)
	}

	// A relay that keeps a frame and sends it again, or changes one, is refused by the signer.
	// The signer's no to a frame it has seen comes back sealed, for the phone alone to read.
	frame, open, err := p.Frame("status", nil)
	if err != nil {
		t.Fatal(err)
	}
	first, err := send(frame)
	if r, oerr := open(first); err != nil || oerr != nil || r.Status != 200 {
		t.Fatalf("a call: %v %v %+v", err, oerr, r)
	}
	again, err := send(frame)
	if r, oerr := open(again); err != nil || oerr != nil || r.Status == 200 || !strings.Contains(string(r.Body), "replayed") {
		t.Errorf("a frame sent a second time: %v %v %+v", err, oerr, r)
	}
	changed := bytes.Clone(frames[2])
	changed[len(changed)-1] ^= 1
	if status, body := post(relay, pair.Mailbox, changed); status == 200 {
		t.Errorf("a changed frame was answered: %s", body)
	}
	// And an answer it kept opens for no other call: the phone takes only its own call's.
	p.Send = func(frame []byte) ([]byte, error) { return answers[1], nil }
	if _, err := p.Status(); err == nil {
		t.Error("the phone took the answer to an earlier call for this one's")
	}
	p.Send = send

	// Nothing a frame says, sealed or not, is in what the relay's listener was handed besides
	// the frame: the front end got bytes it could not read.
	for _, f := range frames {
		if bytes.Contains(f, []byte("iphone")) && bytes.Contains(f, []byte(`"op"`)) {
			t.Error("a frame went to the relay unsealed")
		}
	}

	// The policy's switch takes the connection down; a phone is told at once that nobody listens.
	s.setPolicy(`mailbox = "off"`)
	eventually(t, "the front end went on listening after the policy turned the mailbox off", func() bool {
		status, _ := post(relay, pair.Mailbox, []byte("x"))
		return status == http.StatusServiceUnavailable
	})
	if st, err := p.Status(); err == nil {
		t.Errorf("a call through a mailbox that is off: %+v", st)
	}
	// On again, the same mailbox works again, with nothing to do on the phone.
	s.setPolicy("")
	eventually(t, "the front end did not listen again", func() bool {
		_, err := p.Status()
		return err == nil
	})
	if p.Mailbox != pair.Mailbox {
		t.Errorf("the mailbox changed from %s to %s", pair.Mailbox, p.Mailbox)
	}

	// With the phone removed there is nobody to listen for.
	if status := s.call(s.admin, &wire.RPCRequest{Op: "phone.remove", Args: map[string]string{"name": "iphone"}}, nil); status != 200 {
		t.Fatalf("remove: %d", status)
	}
	eventually(t, "the front end went on listening with no phone paired", func() bool {
		status, _ := post(relay, pair.Mailbox, []byte("x"))
		return status == http.StatusServiceUnavailable
	})
}

// Somebody who learnt a mailbox's name (the relay did) can post to it, but cannot listen on it:
// the phone's calls go to the Mac or nowhere.
func TestNobodyWithoutTheSignersPassListensOnAMacsMailbox(t *testing.T) {
	relay := realRelay(t)
	quickMailbox(t)
	s := startSigner(t, relay)
	var code wire.PhonePairing
	s.call(s.admin, &wire.RPCRequest{Op: "phone.pair", Args: map[string]string{"name": "iphone"}}, &code)
	var pass wire.MailboxPass
	s.call(s.front, &wire.RPCRequest{Op: "mailbox.pass"}, &pass)
	if pass.Off || pass.Mailbox != code.Mailbox {
		t.Fatalf("pass: %+v", pass)
	}
	limit := &phoneLimits{}
	for what, bad := range map[string]wire.MailboxPass{
		"no pass":             {Relay: relay, Mailbox: pass.Mailbox, Pass: "x"},
		"another mailbox":     {Relay: relay, Mailbox: strings.Repeat("0a", 16), Pass: pass.Pass},
		"a pass changed":      {Relay: relay, Mailbox: pass.Mailbox, Pass: pass.Pass[:len(pass.Pass)-2] + "AA"},
		"a pass's other half": {Relay: relay, Mailbox: pass.Mailbox, Pass: strings.Join(strings.Split(pass.Pass, ".")[:2], ".") + "."},
	} {
		ctx, cancel := context.WithTimeout(s.ctx, 2*time.Second)
		err := listenOnce(ctx, s.front, limit, bad, func() { t.Errorf("%s: the relay let it listen", what) })
		cancel()
		if err == nil || !strings.Contains(err.Error(), "403") {
			t.Errorf("%s: %v", what, err)
		}
	}
}
