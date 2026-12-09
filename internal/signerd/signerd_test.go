package signerd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/passkey/softkey"
	"github.com/secondkey-sh/secondkey/internal/signer"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

const testPolicy = `
[broker]
public_url = "http://localhost:8443"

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

[[host]]
name = "vm1"
address = "10.1.0.1"

[[key]]
name = "fleet"
agent = "ops-agent"
hosts = "vm1"
users = ["root"]
max_ttl = "2h"
`

var testRP = passkey.RP{ID: "localhost", Origin: "http://localhost:8443"}

func open(t *testing.T) *signer.Core {
	t.Helper()
	dir := t.TempDir()
	if _, err := signer.Init(dir); err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	pol := filepath.Join(dir, "policy.toml")
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if err := os.WriteFile(pol, []byte(fmt.Sprintf(testPolicy, line)), 0o600); err != nil {
		t.Fatal(err)
	}
	core, _, err := signer.Open(pol, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { core.Close() })
	return core
}

// enrol registers a software passkey through the one-time link and confirms it on the console,
// all through the operations the two sockets offer.
func enrol(t *testing.T, core *signer.Core, name string) *softkey.Key {
	t.Helper()
	admin := func(op string, args map[string]string) map[string]string {
		t.Helper()
		status, body := adminOp(core, &wire.RPCRequest{Op: op, Args: args})
		if status != 200 {
			t.Fatalf("%s: %d %v", op, status, body)
		}
		out, _ := body.(map[string]string)
		return out
	}
	link := admin("approver.add", map[string]string{"name": name})["link"]
	token := link[strings.LastIndex(link, "/")+1:]
	ui := func(op string, in wire.UIRequest, out any) {
		t.Helper()
		payload, _ := json.Marshal(in)
		status, resp := core.HandleUI(op, payload)
		if status != 200 {
			t.Fatalf("%s: %d %v", op, status, resp)
		}
		b, _ := json.Marshal(resp)
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatal(err)
		}
	}
	var ch wire.UIChallenge
	ui("enrol.begin", wire.UIRequest{EnrolToken: token}, &ch)
	challenge, err := base64.RawURLEncoding.DecodeString(ch.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	key := softkey.New(testRP)
	var done map[string]string
	ui("enrol.finish", wire.UIRequest{EnrolToken: token, ChallengeID: ch.ChallengeID, Attestation: key.Register(challenge)}, &done)
	admin("approver.confirm", map[string]string{"name": name, "fingerprint": done["fingerprint"]})
	return key
}

func TestTheConsoleExportsPasskeysAndStillApprovesNothing(t *testing.T) {
	core := open(t)
	ivan := enrol(t, core, "ivan")
	maria := enrol(t, core, "maria")

	export := func(name string) wire.TrustList {
		t.Helper()
		status, body := adminOp(core, &wire.RPCRequest{Op: "approver.export", Args: map[string]string{"name": name}})
		if status != 200 {
			t.Fatalf("approver.export %q: %d %v", name, status, body)
		}
		// As it travels on the socket.
		raw, _ := json.Marshal(body)
		var list wire.TrustList
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatal(err)
		}
		return list
	}
	all := export("")
	if all.RPID != testRP.ID || all.Origin != testRP.Origin || len(all.Passkeys) != 2 {
		t.Fatalf("every approver: %+v", all)
	}
	if a, b := all.Passkeys[0], all.Passkeys[1]; a.Approver != "ivan" || a.Code != ivan.Code() || b.Approver != "maria" || b.Code != maria.Code() {
		t.Errorf("exported passkeys: %+v", all.Passkeys)
	}
	for _, k := range all.Passkeys {
		if k.Code != passkey.Fingerprint(&passkey.Credential{PublicKey: k.PublicKey}) || len(k.Credential) == 0 {
			t.Errorf("the code is not the one of the public key beside it: %+v", k)
		}
	}
	if one := export("maria"); len(one.Passkeys) != 1 || one.Passkeys[0].Code != maria.Code() {
		t.Errorf("one approver: %+v", one.Passkeys)
	}
	if status, _ := adminOp(core, &wire.RPCRequest{Op: "approver.export", Args: map[string]string{"name": "mallory"}}); status != 400 {
		t.Errorf("an approver outside the policy: %d, want 400", status)
	}
	// The console reads and takes away. It has no way to approve, and none to tell a Mac which
	// passkeys to accept.
	for _, op := range []string{"approve", "open", "approver.trust", "trust", "trust.add"} {
		if status, _ := adminOp(core, &wire.RPCRequest{Op: op, Args: map[string]string{"id": "000000000000", "name": "ivan"}}); status != 400 {
			t.Errorf("console op %q: %d, want 400", op, status)
		}
	}
}
