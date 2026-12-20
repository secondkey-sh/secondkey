package main

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/passkey/softkey"
	"github.com/secondkey-sh/secondkey/internal/phone/softphone"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// aTrustedPhone is a phone with its own keys, allowed by key with a passkey's signature.
func aTrustedPhone(t *testing.T, name string, key *softkey.Key) wire.TrustedPhone {
	t.Helper()
	p, err := softphone.New(&wire.PhonePairing{Name: name, URL: "https://mac.example", Key: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	intent, nonce := wire.PhoneIntent(name, p.PublicKey(), p.BoxKey(), time.Now()), make([]byte, 32)
	proof := &wire.Proof{Intent: intent, Nonce: nonce, Assertion: *key.Assert(wire.Challenge(nonce, intent))}
	return p.Trusted(proof)
}

func credential(t *testing.T, key *softkey.Key) *passkey.Credential {
	t.Helper()
	ch := make([]byte, 32)
	cred, err := passkey.VerifyRegistration(passkey.RP{ID: "approve.example", Origin: "https://approve.example"}, ch, key.Register(ch))
	if err != nil {
		t.Fatal(err)
	}
	return cred
}

// said runs f and gives back what it printed.
func said(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = old }()
	f()
	w.Close()
	b, _ := io.ReadAll(r)
	return string(b)
}

func TestThreeGroupsOfACodeNameWhatToRemoveWhenTheyNameOneThingAndAcceptNothing(t *testing.T) {
	home := t.TempDir()
	key := softkey.New(passkey.RP{ID: "approve.example", Origin: "https://approve.example"})
	cred := credential(t, key)
	passkeyEntry := wire.TrustedPasskey{Approver: "ivan", Credential: cred.ID, PublicKey: cred.PublicKey, Code: passkey.Fingerprint(cred)}
	phone := aTrustedPhone(t, "iphone", key)
	phone.Code = wire.TouchIDCode(phone.PublicKey, phone.BoxKey)
	list := &wire.TrustList{RPID: "approve.example", Origin: "https://approve.example",
		Passkeys: []wire.TrustedPasskey{passkeyEntry}, Phones: []wire.TrustedPhone{phone}}
	if err := client.SaveTrust(home, list); err != nil {
		t.Fatal(err)
	}

	// What a person has just compared is put on the list by the whole code only.
	offered := *list
	if err := trustAccept(t.TempDir(), &offered, passkeyEntry.Code[:14]); err == nil {
		t.Error("a passkey was accepted by three groups of its code")
	}
	if err := trustAcceptPhone(home, &offered, "iphone", phone.Code[:14]); err == nil {
		t.Error("a phone was accepted by three groups of its code")
	}

	// Two things whose codes start the same: no guess is made.
	twin := *list
	twin.Passkeys = append([]wire.TrustedPasskey{}, list.Passkeys...)
	twin.Phones = []wire.TrustedPhone{phone}
	twin.Phones[0].Code = passkeyEntry.Code[:14] + "-0000-0000"
	if _, err := trustNamed(&twin, passkeyEntry.Code[:14]); err == nil || !strings.Contains(err.Error(), "all five groups") {
		t.Errorf("three groups that name two things: %v", err)
	}
	if c, err := trustNamed(&twin, strings.ToUpper(strings.ReplaceAll(passkeyEntry.Code, "-", ""))); err != nil || c != passkeyEntry.Code {
		t.Errorf("the whole code, typed without dashes: %q %v", c, err)
	}

	// The phone by the three groups an older app shows, and the passkey by all five.
	var err error
	said(t, func() { err = trustRemove(home, phone.Code[:14]) })
	if err != nil {
		t.Fatalf("remove by three groups: %v", err)
	}
	now, _ := client.LoadTrust(home)
	if len(now.Phones) != 0 || len(now.Passkeys) != 1 {
		t.Fatalf("after the phone was removed the list is %+v", now)
	}
	if err := trustRemove(home, phone.Code[:9]); err == nil {
		t.Error("two groups removed something")
	}
	said(t, func() { err = trustRemove(home, passkeyEntry.Code) })
	if err != nil {
		t.Fatalf("remove by the whole code: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(home, filepath.Base(client.TrustPath(home)))); strings.Contains(string(b), passkeyEntry.Code) {
		t.Error("the passkey is still on the list")
	}
}

func TestWhoeverComparesACodeIsToldThatAnOlderAppShowsTooLittleOfIt(t *testing.T) {
	key := softkey.New(passkey.RP{ID: "approve.example", Origin: "https://approve.example"})
	cred := credential(t, key)
	phone := aTrustedPhone(t, "iphone", key)
	list := &wire.TrustList{RPID: "approve.example", Origin: "https://approve.example",
		Passkeys: []wire.TrustedPasskey{{Approver: "ivan", Credential: cred.ID, PublicKey: cred.PublicKey}}}
	offered := *list
	offered.Phones = []wire.TrustedPhone{phone}
	out := said(t, func() { trustAddPhones(list, &offered, bufio.NewReader(strings.NewReader("n\n"))) })
	if code := wire.TouchIDCode(phone.PublicKey, phone.BoxKey); !strings.Contains(out, code) || !strings.Contains(out, "all five groups") ||
		!strings.Contains(out, "only the first three groups") || !strings.Contains(out, "update SecondKey on the phone") {
		t.Fatalf("the terminal says:\n%s", out)
	}
	if len(list.Phones) != 0 {
		t.Error("a phone was added with a no")
	}
}
