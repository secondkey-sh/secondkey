package passkey_test

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/passkey/softkey"
)

var rp = passkey.RP{ID: "approve.example.com", Origin: "https://approve.example.com"}

func challenge() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

func enrolled(t *testing.T) (*softkey.Key, *passkey.Credential) {
	t.Helper()
	k := softkey.New(rp)
	ch := challenge()
	cred, err := passkey.VerifyRegistration(rp, ch, k.Register(ch))
	if err != nil {
		t.Fatal(err)
	}
	return k, cred
}

func TestRegistrationAndAssertion(t *testing.T) {
	k, cred := enrolled(t)
	ch := challenge()
	if _, err := passkey.VerifyAssertion(rp, ch, cred, k.Assert(ch)); err != nil {
		t.Fatal(err)
	}
	if fp := passkey.Fingerprint(cred); len(fp) != 24 {
		t.Errorf("fingerprint %q", fp)
	}
}

func TestAssertionIsBoundToChallengeSiteAndKey(t *testing.T) {
	k, cred := enrolled(t)
	ch := challenge()
	good := k.Assert(ch)

	check := func(name, want string, rp passkey.RP, ch []byte, cred *passkey.Credential, as *passkey.Assertion) {
		t.Helper()
		_, err := passkey.VerifyAssertion(rp, ch, cred, as)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %q does not mention %q", name, err, want)
		}
	}

	check("a signature for another challenge", "different challenge", rp, challenge(), cred, good)

	// A look-alike site: the browser reports the origin it actually saw.
	phish := *k
	phish.RP.Origin = "https://approve.examp1e.com"
	check("a signature made on another origin", "not on", rp, ch, cred, phish.Assert(ch))

	other := *k
	other.RP.ID = "evil.example.com"
	check("a passkey scoped to another site", "different site", rp, ch, cred, other.Assert(ch))

	noUV := *k
	noUV.SkipUserVerification = true
	check("no user verification", "not verified", rp, ch, cred, noUV.Assert(ch))

	stranger := softkey.New(rp)
	forged := stranger.Assert(ch)
	forged.CredentialID = cred.ID
	check("another key claiming this credential id", "not valid", rp, ch, cred, forged)

	tampered := *good
	tampered.AuthenticatorData = append([]byte{}, good.AuthenticatorData...)
	tampered.AuthenticatorData[36] ^= 1
	check("altered authenticator data", "", rp, ch, cred, &tampered)

	// A registration response cannot be passed off as an approval.
	asReg := k.Register(ch)
	check("a registration presented as an assertion", "webauthn.get", rp, ch, cred,
		&passkey.Assertion{CredentialID: cred.ID, ClientDataJSON: asReg.ClientDataJSON, AuthenticatorData: good.AuthenticatorData, Signature: good.Signature})
}

func TestCounterMustAdvance(t *testing.T) {
	k, cred := enrolled(t)
	k.Count = 5
	ch := challenge()
	n, err := passkey.VerifyAssertion(rp, ch, cred, k.Assert(ch))
	if err != nil || n != 5 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	cred.SignCount = n
	ch = challenge()
	if _, err := passkey.VerifyAssertion(rp, ch, cred, k.Assert(ch)); err == nil {
		t.Error("a repeated counter was accepted")
	}
}

func TestRegistrationChecks(t *testing.T) {
	k := softkey.New(rp)
	ch := challenge()
	if _, err := passkey.VerifyRegistration(rp, challenge(), k.Register(ch)); err == nil {
		t.Error("registration for another challenge was accepted")
	}
	noUV := softkey.New(rp)
	noUV.SkipUserVerification = true
	if _, err := passkey.VerifyRegistration(rp, ch, noUV.Register(ch)); err == nil {
		t.Error("registration without user verification was accepted")
	}
	if _, err := passkey.VerifyRegistration(rp, ch, &passkey.Attestation{ClientDataJSON: k.Register(ch).ClientDataJSON, AttestationObject: []byte("junk")}); err == nil {
		t.Error("junk attestation object was accepted")
	}
}

func TestACodeIsFiveGroupsThatStartWithTheThreeOfBefore(t *testing.T) {
	_, cred := enrolled(t)
	sum := sha256.Sum256(cred.PublicKey)
	h := hex.EncodeToString(sum[:])
	want := h[:4] + "-" + h[4:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20]
	code := passkey.Fingerprint(cred)
	if code != want {
		t.Fatalf("the code is %s, want %s", code, want)
	}
	if short := passkey.ShortCode(code); short != want[:14] || !passkey.CodeNames(short, code) || passkey.CodeNames(want[:9], code) || passkey.CodeNames("", code) {
		t.Errorf("the code of before is %s, want %s", short, want[:14])
	}
}
