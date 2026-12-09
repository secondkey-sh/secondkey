package enclave

import (
	"crypto/rand"
	"testing"

	"github.com/secondkey-sh/secondkey/internal/sealbox"
)

// Runs only where the helper is built and the machine has a Secure Enclave:
//
//	SECONDKEY_ENCLAVE_HELPER=/path/to/secondkey-enclave go test ./internal/enclave
func TestCreateAndSign(t *testing.T) {
	if err := Available(); err != nil {
		t.Skip("no enclave helper here:", err)
	}
	secret := make([]byte, SecretSize)
	rand.Read(secret)
	blob, pub, err := Create(secret)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("what ssh would ask to have signed")
	sig, err := Sign(blob, secret, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Fatal("the signature does not verify against the SSH public key:", err)
	}
	wrong := make([]byte, SecretSize)
	rand.Read(wrong)
	if _, err := Sign(blob, wrong, data); err == nil {
		t.Fatal("the chip signed with a wrong secret")
	} else if err.Error() != "wrong unlock secret" {
		t.Errorf("unexpected error for a wrong secret: %v", err)
	}
	blob[len(blob)/2] ^= 1
	if _, err := Sign(blob, secret, data); err == nil {
		t.Fatal("an altered key blob signed")
	}
}

func TestABoxKeyOpensWhatWasSealedToItOnlyWithTheSecret(t *testing.T) {
	if err := Available(); err != nil {
		t.Skip("no enclave helper here:", err)
	}
	secret := make([]byte, SecretSize)
	rand.Read(secret)
	blob, pub, err := CreateBox(secret)
	if err != nil {
		t.Fatal(err)
	}
	box, err := sealbox.SealP256(pub, "test", []byte("an access key"))
	if err != nil {
		t.Fatal(err)
	}
	eph, err := sealbox.P256Ephemeral(box)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := Agree(blob, secret, eph)
	if err != nil {
		t.Fatal(err)
	}
	got, err := sealbox.OpenP256Shared(shared, pub, "test", box)
	if err != nil || string(got) != "an access key" {
		t.Fatalf("the box did not open: %q %v", got, err)
	}
	wrong := make([]byte, SecretSize)
	rand.Read(wrong)
	if _, err := Agree(blob, wrong, eph); err == nil {
		t.Fatal("the chip agreed with a wrong secret")
	} else if err.Error() != "wrong unlock secret" {
		t.Errorf("unexpected error for a wrong secret: %v", err)
	}
}
