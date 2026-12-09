package sealbox

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func TestRoundTripAndBinding(t *testing.T) {
	key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := NewKey()
	msg := []byte("thirty-two bytes of unlock secret")
	box, err := Seal(key.PublicKey().Bytes(), "unlock\ngrant1\nfleet", msg)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(box, msg) {
		t.Fatal("the box contains the message in clear")
	}
	got, err := Open(key, "unlock\ngrant1\nfleet", box)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("open: %v %q", err, got)
	}
	if _, err := Open(other, "unlock\ngrant1\nfleet", box); err == nil {
		t.Error("another key opened the box")
	}
	if _, err := Open(key, "unlock\ngrant1\ncrown", box); err == nil {
		t.Error("the box opened for another purpose")
	}
	box[len(box)-1] ^= 1
	if _, err := Open(key, "unlock\ngrant1\nfleet", box); err == nil {
		t.Error("an altered box opened")
	}
	if _, err := Seal([]byte("short"), "x", msg); err == nil {
		t.Error("a bad recipient key was accepted")
	}
}

func TestAP256BoxOpensOnlyWithTheRecipientsSharedSecretAndPurpose(t *testing.T) {
	chip, _ := ecdh.P256().GenerateKey(rand.Reader) // stands in for the Mac's Touch ID key
	pub := chip.PublicKey().Bytes()
	box, err := SealP256(pub, "touch-id-half\nmac\nfleet", []byte("the half"))
	if err != nil {
		t.Fatal(err)
	}
	eph, err := P256Ephemeral(box)
	if err != nil {
		t.Fatal(err)
	}
	ephKey, _ := ecdh.P256().NewPublicKey(eph)
	shared, _ := chip.ECDH(ephKey)
	got, err := OpenP256Shared(shared, pub, "touch-id-half\nmac\nfleet", box)
	if err != nil || string(got) != "the half" {
		t.Fatalf("open: %q %v", got, err)
	}
	if _, err := OpenP256Shared(shared, pub, "touch-id-half\nmac\nother", box); err == nil {
		t.Error("opened for another purpose")
	}
	other, _ := ecdh.P256().GenerateKey(rand.Reader)
	wrong, _ := other.ECDH(ephKey)
	if _, err := OpenP256Shared(wrong, pub, "touch-id-half\nmac\nfleet", box); err == nil {
		t.Error("opened with another key's secret")
	}
	if _, err := SealP256(make([]byte, 32), "x", []byte("m")); err == nil {
		t.Error("sealed to an X25519-sized key")
	}
}
