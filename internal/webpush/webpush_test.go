package webpush

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"
)

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The example of RFC 8291 section 5, with the intermediate values of its appendix A.
func TestTheMessageIsEncryptedExactlyAsInTheRFCsExample(t *testing.T) {
	AllowHost("push.example.net")
	sub := &Subscription{
		Endpoint: "https://push.example.net/push/JzLQ3raZJfFBR0aqvOMsLrt54w4rJUsV",
		P256dh:   "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
		Auth:     "BTBZMqHH6r4Tts7J_aSIgg",
	}
	as, err := ecdh.P256().NewPrivateKey(unb64(t, "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := encrypt(sub, []byte("When I grow up, I want to be a watermelon"), as, unb64(t, "DGv6ra1nlYgDCS1FRnbzlw"))
	if err != nil {
		t.Fatal(err)
	}
	want := unb64(t, "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml"+
		"mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT"+
		"pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN")
	if !bytes.Equal(got, want) {
		t.Fatalf("the body differs from the RFC's:\n got %x\nwant %x", got, want)
	}
}

// decrypt is the browser's side, written from the RFC separately from encrypt.
func decrypt(t *testing.T, ua *ecdh.PrivateKey, auth, body []byte) []byte {
	t.Helper()
	salt, idlen := body[:16], int(body[20])
	asPub := body[21 : 21+idlen]
	as, err := ecdh.P256().NewPublicKey(asPub)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := ua.ECDH(as)
	if err != nil {
		t.Fatal(err)
	}
	ikm := hmacSHA256(hmacSHA256(auth, secret), []byte("WebPush: info\x00"), ua.PublicKey().Bytes(), asPub, []byte{1})
	prk := hmacSHA256(salt, ikm)
	block, _ := aes.NewCipher(hmacSHA256(prk, []byte("Content-Encoding: aes128gcm\x00\x01"))[:16])
	gcm, _ := cipher.NewGCM(block)
	plain, err := gcm.Open(nil, hmacSHA256(prk, []byte("Content-Encoding: nonce\x00\x01"))[:12], body[21+idlen:], nil)
	if err != nil {
		t.Fatal(err)
	}
	if plain[len(plain)-1] != 2 {
		t.Fatal("the last record does not end with the delimiter 2")
	}
	return plain[:len(plain)-1]
}

func TestOnlyTheSubscribedBrowserCanReadTheMessage(t *testing.T) {
	ua, _ := ecdh.P256().GenerateKey(nil)
	auth := []byte("0123456789abcdef")
	sub := &Subscription{
		Endpoint: "https://web.push.apple.com/QAbc",
		P256dh:   base64.RawURLEncoding.EncodeToString(ua.PublicKey().Bytes()),
		Auth:     base64.RawURLEncoding.EncodeToString(auth),
	}
	msg := []byte(`{"title":"Approval needed","url":"/?r=0123456789ab"}`)
	a, err := Encrypt(sub, msg)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Encrypt(sub, msg)
	if bytes.Equal(a, b) {
		t.Fatal("two messages were encrypted alike")
	}
	if got := decrypt(t, ua, auth, a); !bytes.Equal(got, msg) {
		t.Fatalf("read back %q", got)
	}
}

func TestOnlyPushServicesOfKnownBrowsersAreAccepted(t *testing.T) {
	ua, _ := ecdh.P256().GenerateKey(nil)
	good := Subscription{P256dh: base64.RawURLEncoding.EncodeToString(ua.PublicKey().Bytes()), Auth: "MDEyMzQ1Njc4OWFiY2RlZg"}
	for _, e := range []string{"https://web.push.apple.com/QAbc", "https://fcm.googleapis.com/fcm/send/x", "https://updates.push.services.mozilla.com/wpush/v2/x"} {
		s := good
		s.Endpoint = e
		if err := s.Check(); err != nil {
			t.Errorf("%s: %v", e, err)
		}
	}
	for _, e := range []string{"http://web.push.apple.com/x", "https://10.0.0.1/x", "https://localhost/x", "https://evil-push.apple.com.example.com/x",
		"https://push.apple.com.evil.net/x", "https://user@web.push.apple.com/x", "", "web.push.apple.com/x"} {
		s := good
		s.Endpoint = e
		if s.Check() == nil {
			t.Errorf("%q was accepted", e)
		}
	}
	s := good
	s.Endpoint, s.Auth = "https://web.push.apple.com/x", "c2hvcnQ"
	if s.Check() == nil {
		t.Error("a short secret was accepted")
	}
	s.Auth, s.P256dh = good.Auth, "BAAA"
	if s.Check() == nil {
		t.Error("a key that is no point was accepted")
	}
}

func TestThePushTokenIsSignedForThatPushServiceOnly(t *testing.T) {
	key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Unix(1800000000, 0)
	h, err := Authorization(key, "https://web.push.apple.com/QAbc/def", "https://mac.example.ts.net:9443", exp)
	if err != nil {
		t.Fatal(err)
	}
	token, pub, ok := strings.Cut(strings.TrimPrefix(h, "vapid t="), ", k=")
	if !ok || !strings.HasPrefix(h, "vapid t=") {
		t.Fatalf("header %q", h)
	}
	if want, _ := PublicKey(key); pub != want {
		t.Fatal("the header names another key")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token %q", token)
	}
	var claims map[string]any
	_ = json.Unmarshal(unb64(t, parts[1]), &claims)
	if claims["aud"] != "https://web.push.apple.com" || claims["sub"] != "https://mac.example.ts.net:9443" || claims["exp"] != float64(exp.Unix()) {
		t.Fatalf("claims %v", claims)
	}
	k, _ := parseKey(key)
	sig := unb64(t, parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(sig) != 64 || !ecdsa.Verify(&k.PublicKey, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("the token's signature does not verify")
	}
}
