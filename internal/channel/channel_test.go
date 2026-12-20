package channel

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/secondkey-sh/secondkey/internal/sealbox"
)

type device struct {
	key *ecdsa.PrivateKey
	pub []byte
}

func newDevice(t *testing.T) *device {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := k.PublicKey.Bytes()
	return &device{key: k, pub: pub}
}

// call is one signed call with a fresh nonce and reply key.
func (d *device) call(t *testing.T, op string, body []byte) (*Request, func([]byte) (*Reply, error)) {
	t.Helper()
	nonce := make([]byte, 16)
	rand.Read(nonce)
	reply, _ := sealbox.NewKey()
	r := &Request{Phone: "iphone", Op: op, Body: body, Time: 1790000000, Nonce: hex.EncodeToString(nonce), Reply: reply.PublicKey().Bytes()}
	d.sign(r)
	return r, func(frame []byte) (*Reply, error) { return OpenReply(reply, r.Nonce, frame) }
}

func (d *device) sign(r *Request) {
	digest := sha256.Sum256(r.SigningBytes())
	r.Signature, _ = ecdsa.SignASN1(rand.Reader, d.key, digest[:])
}

func TestACallIsReadOnlyByTheSignerAndItsAnswerOnlyByThePhoneThatCalled(t *testing.T) {
	signer, _ := sealbox.NewKey()
	d := newDevice(t)
	req, open := d.call(t, "list", []byte(`{"wait":30}`))
	frame, err := SealRequest(signer.PublicKey().Bytes(), req)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(frame, []byte("iphone")) || bytes.Contains(frame, []byte("list")) {
		t.Fatal("what carries the frame can read who calls, or what for")
	}
	stranger, _ := sealbox.NewKey()
	if _, err := OpenRequest(stranger, frame); err == nil {
		t.Fatal("another key than the signer's opens the call")
	}
	got, err := OpenRequest(signer, frame)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(d.pub, got); err != nil || got.Op != "list" || string(got.Body) != `{"wait":30}` {
		t.Fatalf("the signer reads %+v: %v", got, err)
	}

	answer, err := SealReply(got, &Reply{Status: 200, Body: json.RawMessage(`{"requests":[]}`)})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(answer, []byte("requests")) {
		t.Fatal("what carries the answer can read it")
	}
	reply, err := open(answer)
	if err != nil || reply.Status != 200 || string(reply.Body) != `{"requests":[]}` {
		t.Fatalf("the phone reads %+v: %v", reply, err)
	}

	// The answer to one call is not the answer to another, even of the same phone.
	_, openOther := d.call(t, "list", nil)
	if _, err := openOther(answer); err == nil {
		t.Error("the answer opens as the answer to another call")
	}
	// Nor under another nonce with the same reply key: an answer cannot be kept and replayed.
	replyKey, _ := sealbox.NewKey()
	a := &Request{Nonce: "00112233445566778899aabbccddeeff", Reply: replyKey.PublicKey().Bytes()}
	sealed, _ := SealReply(a, &Reply{Status: 200})
	if _, err := OpenReply(replyKey, "ffeeddccbbaa99887766554433221100", sealed); err == nil {
		t.Error("an answer opens under another call's nonce")
	}
	// Whoever carries the frames cannot make an answer: it never saw the reply key.
	forged, _ := SealReply(&Request{Nonce: req.Nonce, Reply: stranger.PublicKey().Bytes()}, &Reply{Status: 200})
	if _, err := open(forged); err == nil {
		t.Error("an answer sealed to another key opens")
	}
	if _, err := open(bytes.Repeat([]byte{1}, MaxFrame+1)); err == nil {
		t.Error("an answer longer than a frame was read")
	}
}

func TestACallChangedAfterItWasSignedOrSignedByAnotherKeyDoesNotVerify(t *testing.T) {
	d := newDevice(t)
	req, _ := d.call(t, "approve", []byte(`{"id":"0123456789ab"}`))
	if err := Verify(d.pub, req); err != nil {
		t.Fatal(err)
	}
	if err := Verify(newDevice(t).pub, req); err == nil {
		t.Error("another phone's device key verifies the call")
	}
	mine, _ := sealbox.NewKey()
	for what, change := range map[string]func(*Request){
		"the phone's name": func(r *Request) { r.Phone = "ipad" },
		"what it asks":     func(r *Request) { r.Op = "deny" },
		"the body":         func(r *Request) { r.Body = []byte(`{"id":"ba9876543210"}`) },
		"the time":         func(r *Request) { r.Time++ },
		"the nonce":        func(r *Request) { r.Nonce = "00112233445566778899aabbccddeeff" },
		// Or the answer would go to whoever changed it.
		"the key the answer goes to": func(r *Request) { r.Reply = mine.PublicKey().Bytes() },
	} {
		changed := *req
		change(&changed)
		if err := Verify(d.pub, &changed); err == nil {
			t.Errorf("a call with %s changed still verifies", what)
		}
	}
	for _, key := range [][]byte{nil, d.pub[:64], append([]byte{2}, d.pub[1:]...), bytes.Repeat([]byte{4}, 65)} {
		if err := Verify(key, req); err == nil {
			t.Errorf("verified against %x, which is no key", key)
		}
	}
	// Text cannot move between the name and the call.
	a := &Request{Phone: "a\nb", Op: "c", Nonce: req.Nonce, Reply: req.Reply}
	b := &Request{Phone: "a", Op: "b\nc", Nonce: req.Nonce, Reply: req.Reply}
	if bytes.Equal(a.SigningBytes(), b.SigningBytes()) {
		t.Error("a line break moved between the phone's name and the call without changing what is signed")
	}
}

func TestOddFramesAreNotRead(t *testing.T) {
	signer, _ := sealbox.NewKey()
	d := newDevice(t)
	seal := func(change func(*Request)) []byte {
		req, _ := d.call(t, "list", nil)
		change(req)
		frame, err := SealRequest(signer.PublicKey().Bytes(), req)
		if err != nil {
			t.Fatal(err)
		}
		return frame
	}
	notJSON, _ := sealbox.Seal(signer.PublicKey().Bytes(), requestInfo, []byte("hello"))
	asReply, _ := sealbox.Seal(signer.PublicKey().Bytes(), replyInfo+"00112233445566778899aabbccddeeff", []byte(`{"op":"list"}`))
	for what, frame := range map[string][]byte{
		"nothing":                      nil,
		"a frame too long":             bytes.Repeat([]byte{1}, MaxFrame+1),
		"no call inside":               notJSON,
		"an answer sent as a call":     asReply,
		"no key for the answer":        seal(func(r *Request) { r.Reply = nil }),
		"a short key for the answer":   seal(func(r *Request) { r.Reply = r.Reply[:31] }),
		"a short nonce":                seal(func(r *Request) { r.Nonce = "0011" }),
		"a nonce that is not a number": seal(func(r *Request) { r.Nonce = "zz112233445566778899aabbccddeeff" }),
		"a long nonce":                 seal(func(r *Request) { r.Nonce = hex.EncodeToString(bytes.Repeat([]byte{1}, 40)) }),
		"no call named":                seal(func(r *Request) { r.Op = "" }),
	} {
		if _, err := OpenRequest(signer, frame); err == nil {
			t.Errorf("%s was read as a call", what)
		}
	}
}
