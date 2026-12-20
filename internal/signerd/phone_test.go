package signerd

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/phone/softphone"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// A phone is paired from the console, which only root reaches, and calls through the front
// end's socket, in frames the front end cannot read. Neither socket can do the other's part,
// and neither allows the phone: only a passkey does.
func TestAPhoneIsPairedAtTheConsoleAndCallsThroughTheFrontSocketWhichCannotPairOne(t *testing.T) {
	core := open(t)
	// Socket paths are short on macOS.
	dir, err := os.MkdirTemp("", "sk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go Serve(ctx, core, dir, "")
	front, admin := filepath.Join(dir, FrontSocket), filepath.Join(dir, AdminSocket)
	for i := 0; ; i++ {
		if _, err := os.Stat(admin); err == nil {
			break
		}
		if i > 200 {
			t.Fatal("the signer's sockets did not appear")
		}
		time.Sleep(10 * time.Millisecond)
	}
	call := func(socket string, req *wire.RPCRequest) *wire.RPCResponse {
		t.Helper()
		resp, err := Call(ctx, socket, req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// The front end, taken over, gets no pairing code.
	for _, req := range []*wire.RPCRequest{
		{Op: "phone.pair", Args: map[string]string{"name": "iphone"}},
		{Op: "ui", Args: map[string]string{"op": "phone.pair"}, Payload: []byte(`{"id":"iphone"}`)},
		{Op: "admin", Args: map[string]string{"op": "phone.pair", "name": "iphone"}},
	} {
		if resp := call(front, req); resp.Status == 200 {
			t.Errorf("the front end's socket answered %s %v with a pairing code: %s", req.Op, req.Args, resp.Body)
		}
	}

	// Nor does the console, before a passkey exists that could allow the phone.
	if resp := call(admin, &wire.RPCRequest{Op: "phone.pair", Args: map[string]string{"name": "iphone"}}); resp.Status == 200 || !strings.Contains(string(resp.Body), "Enrol a passkey first") {
		t.Errorf("a pairing code with no passkey enrolled: %d %s", resp.Status, resp.Body)
	}
	enrol(t, core, "ivan")

	resp := call(admin, &wire.RPCRequest{Op: "phone.pair", Args: map[string]string{"name": "iphone", "url": "https://mini.example.ts.net"}})
	var code wire.PhonePairing
	if resp.Status != 200 || json.Unmarshal(resp.Body, &code) != nil || code.URL != "https://mini.example.ts.net" || len(code.Token) == 0 {
		t.Fatalf("pairing code: %d %s", resp.Status, resp.Body)
	}
	if resp := call(admin, &wire.RPCRequest{Op: "phone.pair", Args: map[string]string{"name": "ipad", "url": "javascript:alert(1)"}}); resp.Status == 200 {
		t.Error("a pairing code for an address that is no address")
	}
	pair, err := softphone.ParseLink(code.Link())
	if err != nil {
		t.Fatal(err)
	}
	p, err := softphone.New(pair)
	if err != nil {
		t.Fatal(err)
	}
	// What the front end does with a frame: hand it to the signer and bring the answer back.
	p.Send = func(frame []byte) ([]byte, error) {
		payload, _ := json.Marshal(wire.PhoneFrame{Frame: frame})
		resp, err := Call(ctx, front, &wire.RPCRequest{Op: "phone", Payload: payload})
		if err != nil {
			return nil, err
		}
		var out wire.PhoneFrame
		if resp.Status != 200 || json.Unmarshal(resp.Body, &out) != nil {
			return nil, errors.New(string(resp.Body))
		}
		return out.Frame, nil
	}
	if _, err := p.Enrol(pair.Token); err != nil {
		t.Fatalf("pair: %v", err)
	}
	if st, err := p.Status(); err != nil || st.Allowed || st.FullCode != p.Code() {
		t.Fatalf("status: %+v %v", st, err)
	}

	// The console lists it and can take it away. It has no way to allow it or to approve as it.
	resp = call(admin, &wire.RPCRequest{Op: "phone.list"})
	var phones []wire.UIPhone
	if json.Unmarshal(resp.Body, &phones) != nil || len(phones) != 1 || phones[0].Name != "iphone" || phones[0].Code != p.Code() || phones[0].Allowed {
		t.Fatalf("the console lists %s", resp.Body)
	}
	for _, op := range []string{"phone.allow", "phone.approve", "phone.trust", "allow_phone"} {
		if resp := call(admin, &wire.RPCRequest{Op: op, Args: map[string]string{"name": "iphone", "id": "iphone"}}); resp.Status != 400 {
			t.Errorf("console op %q: %d, want 400", op, resp.Status)
		}
	}
	if resp := call(admin, &wire.RPCRequest{Op: "phone.remove", Args: map[string]string{"name": "iphone"}}); resp.Status != 200 {
		t.Fatalf("remove: %d %s", resp.Status, resp.Body)
	}
	if _, err := p.Status(); softphone.StatusOf(err) != 401 {
		t.Errorf("a removed phone's call: %v", err)
	}
}

// The front end may ask how many of each sort wait, to take a phone's notification back, and is
// told numbers and nothing else.
func TestTheFrontSocketSaysHowManyWaitAsNumbersOnly(t *testing.T) {
	core := open(t)
	dir, err := os.MkdirTemp("", "sk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go Serve(ctx, core, dir, "")
	front := filepath.Join(dir, FrontSocket)
	for i := 0; ; i++ {
		if _, err := os.Stat(front); err == nil {
			break
		}
		if i > 200 {
			t.Fatal("the signer's sockets did not appear")
		}
		time.Sleep(10 * time.Millisecond)
	}
	resp, err := Call(ctx, front, &wire.RPCRequest{Op: "waiting"})
	if err != nil || resp.Status != 200 {
		t.Fatalf("waiting: %v %+v", err, resp)
	}
	var got map[string]any
	if err := json.Unmarshal(resp.Body, &got); err != nil {
		t.Fatal(err)
	}
	for k, v := range got {
		if _, ok := v.(float64); !ok {
			t.Errorf("%s is %v, not a number", k, v)
		}
	}
	if len(got) != 4 {
		t.Errorf("the front end is told %s", resp.Body)
	}
}
