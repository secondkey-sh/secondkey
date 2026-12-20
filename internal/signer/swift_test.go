package signer

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/channel"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// The iPhone app is closed source, but what it speaks and signs is the Swift package in
// swift/SecondKeyProtocol, which is open. This builds that package with a scripted phone
// (Sources/phone-interop) and runs it against the signer: pairing, the list, the keys and the
// Activity, a lock with a tap, an approval of a key the signer keeps and of one kept only with passkeys, a
// denial, a shorter time, fewer servers (and none that was not asked). Then the test plays a
// signer that hands over another text to sign, one from before a phone could choose servers,
// read keys or lock them, and one that is not the signer at all: the package must sign nothing and take no
// answer. The two sides cannot drift apart without this failing.
func TestTheSwiftPackageTheAppIsBuiltOnSpeaksToTheSignerAndSignsOnlyWhatItShows(t *testing.T) {
	swiftc, err := exec.LookPath("swiftc")
	if err != nil {
		t.Skip("swiftc is not installed; the phone's Swift side is not checked")
	}
	pkg := "../../swift/SecondKeyProtocol/Sources/"
	sources, _ := filepath.Glob(pkg + "SecondKeyProtocol/*.swift")
	if len(sources) == 0 {
		t.Fatal("the Swift package is not where this test looks for it")
	}
	bin := filepath.Join(t.TempDir(), "phone-interop")
	if out, err := exec.Command(swiftc, append([]string{"-o", bin, pkg + "phone-interop/main.swift"}, sources...)...).CombinedOutput(); err != nil {
		t.Fatalf("the Swift package does not build: %v\n%s", err, out)
	}

	f := setup(t)
	secret := f.readyKey("fleet")
	code, err := f.core.PhonePair("iphone", "")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, code.Link())
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stuck := time.AfterFunc(2*time.Minute, func() { cmd.Process.Kill() })
	defer stuck.Stop()
	defer cmd.Process.Kill()

	// ask is an unlock as the local agent asks for one, with a reason that tells them apart.
	ask := func(key, dur, reason string) (wire.RequestView, []byte, func([]byte, string) ([]byte, error)) {
		t.Helper()
		priv, _ := sealbox.NewKey()
		var v wire.RequestView
		if status := f.call("POST", "/v1/requests", wire.RequestCreate{
			Mode: "key", Key: key, Duration: dur, Reason: reason, Recipient: b64.EncodeToString(priv.PublicKey().Bytes()),
		}, &v); status != 200 && status != 202 {
			t.Fatalf("unlock %s (%s): %d", key, reason, status)
		}
		return v, priv.PublicKey().Bytes(), func(box []byte, info string) ([]byte, error) { return sealbox.Open(priv, info, box) }
	}

	var (
		mode      string // "", "tamper", "old", "older" or "impostor": who answers the phone's frames
		boxKey    []byte // the phone's box key, as it said
		phone     string // its code
		v         wire.RequestView
		recip     []byte
		open      func([]byte, string) ([]byte, error)
		split     *splitKey
		half      []byte
		tampered  string
		askedHash []byte
		said      []string

		approvesSent int // at the older signer
	)
	carry := func(frame []byte) []byte {
		switch mode {
		case "tamper":
			// A signer, or whoever sits where it sits, that hands over another text to sign:
			// for the same request, with one more server in it.
			req, err := channel.OpenRequest(f.core.phoneBox, frame)
			if err != nil {
				t.Fatal(err)
			}
			status, body := f.core.phoneCall(context.Background(), req)
			if ch, ok := body.(wire.TouchIDChallenge); ok && req.Op == "challenge" {
				var ask wire.PhoneChallengeAsk
				json.Unmarshal(req.Body, &ask)
				r := f.core.st.Requests[tampered]
				facts := requestFacts(r)
				if len(ask.Hosts) > 0 {
					// Fewer servers were chosen; the text is for all of them.
					ch.Intent = wire.ApproveIntent("approve", r.ID, requestHash(r), r.Duration, nil)
				} else {
					facts.Hosts = append([]string{"pve1"}, facts.Hosts...)
					ch.Intent = wire.ApproveIntent("approve", r.ID, wire.RequestHash(facts), r.Duration, nil)
				}
				body = ch
			}
			raw, _ := json.Marshal(body)
			out, _ := channel.SealReply(req, &channel.Reply{Status: status, Body: raw})
			return out
		case "old":
			// A signer from before a phone could choose servers: it takes a challenge's body as
			// it was then, and refuses any field it does not know, as signers do.
			req, err := channel.OpenRequest(f.core.phoneBox, frame)
			if err != nil {
				t.Fatal(err)
			}
			status, body := 0, any(nil)
			var before struct {
				ID      string `json:"id"`
				Seconds int64  `json:"seconds,omitempty"`
				Deny    bool   `json:"deny,omitempty"`
			}
			if err := decodeStrict(req.Body, &before); req.Op == "challenge" && err != nil {
				status, body = 400, errBody("bad request body: %v", err)
			} else if req.Op == "keys" || req.Op == "activity" || req.Op == "lock" {
				// Nor could a phone read the keys or the Activity there, or lock a key.
				status, body = 404, errBody("a phone cannot ask for that")
			} else {
				status, body = f.core.phoneCall(context.Background(), req)
			}
			raw, _ := json.Marshal(body)
			out, _ := channel.SealReply(req, &channel.Reply{Status: status, Body: raw})
			return out
		case "older":
			// A signer from before the key for one copy: it takes an approval as it was then.
			req, err := channel.OpenRequest(f.core.phoneBox, frame)
			if err != nil {
				t.Fatal(err)
			}
			if req.Op == "approve" {
				approvesSent++
			}
			var before struct {
				ID     string     `json:"id"`
				Proof  wire.Proof `json:"proof"`
				Answer []byte     `json:"answer,omitempty"`
			}
			status, body := 0, any(nil)
			if err := decodeStrict(req.Body, &before); req.Op == "approve" && err != nil {
				status, body = 400, errBody("bad request body: %v", err)
			} else {
				status, body = f.core.phoneCall(context.Background(), req)
			}
			raw, _ := json.Marshal(body)
			out, _ := channel.SealReply(req, &channel.Reply{Status: status, Body: raw})
			return out
		case "impostor":
			// Somebody who carries the frames and cannot read them: any answer of theirs is
			// sealed to a key that is not the call's.
			other, _ := sealbox.NewKey()
			out, _ := channel.SealReply(&channel.Request{Nonce: "00112233445566778899aabbccddeeff", Reply: other.PublicKey().Bytes()},
				&channel.Reply{Status: 200, Body: json.RawMessage(`{"requests":[],"have":""}`)})
			return out
		}
		out, err := f.carry(frame)
		if err != nil {
			t.Fatalf("the signer did not open the Swift package's frame: %v", err)
		}
		return out
	}
	steps := map[string]func(){
		"allow": func() {
			if status := f.act(wire.UIRequest{Action: "allow_phone", ID: "iphone", Code: phone}); status != 200 {
				t.Fatalf("allow: %d", status)
			}
			v, recip, open = ask("fleet", "", "the first")
		},
		"copy": func() {
			// A key kept only with passkeys, with a copy of its half locked to the phone's box key.
			split = f.createSplit("crown")
			if status, _ := f.pageAct(f.key, f.token, wire.UIRequest{Action: "seal_key", ID: "crown"}); status != 200 {
				t.Fatalf("hand over: %d", status)
			}
			id, _, _ := f.unlockAndGet(split, f.key, f.token)
			if status := f.resplitWith(split, id, phoneCopy(t, boxKey, "iphone", "crown", &half)); status != 200 {
				t.Fatalf("halves with the phone's copy: %d", status)
			}
			f.call("DELETE", "/v1/requests/"+id, nil, nil)
			v, recip, open = ask("crown", "", "kept with passkeys")
		},
		"deny":    func() { v, recip, open = ask("fleet", "", "to be denied") },
		"shorter": func() { v, recip, open = ask("fleet", "2h", "for a shorter time") },
		"fewer": func() {
			v, recip, open = ask("fleet", "", "on fewer servers")
			askedHash = requestHash(f.core.st.Requests[v.ID])
		},
		"widen":  func() { mode, tampered = "tamper", v.ID },
		"old":    func() { mode = "old" },
		"older":  func() { mode = "older" },
		"honest": func() { mode = "" },
		"tamper": func() {
			v, recip, open = ask("crown", "", "another text to sign")
			mode, tampered = "tamper", v.ID
		},
		"numbers": func() {
			// A key to confirm, a certificate request and a login without an unlock: none is
			// the phone's to answer, and it is told how many of each.
			if _, status := f.makeKey("fleet", true); status != 200 {
				t.Fatalf("a new key for fleet: %d", status)
			}
			f.request("session", "root", "", "vm1")
			f.core.mu.Lock()
			f.core.st.Findings = append(f.core.st.Findings, &Found{Finding: wire.Finding{ID: "f1", Kind: "outside", Key: "fleet", Host: "vm1", Time: f.clock}})
			f.core.mu.Unlock()
		},
		"impostor": func() { mode = "impostor" },
		"remove":   func() { mode = "" },
	}
	told := 0
	// heard checks what the phone says it did against what the signer has.
	heard := func(words []string) {
		switch words[0] {
		case "code":
			pub, _ := b64.DecodeString(words[2])
			boxKey, _ = b64.DecodeString(words[3])
			phone = words[1]
			if p := f.core.st.Phones["iphone"]; p == nil || p.code() != phone || wire.TouchIDCode(pub, boxKey) != phone {
				t.Fatalf("the phone shows the code %s, the signer has %+v", phone, p)
			}
		case "allowed":
			if words[1] == "false" {
				if words[3] != "0" {
					t.Fatalf("before a passkey allowed it the phone was told of requests: %v", words)
				}
				// The signer's own word on the way through the relay, read by the package.
				if len(words) != 6 || words[5] != code.Relay+"/v1/mailbox/"+code.Mailbox {
					t.Fatalf("the phone has the way through the relay as %v, the signer as %s %s", words, code.Relay, code.Mailbox)
				}
				return
			}
			r := f.core.st.Requests[v.ID]
			var times []string
			for _, d := range wire.ShorterTimes(r.Duration) {
				times = append(times, strconv.FormatInt(int64(d/time.Second), 10))
			}
			want := []string{"allowed", "true", "request", v.ID, hex.EncodeToString(requestHash(r)), "ready", "true", "times", strings.Join(times, ",")}
			if strings.Join(words, " ") != strings.Join(want, " ") {
				t.Fatalf("the phone has the request as\n  %v\nand the signer as\n  %v", words, want)
			}
		case "approved":
			g := f.core.st.Grants[v.ID]
			if words[1] != v.ID || g == nil || g.Approver != "Face ID on iphone" {
				t.Fatalf("%v, and the grant is %+v", words, g)
			}
			var got wire.RequestView
			f.call("GET", "/v1/requests/"+v.ID, nil, &got)
			sealed, _ := b64.DecodeString(got.Grant.Sealed)
			switch {
			case len(words) == 2:
				// The half the signer keeps, to the request's one-time key.
				if out, err := open(sealed, wire.UnlockInfo(recip, "fleet")); err != nil || !bytes.Equal(out, secret) {
					t.Fatalf("the Mac that asked did not get the key's half: %v", err)
				}
			case words[2] == "ready":
				// The phone's copy, opened with its answer, which only this request's key opens.
				answer, _ := b64.DecodeString(got.Grant.AnswerKey)
				key, err := open(answer, wire.AnswerKeyInfo("ops-agent", "crown", v.ID))
				if err != nil {
					t.Fatalf("the phone's answer does not open with the request's one-time key: %v", err)
				}
				made, err := sealbox.OpenP256Key(key, wire.TouchIDHalfInfo("ops-agent", "crown"), sealed)
				if err != nil || !bytes.Equal(made, half) || !bytes.Equal(xor(made, split.half), split.password) {
					t.Fatalf("the copy and the phone's answer do not make the password: %v", err)
				}
			case words[2] == "for":
				if d := g.End.Sub(g.Start); words[3] != "900" || d != 15*time.Minute {
					t.Fatalf("approved for %v, the grant lasts %s", words, d)
				}
			}
		case "order":
			// The order the package writes servers in is the order Go sorts them in.
			want := []string{"web2", "web10", "web_1", "web.1", "web-1", "Web1", "9web"}
			slices.Sort(want)
			if words[1] != strings.Join(want, ",") {
				t.Fatalf("the Swift package lists fewer servers as %s, Go as %s", words[1], strings.Join(want, ","))
			}
		case "refused-servers-not-asked":
			// Refused before anything was asked: the signer issued no challenge for it.
			if f.core.phoneNonces[phoneNonceKey(words[1], "iphone")] != nil || f.core.st.Requests[words[1]].Status != StatusPending {
				t.Fatal("the Swift package asked to sign for a server the request did not name")
			}
		case "approved-only":
			// The unlock, its signed text and the audit log name the one server chosen.
			g := f.core.st.Grants[v.ID]
			if words[1] != v.ID || g == nil || g.Approver != "Face ID on iphone" || !slices.Equal(g.Hosts, []string{words[2]}) {
				t.Fatalf("%v, and the grant is %+v", words, g)
			}
			in, err := wire.ParseIntent(g.Proof.Intent)
			if err != nil || !in.Only || !slices.Equal(in.Hosts, []string{words[2]}) || !bytes.Equal(in.Hash, askedHash) {
				t.Fatalf("Face ID signed %q (%v), which is not the request as asked on one server", g.Proof.Intent, err)
			}
			var logged bool
			for _, e := range f.events() {
				if e.Event == "approved" && e.Data["request"] == v.ID {
					logged = fmt.Sprint(e.Data["hosts"]) == "["+words[2]+"]"
				}
			}
			if !logged {
				t.Fatal("the audit log does not name only the server approved")
			}
		case "signed-nothing-for-more":
			if f.core.st.Grants[v.ID] != nil || f.core.st.Requests[v.ID].Status != StatusPending {
				t.Fatal("a request was decided for all its servers when one was chosen")
			}
		case "older-mac":
			if approvesSent != 1 || f.core.st.Requests[v.ID].Status != StatusPending || !strings.Contains(words[1], "Update_SecondKey_on_the_Mac") {
				t.Fatalf("at an older Mac the phone sent %d approvals and says %q", approvesSent, words[1])
			}
		case "mac-too-old":
			if f.core.st.Requests[v.ID].Status != StatusPending {
				t.Fatal("a request was decided at a Mac from before fewer servers")
			}
		case "denied":
			if r := f.core.st.Requests[v.ID]; words[1] != v.ID || r.Status != StatusDenied {
				t.Fatalf("%v, and the request is %s", words, r.Status)
			}
		case "numbers":
			if got := strings.Join(words, " "); got != "numbers keys 1 site 1 findings 1 requests 0" {
				t.Fatalf("the Swift package read the list as %q", got)
			}
		case "signed-nothing":
			if f.core.st.Grants[tampered] != nil || f.core.st.Requests[tampered].Status != StatusPending {
				t.Fatal("a request was decided with a text that was changed on the way")
			}
		case "changed-reason-changes-hash":
			if words[1] != "true" {
				t.Fatal("the Swift package hashes a request the same with another reason")
			}
		case "removed":
			if words[1] != "401" || len(f.core.st.Phones) != 0 {
				t.Fatalf("%v, and the signer has %d phones", words, len(f.core.st.Phones))
			}
		case "told":
			told++
			env := map[int]string{1: wire.PushProduction, 2: wire.PushSandbox}[told]
			if p := f.core.st.Phones["iphone"]; p == nil || p.PushAddress != words[1] || p.PushEnv != env || !wire.ValidPushAddress(words[1]) {
				t.Fatalf("%v, and the signer has %+v", words, p)
			}
		case "told-no-more":
			if p := f.core.st.Phones["iphone"]; p == nil || p.PushAddress != "" || p.PushEnv != "" {
				t.Fatalf("the phone wants no notifications, and the signer has %+v", p)
			}
		case "unallowed-reads":
			if strings.Join(words, " ") != "unallowed-reads keys 0 activity 0" {
				t.Fatalf("before a passkey allowed it the phone read %v", words)
			}
		case "keys":
			// The key as the signer has it: unlocked by the phone, until the grant's end.
			g := f.core.st.Grants[v.ID]
			want := []string{"keys", "2", "ops-agent", "ready", "signer", "true", strconv.FormatInt(g.End.Unix(), 10), "Face_ID_on_iphone", "any_program", "true", "vm1,vm2"}
			if len(words) != len(want)+1 || strings.Join(words[:len(want)], " ") != strings.Join(want, " ") || words[len(want)] != f.core.phoneKeysLocked("iphone").Have {
				t.Fatalf("the Swift package read the keys as\n  %v\nthe signer has\n  %v", words, want)
			}
		case "keys-unchanged":
			if words[1] != "true" {
				t.Fatal("the Swift package read the keys otherwise after a wait in which nothing changed")
			}
		case "activity":
			g := f.core.st.Grants[v.ID]
			want := []string{"activity", v.ID, "live", "Face_ID_on_iphone", strconv.FormatInt(int64(g.End.Sub(g.Start)/time.Second), 10), strconv.FormatInt(g.End.Unix(), 10), "true", "fleet"}
			if strings.Join(words, " ") != strings.Join(want, " ") {
				t.Fatalf("the Swift package read the Activity as\n  %v\nthe signer has\n  %v", words, want)
			}
		case "keys-have":
			if len(words) != 2 || words[1] != f.core.phoneKeysLocked("iphone").Have {
				t.Fatalf("the Swift package read the keys' name in the list as %v, the signer has %s", words, f.core.phoneKeysLocked("iphone").Have)
			}
		case "locked":
			// The unlock the phone approved is over, ended by a tap on the phone.
			g := f.core.st.Grants[v.ID]
			if words[1] != "1" || g == nil || !g.Released || f.liveIDs()[v.ID] {
				t.Fatalf("the Swift package locked fleet: %v, and the grant is %+v", words, g)
			}
			var ended string
			for _, e := range f.events() {
				if e.Event == "released" && e.Data["grant"] == v.ID {
					ended, _ = e.Data["by"].(string)
				}
			}
			if ended != wire.PhoneLocker("iphone") {
				t.Fatalf("the audit log says the unlock was ended by %q", ended)
			}
		case "activity-only":
			// Asked for both of the key's servers, given for the one the phone chose.
			if want := []string{"activity-only", v.ID, "vm1,vm2", strings.Join(f.core.st.Grants[v.ID].Hosts, ",")}; strings.Join(words, " ") != strings.Join(want, " ") {
				t.Fatalf("the Swift package read the Activity of an unlock for one server as\n  %v\nwant\n  %v", words, want)
			}
		case "not-a-name", "keys-mac-too-old", "lock-not-a-name", "lock-mac-too-old":
		case "pairing":
			// Both ways, as the pairing code names them.
			if len(words) != 4 || words[2] != code.URL+"/v1/phone" || code.Mailbox == "" || words[3] != code.Relay+"/v1/mailbox/"+code.Mailbox {
				t.Fatalf("the phone read the pairing code as %v; it says %s and %s %s", words, code.URL, code.Relay, code.Mailbox)
			}
		case "took-no-answer":
		default:
			t.Fatalf("the phone says: %s", strings.Join(words, " "))
		}
	}

	lines := bufio.NewScanner(stdout)
	lines.Buffer(make([]byte, 0, 256*1024), 256*1024)
	for lines.Scan() {
		what, rest, _ := strings.Cut(lines.Text(), " ")
		switch what {
		case "frame":
			frame, err := b64.DecodeString(rest)
			if err != nil {
				t.Fatalf("not a frame: %q", rest)
			}
			fmt.Fprintln(stdin, "reply "+b64.EncodeToString(carry(frame)))
		case "wait":
			step := steps[rest]
			if step == nil {
				t.Fatalf("the phone waits for %q, which this test does not know", rest)
			}
			step()
			fmt.Fprintln(stdin, "go")
		case "say":
			said = append(said, strings.Fields(rest)[0])
			heard(strings.Fields(rest))
		default:
			t.Fatalf("the phone stopped: %s\n%s", lines.Text(), stderr.String())
		}
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the phone ended badly: %v\n%s", err, stderr.String())
	}
	want := "pairing code allowed unallowed-reads told told-no-more told allowed approved keys keys-unchanged activity not-a-name keys-have locked lock-not-a-name older-mac approved approved order refused-servers-not-asked signed-nothing-for-more mac-too-old keys-mac-too-old lock-mac-too-old approved-only activity-only denied numbers signed-nothing changed-reason-changes-hash took-no-answer removed"
	if got := strings.Join(said, " "); got != want {
		t.Fatalf("the phone did\n  %s\nwant\n  %s", got, want)
	}
}
