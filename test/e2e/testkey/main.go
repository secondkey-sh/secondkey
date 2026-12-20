// Command testkey is a software passkey for the end-to-end test. It talks to the front end over
// HTTP exactly as the browser pages do, so the test exercises the real approval path.
//
// It is a test tool. A passkey that lives in a file and never asks its user anything defeats
// the point of the product; never enrol one on a real broker.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"

	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/passkey/softkey"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

type tool struct {
	base  string
	key   *softkey.Key
	http  *http.Client
	noBox bool
}

func main() {
	base := flag.String("url", "http://localhost:8443", "front end URL, also used as the passkey's origin")
	keyFile := flag.String("key", "testkey.json", "where the software passkey is kept")
	dur := flag.String("for", "", "duration")
	agent := flag.String("agent", "", "open: agent")
	usr := flag.String("user", "", "open: user")
	hosts := flag.String("hosts", "", "open: hosts, comma separated")
	note := flag.String("note", "", "open: note")
	keyName := flag.String("keyname", "", "open: unlock this enclave key instead of opening a session")
	noBox := flag.Bool("no-box", false, "behave like a passkey that cannot derive a secret, so keys' passwords stay with the broker")
	codeFile := flag.String("code-file", "", "addpasskey: a file holding the console's one-time code")
	phoneCode := flag.String("code", "", "allowphone, rmphone: the phone's code, as the page shows it")
	keep := flag.String("keep", "", "confirm: who keeps the other half of the password, passkeys or broker (the page chooses passkeys)")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: testkey [flags] enrol LINK | approve ID | deny ID | revoke ID | open | confirm KEY | handover KEY | hold KEY | addpasskey | allowphone NAME | rmphone NAME | check | addhosts TEXT | rmhost NAME | cookie | get PATH | forge ID | legacy signer|passkeys KEY STATE-DIR AGENT-HOME")
		flag.PrintDefaults()
	}
	flag.Parse()
	args := flag.Args()
	if len(args) == 0 {
		flag.Usage()
		os.Exit(2)
	}
	jar, _ := cookiejar.New(nil)
	t := &tool{base: strings.TrimRight(*base, "/"), http: &http.Client{Jar: jar}, noBox: *noBox}
	u, err := url.Parse(t.base)
	check(err)
	rp := passkey.RP{ID: u.Hostname(), Origin: u.Scheme + "://" + u.Host}

	arg := func() string {
		if len(args) != 2 {
			flag.Usage()
			os.Exit(2)
		}
		return args[1]
	}
	if args[0] == "enrol" {
		t.key = softkey.New(rp)
		link := arg()
		token := link[strings.LastIndex(link, "/")+1:]
		var ch wire.UIChallenge
		check(t.post("/ui/enrol/begin", wire.UIRequest{EnrolToken: token}, &ch))
		var done map[string]string
		check(t.post("/ui/enrol/finish", wire.UIRequest{
			EnrolToken: token, ChallengeID: ch.ChallengeID, Attestation: t.key.Register(decode(ch)),
		}, &done))
		check(os.WriteFile(*keyFile, t.key.Marshal(), 0o600))
		fmt.Println(done["fingerprint"])
		return
	}

	b, err := os.ReadFile(*keyFile)
	check(err)
	t.key, err = softkey.Unmarshal(b)
	check(err)
	t.key.RP = rp
	if args[0] == "legacy" {
		// Turns a key back into how a SecondKey from before the split kept it, for the test of
		// the upgrade. Run with the signer stopped. Works on files, never on a real broker's.
		if len(args) != 5 {
			flag.Usage()
			os.Exit(2)
		}
		check(t.legacy(args[1], args[2], args[3], args[4]))
		return
	}
	check(t.signin())

	switch args[0] {
	case "approve":
		check(t.act(wire.UIRequest{Action: "approve", ID: arg(), Duration: *dur}))
	case "deny":
		check(t.act(wire.UIRequest{Action: "deny", ID: arg()}))
	case "revoke":
		check(t.act(wire.UIRequest{Action: "revoke", ID: arg()}))
	case "open":
		if *keyName != "" {
			check(t.act(wire.UIRequest{Action: "open", Key: *keyName, Duration: *dur, Note: *note}))
			break
		}
		check(t.act(wire.UIRequest{Action: "open", Agent: *agent, User: *usr, Hosts: strings.Split(*hosts, ","), Duration: *dur, Note: *note}))
	case "confirm":
		check(t.confirm(arg(), *keep))
	case "handover":
		check(t.act(wire.UIRequest{Action: "seal_key", ID: arg()}))
	case "hold":
		check(t.act(wire.UIRequest{Action: "hold_key", ID: arg()}))
	case "addpasskey":
		// The console's code is read from a file, as a person would read it off the screen;
		// with no file, the page is asked without one.
		code := ""
		if *codeFile != "" {
			b, err := os.ReadFile(*codeFile)
			check(err)
			code = strings.TrimSpace(string(b))
		}
		var out map[string]string
		check(t.actOut(wire.UIRequest{Action: "add_passkey", Code: code}, &out))
		fmt.Println(t.base + "/passkeys/add/" + out["enrol_token"])
	case "allowphone":
		check(t.act(wire.UIRequest{Action: "allow_phone", ID: arg(), Code: *phoneCode}))
	case "rmphone":
		check(t.act(wire.UIRequest{Action: "remove_phone", ID: arg(), Code: *phoneCode}))
	case "dismiss":
		check(t.act(wire.UIRequest{Action: "dismiss_finding", ID: arg()}))
	case "addpush":
		// A browser's push subscription, as JSON, the way the page sends it.
		check(t.act(wire.UIRequest{Action: "add_push", Text: arg()}))
	case "check":
		check(t.post("/ui/hosts/check", nil, nil))
	case "cookie":
		// The sign-in cookie, for a test browser to look at the pages. A test tool's convenience:
		// it is a session of the software passkey, which no real broker has enrolled.
		for _, c := range t.http.Jar.Cookies(u) {
			fmt.Printf("%s=%s\n", c.Name, c.Value)
		}
	case "addhosts":
		check(t.act(wire.UIRequest{Action: "add_hosts", Key: *keyName, Text: arg()}))
	case "rmkey":
		check(t.act(wire.UIRequest{Action: "remove_key", ID: arg()}))
	case "rmhost":
		check(t.act(wire.UIRequest{Action: "remove_host", Key: *keyName, ID: arg()}))
	case "get":
		res, err := t.http.Get(t.base + arg())
		check(err)
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		os.Stdout.Write(body)
		if res.StatusCode >= 400 {
			os.Exit(1)
		}
	case "forge":
		// What a front end could try on its own: finish an approval with a signature that is
		// valid, from the real passkey, but made for something else (a sign-in).
		var signinCh, actCh wire.UIChallenge
		check(t.post("/ui/signin/begin", nil, &signinCh))
		check(t.post("/ui/act/begin", wire.UIRequest{Action: "approve", ID: arg()}, &actCh))
		check(t.post("/ui/act/finish", wire.UIRequest{ChallengeID: actCh.ChallengeID, Assertion: t.key.Assert(decode(signinCh))}, nil))
	default:
		flag.Usage()
		os.Exit(2)
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "testkey:", err)
		os.Exit(1)
	}
}

func decode(ch wire.UIChallenge) []byte {
	b, err := base64.RawURLEncoding.DecodeString(ch.Challenge)
	check(err)
	return b
}

func (t *tool) post(path string, in, out any) error {
	body, _ := json.Marshal(in)
	if in == nil {
		body = []byte("{}")
	}
	res, err := t.http.Post(t.base+path, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode >= 400 {
		var eb wire.ErrorBody
		_ = json.Unmarshal(raw, &eb)
		return errors.New(eb.Error)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (t *tool) signin() error {
	var ch wire.UIChallenge
	if err := t.post("/ui/signin/begin", nil, &ch); err != nil {
		return err
	}
	if ch.Salt != "" {
		return errors.New("the sign-in asks the passkey for its secret; it must not")
	}
	return t.post("/ui/signin/finish", wire.UIRequest{ChallengeID: ch.ChallengeID, Assertion: t.key.Assert(decode(ch))}, nil)
}

func (t *tool) act(in wire.UIRequest) error { return t.actOut(in, nil) }

// confirm confirms a new key under the code the page shows for it, as the page does.
func (t *tool) confirm(key, keep string) error {
	res, err := t.http.Get(t.base + "/")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	page, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	code, err := softkey.ConfirmCode(string(page), key)
	if err != nil {
		return err
	}
	return t.act(wire.UIRequest{Action: "confirm_key", ID: key, Code: code, Keep: keep})
}

// actOut does what the page does for one action: the passkey signs, derives its secret where
// the action needs it, and releases a half kept with passkeys (softkey.Page).
func (t *tool) actOut(in wire.UIRequest, out any) error {
	var ch wire.UIChallenge
	if err := t.post("/ui/act/begin", in, &ch); err != nil {
		return err
	}
	signed, err := t.key.Page(ch, t.noBox)
	if err != nil {
		return err
	}
	clear(signed.Opened)
	return t.post("/ui/act/finish", wire.UIRequest{ChallengeID: ch.ChallengeID, Assertion: signed.Assertion, Box: signed.Box, Sealed: signed.Sealed}, out)
}

// legacy rewrites a split key in the signer's state file the way an older SecondKey kept it:
// "signer" keeps the whole password; "passkeys" keeps it only as a copy locked the first way to
// this passkey. The agent's half is removed, as an older agent never had one.
func (t *tool) legacy(mode, key, stateDir, agentHome string) error {
	b64 := base64.StdEncoding
	path := stateDir + "/state.json"
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var st map[string]any
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	keys, _ := st["keys"].(map[string]any)
	ek, _ := keys[key].(map[string]any)
	if ek["split"] != true {
		return errors.New("the key must be split to begin with")
	}
	// The broker's half: from the signer, or from this passkey's copy, which it can open.
	secretB64, _ := ek["secret"].(string)
	brokerHalf, err := b64.DecodeString(secretB64)
	if secretB64 == "" {
		wrapped, _ := ek["wrapped"].(map[string]any)
		copyB64, _ := wrapped[t.key.Code()].(string)
		box, _ := b64.DecodeString(copyB64)
		pair, perr := sealbox.KeyFromSecret(t.key.PRF([]byte(wire.PRFSalt(key))))
		if perr != nil {
			return perr
		}
		brokerHalf, err = sealbox.Open(pair, wire.HalfInfo(key), box)
	}
	if err != nil || len(brokerHalf) != 32 {
		return errors.New("cannot get the broker's half of the key")
	}
	halfPath := agentHome + "/keys/" + key + ".half"
	agentHalf, err := os.ReadFile(halfPath)
	if err != nil || len(agentHalf) != 32 {
		return errors.New("no agent half")
	}
	password := make([]byte, 32)
	for i := range password {
		password[i] = brokerHalf[i] ^ agentHalf[i]
	}
	delete(ek, "split")
	delete(ek, "wrapped")
	switch mode {
	case "signer":
		ek["secret"] = b64.EncodeToString(password)
	case "passkeys":
		pair, err := sealbox.KeyFromSecret(t.key.PRF([]byte(wire.PRFSaltV1)))
		if err != nil {
			return err
		}
		box, err := sealbox.Seal(pair.PublicKey().Bytes(), wire.WrapInfo(key), password)
		if err != nil {
			return err
		}
		delete(ek, "secret")
		ek["wrapped"] = map[string]string{t.key.Code(): b64.EncodeToString(box)}
		approvers, _ := st["approvers"].(map[string]any)
		for _, list := range approvers {
			for _, p := range list.([]any) {
				pk := p.(map[string]any)
				if id, _ := pk["id"].(string); id == b64.EncodeToString(t.key.ID) {
					pk["box_key"] = b64.EncodeToString(pair.PublicKey().Bytes())
					delete(pk, "box_keys")
				}
			}
		}
	default:
		return errors.New("mode is signer or passkeys")
	}
	clear(password)
	out, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		return err
	}
	return os.Remove(halfPath)
}
