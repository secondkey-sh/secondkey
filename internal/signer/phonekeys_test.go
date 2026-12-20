package signer

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/secondkey-sh/secondkey/internal/channel"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// keyOf is the key a phone is told of by that name.
func keyOf(t *testing.T, keys wire.PhoneKeys, name string) wire.PhoneKey {
	t.Helper()
	for _, k := range keys.Keys {
		if k.Name == name {
			return k
		}
	}
	t.Fatalf("the phone is not told of key %s: %+v", name, keys.Keys)
	return wire.PhoneKey{}
}

func TestAPhoneIsToldOfKeysAndActivityOnlyOnceAPasskeyAllowedIt(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	p := f.pairPhone("iphone")
	_, v, _ := f.unlock("fleet")

	// Paired, with a code root compared, it is still told nothing.
	keys, err := p.Keys("", 0)
	if err != nil || len(keys.Keys) != 0 || keys.Names != nil {
		t.Fatalf("a phone no passkey allowed is told of keys: %+v %v", keys, err)
	}
	act, err := p.Activity("", "")
	if err != nil || len(act.Stories) != 0 || len(act.Keys) != 0 || len(act.Agents) != 0 {
		t.Fatalf("a phone no passkey allowed is told of Activity: %+v %v", act, err)
	}

	f.allowPhone(p)
	keys, err = p.Keys("", 0)
	if err != nil || len(keys.Keys) != 2 {
		t.Fatalf("an allowed phone is told of %+v (%v), want fleet and crown", keys, err)
	}
	if k := keyOf(t, keys, "fleet"); k.Agent != "ops-agent" || k.Status != wire.KeyReady || k.Kept != "signer" || !k.CanApprove || k.Unlocked ||
		!slices.Equal(k.Hosts, []string{"vm1", "vm2"}) || !slices.Equal(k.Users, []string{"root"}) {
		t.Fatalf("fleet is told as %+v", k)
	}
	if k := keyOf(t, keys, "crown"); k.Status != wire.KeyMissing || k.Kept != "" || k.CanApprove {
		t.Fatalf("a key never made is told as %+v", k)
	}
	act, err = p.Activity("", "")
	if err != nil || len(act.Stories) == 0 || act.Stories[0].ID != v.ID || act.Stories[0].Status != "pending" {
		t.Fatalf("the phone's Activity is %+v (%v), want the waiting unlock first", act, err)
	}
	// Reading is not written down: the log holds what changed, and a read changes nothing.
	before := len(f.events())
	p.Keys("", 0)
	p.Activity("", "")
	if after := len(f.events()); after != before {
		t.Errorf("reading wrote %d entries to the audit log", after-before)
	}

	// Removed on the Passkeys page, its calls are refused.
	if status := f.act(wire.UIRequest{Action: "remove_phone", ID: "iphone", Code: p.Code()}); status != 200 {
		t.Fatalf("remove: %d", status)
	}
	_, err = p.Keys("", 0)
	wantStatus(t, "the keys after removal", err, 401)
	_, err = p.Activity("", "")
	wantStatus(t, "the Activity after removal", err, 401)
}

func TestAPhoneSeesAKeyUnlockedUntilWhenForWhichProgramsAndByWhom(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	locked, err := p.Keys("", 0)
	if err != nil {
		t.Fatal(err)
	}

	_, v, _ := f.unlock("fleet")
	w := waiting(t, p)
	if err := p.ApproveFor(&w.Request, 0, []string{"vm1"}); err != nil {
		t.Fatalf("approve: %v", err)
	}
	g := f.core.st.Grants[v.ID]
	keys, err := p.Keys("", 0)
	if err != nil {
		t.Fatal(err)
	}
	k := keyOf(t, keys, "fleet")
	if !k.Unlocked || k.Ends != g.End.Unix() || k.By != "Face ID on iphone" || !slices.Equal(k.Programs, []string{"any program"}) ||
		!slices.Equal(k.Limited, []string{"vm1"}) || k.LastUnlocked != g.Start.Unix() || k.Opened {
		t.Fatalf("an unlocked key is told as %+v; the grant ends %d", k, g.End.Unix())
	}
	if keys.Have == locked.Have {
		t.Fatal("an unlock does not change the keys' name, so a phone that waits would not hear of it")
	}
	// Time passing changes nothing the phone is told: the end is a time, not the seconds left.
	// (Not so long that the Mac would be told as gone.)
	f.clock = f.clock.Add(5 * time.Second)
	if again, _ := p.Keys("", 0); again.Have != keys.Have {
		t.Error("the keys' name changes with the clock alone")
	}

	// A phone that waits hears of the lock.
	done := make(chan wire.PhoneKeys)
	go func() {
		out, err := p.Keys(keys.Have, 20)
		if err != nil {
			t.Error(err)
		}
		done <- out
	}()
	time.Sleep(50 * time.Millisecond)
	if status := f.act(wire.UIRequest{Action: "revoke", ID: v.ID}); status != 200 {
		t.Fatalf("lock: %d", status)
	}
	select {
	case out := <-done:
		if k := keyOf(t, out, "fleet"); k.Unlocked || k.Ends != 0 || k.By != "" || k.LastUnlocked != g.Start.Unix() {
			t.Fatalf("after the lock the key is told as %+v", k)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a phone that waits is not told of the lock")
	}

	// An unlock started on the approval site, not taken up by the Mac yet.
	if status := f.act(wire.UIRequest{Action: "open", Key: "fleet", Duration: "1h"}); status != 200 {
		t.Fatalf("open: %d", status)
	}
	keys, _ = p.Keys("", 0)
	if k := keyOf(t, keys, "fleet"); !k.Opened || k.Unlocked {
		t.Fatalf("a key opened on the site is told as %+v", k)
	}
	// Taken up, it is one unlock, by the person who opened it.
	_, v2, _ := f.unlock("fleet")
	keys, _ = p.Keys("", 0)
	if k := keyOf(t, keys, "fleet"); k.Opened || !k.Unlocked || k.By != f.core.st.Grants[v2.ID].Approver || k.Limited != nil {
		t.Fatalf("a key taken up under an opened unlock is told as %+v", k)
	}

	// The Mac's own name for itself is told as a label beside the agent's name.
	if status := f.call("PUT", "/v1/name", wire.AgentName{Name: "Ivan's MacBook"}, nil); status != 200 {
		t.Fatalf("name: %d", status)
	}
	if keys, _ = p.Keys("", 0); keys.Names["ops-agent"] != "Ivan's MacBook" {
		t.Errorf("the phone is told the Macs' names as %v", keys.Names)
	}
}

func TestAPhoneIsNotToldAKeysFingerprintAddressOrHostKey(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	f.makeSplit("crown") // made, and waiting to be confirmed
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	_, v, _ := f.unlock("fleet")
	w := waiting(t, p)
	if err := p.Approve(&w.Request, 0); err != nil {
		t.Fatal(err)
	}
	if status := f.call("POST", "/v1/keys/fleet/signed", wire.KeySigned{Grant: v.ID, Host: "vm1", User: "root"}, nil); status != 200 {
		t.Fatalf("signed: %d", status)
	}
	keys, err := p.Keys("", 0)
	if err != nil {
		t.Fatal(err)
	}
	if k := keyOf(t, keys, "crown"); k.Status != wire.KeyUnconfirmed || k.CanApprove {
		t.Fatalf("a key that waits to be confirmed is told as %+v", k)
	}
	act, err := p.Activity("", "")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal([]any{keys, act})
	var no []string
	f.core.mu.Lock()
	for _, name := range []string{"fleet", "crown"} {
		ek := f.core.st.Keys[name]
		fp := fingerprint(ek.PublicKey)
		no = append(no, fp, wire.KeyCode(fp), strings.Fields(ek.PublicKey)[1])
	}
	f.core.mu.Unlock()
	no = append(no, "10.1.0.", "ecdsa-sha2", "SHA256:", "authorized", "sealed", "secret", "answer", "recipient")
	for _, s := range no {
		if strings.Contains(string(b), s) {
			t.Errorf("what the phone is told has %q in it:\n%s", s, b)
		}
	}
}

func TestAPhonesActivityFitsInOneFrameHoweverLongTheLog(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	// A long history, each story as long as an agent may make it, and one with many logins.
	long := strings.Repeat("a reason as long as the agent may give <&> ", 12)[:500]
	f.core.mu.Lock()
	start := f.clock.Add(-time.Hour)
	for i := range 600 {
		key := "fleet"
		if i%2 == 1 {
			key = "crown"
		}
		f.core.log.Append("request_created", map[string]any{
			"request": fmt.Sprintf("%012x", i), "agent": "ops-agent", "user": "root", "mode": "key", "hosts": []string{"vm1", "vm2"},
			"reason": long, "duration": "1h0m0s", "key": key, "fingerprint": "SHA256:never-for-a-phone",
		})
	}
	f.core.log.Append("approved", map[string]any{"request": fmt.Sprintf("%012x", 598), "approver": "ivan", "duration": "1h0m0s", "ends": start.Add(3 * time.Hour)})
	for range 40 {
		f.core.log.Append("key_signature", map[string]any{"grant": fmt.Sprintf("%012x", 598), "host": "vm1", "user": "root"})
	}
	f.core.mu.Unlock()

	// Through the channel, as the app reads it: an answer longer than a frame would not open.
	act, err := p.Activity("", "")
	if err != nil {
		t.Fatalf("the Activity of a long log does not reach the phone: %v", err)
	}
	b, _ := json.Marshal(act)
	if len(b) > wire.MaxPhoneActivity || !act.More || len(act.Stories) < 30 {
		t.Fatalf("the phone is sent %d stories in %d bytes, more: %t", len(act.Stories), len(b), act.More)
	}
	// Newest first, each whole.
	if act.Stories[0].ID != fmt.Sprintf("%012x", 599) || act.Stories[1].ID != fmt.Sprintf("%012x", 598) {
		t.Fatalf("the stories start with %s, %s", act.Stories[0].ID, act.Stories[1].ID)
	}
	for i, st := range act.Stories {
		if st.Reason != long || len(st.Hosts) != 2 || st.Requested != 3600 {
			t.Fatalf("story %d was cut: %+v", i, st)
		}
	}
	busy := act.Stories[1]
	if busy.Status != "live" || busy.Signatures != 40 || len(busy.Logins) != wire.MaxPhoneLogins || busy.Granted != 3600 || busy.Approver != "ivan" {
		t.Fatalf("a busy story is told as %+v", busy)
	}
	if !slices.Equal(act.Keys, []string{"crown", "fleet"}) || !slices.Equal(act.Agents, []string{"ops-agent"}) {
		t.Errorf("the phone may filter by keys %v and Macs %v", act.Keys, act.Agents)
	}
	// Of one key, only its stories.
	of, err := p.Activity("crown", "")
	if err != nil || len(of.Stories) == 0 || !of.More {
		t.Fatalf("the Activity of crown is %d stories, %v", len(of.Stories), err)
	}
	for _, st := range of.Stories {
		if st.Key != "crown" {
			t.Fatalf("the Activity of crown tells of %s", st.Key)
		}
	}
	if of, err := p.Activity("nothing", "ops-agent"); err != nil || len(of.Stories) != 0 || of.More {
		t.Errorf("of a key with no story: %d stories, more %t, %v", len(of.Stories), of.More, err)
	}
	_, err = p.Activity("../fleet", "")
	wantStatus(t, "a key that is not a name", err, 400)

	// The sealed answer, the frame the relay carries, is within a frame.
	frame, open, err := p.Frame("activity", wire.PhoneActivityAsk{})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := f.carry(frame)
	if err != nil {
		t.Fatal(err)
	}
	if len(answer) > channel.MaxFrame {
		t.Fatalf("the sealed answer is %d bytes, a frame at most %d", len(answer), channel.MaxFrame)
	}
	if _, err := open(answer); err != nil {
		t.Fatal(err)
	}
}

// phoneOps is what a phone can ask for, as a closed list, and the methods of Core that answer
// each. Each call that changes something is either Face ID's decision on one waiting unlock, a
// lock that only ends access, or the phone's own pairing, notifications and unpairing. A new
// call must be added here on purpose, and must not do what only a passkey may.
var phoneOps = map[string][]string{
	"enrol":     {"phoneEnrol"},
	"status":    {"mailboxLocked", "phoneAllowedLocked"},
	"list":      {"phoneList"},
	"keys":      {"phoneKeys"},
	"activity":  {"phoneActivityLocked"},
	"challenge": {"phoneChallenge"},
	"approve":   {"phoneApprove"},
	"deny":      {"phoneDeny"},
	"lock":      {"phoneLock"},
	"push":      {"phonePush"},
	"remove":    {"removePhoneLocked"},
}

// phoneCallProblems reads the source of phoneCall and says where it is not that closed list:
// one switch on the call's name, whose every case is a word written out there, with nothing for
// any other name but the refusal at the end.
func phoneCallProblems(t *testing.T, files map[string]string) (problems []string) {
	t.Helper()
	say := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	isOp := func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "Op"
	}
	word := func(e ast.Expr) (string, bool) {
		lit, ok := e.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(lit.Value)
		return s, err == nil
	}
	// calls is every method of c named in that code, called there or handed on.
	calls := func(n ast.Node) (out []string) {
		ast.Inspect(n, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				fields := []string{"mu", "st", "pol", "now", "nonces"}
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "c" && !slices.Contains(fields, sel.Sel.Name) {
					out = append(out, sel.Sel.Name)
				}
			}
			return true
		})
		slices.Sort(out)
		return slices.Compact(out)
	}
	answers := func(op string, body ast.Node) {
		want, known := phoneOps[op]
		if !known {
			say("a phone may ask for %q, which is not on the list", op)
		} else if got := calls(body); !slices.Equal(got, want) {
			say("%q is answered with %v, want %v", op, got, want)
		}
	}
	found := false
	for name, src := range files {
		file, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if ok && fn.Name.Name == "phoneCallEvidence" {
				continue // writes the name down for the log
			}
			if !ok || fn.Name.Name != "phoneCall" {
				ast.Inspect(d, func(n ast.Node) bool {
					if isOp(n) {
						say("%s looks at the name of a call outside phoneCall", name)
					}
					return true
				})
				continue
			}
			found = true
			var ops []string
			used := 0 // how often the name of the call is looked at in a way read here
			for _, stmt := range fn.Body.List {
				switch s := stmt.(type) {
				case *ast.IfStmt:
					b, ok := s.Cond.(*ast.BinaryExpr)
					if !ok || !isOp(b.X) {
						continue
					}
					op, plain := word(b.Y)
					if b.Op != token.EQL || !plain || s.Else != nil {
						say("a question about the name of the call is not a plain comparison with a word")
						continue
					}
					used++
					ops = append(ops, op)
					answers(op, s.Body)
				case *ast.SwitchStmt:
					if s.Tag == nil || !isOp(s.Tag) || s.Init != nil {
						say("a switch that is not on the name of the call")
						continue
					}
					used++
					for _, c := range s.Body.List {
						cc := c.(*ast.CaseClause)
						if cc.List == nil {
							say("the switch has a default: a call that is not on the list must reach the refusal at the end")
						}
						for _, e := range cc.List {
							if op, plain := word(e); plain {
								ops = append(ops, op)
								answers(op, &ast.BlockStmt{List: cc.Body})
							} else {
								say("a case of the switch is not a word written out there")
							}
						}
						ast.Inspect(cc, func(n ast.Node) bool {
							if br, ok := n.(*ast.BranchStmt); ok && br.Tok == token.FALLTHROUGH {
								say("a case goes on into the next one")
							}
							return true
						})
					}
				}
			}
			looked := 0
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if isOp(n) {
					looked++
				}
				return true
			})
			if looked != used {
				say("the name of the call is looked at %d times, and %d of them were understood", looked, used)
			}
			refused := false
			if last, ok := fn.Body.List[len(fn.Body.List)-1].(*ast.ReturnStmt); ok && len(last.Results) == 2 && len(calls(last)) == 0 {
				status, ok := last.Results[0].(*ast.BasicLit)
				refused = ok && status.Value == "404"
			}
			if !refused {
				say("a call that is not on the list is not refused with 404")
			}
			slices.Sort(ops)
			if want := slices.Sorted(maps.Keys(phoneOps)); !slices.Equal(ops, want) {
				say("a phone may ask for %v, want %v", ops, want)
			}
		}
	}
	if !found {
		say("there is no phoneCall")
	}
	return problems
}

func TestTheListOfWhatAPhoneMayAskForCannotGrowUnseen(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = string(src)
	}
	if problems := phoneCallProblems(t, files); len(problems) > 0 {
		t.Fatalf("phoneCall is not the closed list: %s", strings.Join(problems, "; "))
	}
	// The same source with each way past the list, which the check must see.
	const (
		before   = "\tswitch req.Op {\n"
		lastCase = "\tcase \"remove\":\n"
		lock     = "\t\treturn c.phoneLock(req)\n"
		refusal  = "\treturn 404, errBody(\"a phone cannot ask for that\")\n"
	)
	src := files["phones.go"]
	for what, change := range map[string][2]string{
		"a new call":                {lastCase, "\tcase \"open\":\n\t\treturn c.phoneApprove(req.Phone, req.Body)\n" + lastCase},
		"a constant for a name":     {lastCase, "\tcase openOp:\n\t\treturn 200, nil\n" + lastCase},
		"a constant beside a name":  {lastCase, "\tcase \"remove\", openOp:\n"},
		"a name put together":       {lastCase, "\tcase \"op\" + \"en\":\n\t\treturn 200, nil\n" + lastCase},
		"a default":                 {lastCase, "\tdefault:\n\t\treturn c.phoneApprove(req.Phone, req.Body)\n" + lastCase},
		"a comparison before":       {before, "\tif req.Op == openOp {\n\t\treturn 200, nil\n\t}\n" + before},
		"a prefix before":           {before, "\tif strings.HasPrefix(req.Op, \"o\") {\n\t\treturn 200, nil\n\t}\n" + before},
		"a copy of the name":        {before, "\top := req.Op\n\tif op == \"open\" {\n\t\treturn 200, nil\n\t}\n" + before},
		"a table of calls":          {before, "\tif f := phoneTable[req.Op]; f != nil {\n\t\treturn f(req)\n\t}\n" + before},
		"a second switch":           {before, "\tswitch {\n\tcase c.phoneBox != nil:\n\t\treturn 200, nil\n\t}\n" + before},
		"another answer to a call":  {"return c.phoneDeny(req.Phone, req.Body)", "return c.phoneApprove(req.Phone, req.Body)"},
		"more done by a call":       {lock, "\t\tc.removeKeyLocked(req)\n" + lock},
		"an answer instead of a no": {refusal, "\treturn c.act(req)\n"},
	} {
		if n := strings.Count(src, change[0]); n != 1 {
			t.Errorf("%s: phones.go holds %q %d times, and this test changes it once", what, change[0], n)
			continue
		}
		if len(phoneCallProblems(t, map[string]string{"phones.go": strings.Replace(src, change[0], change[1], 1)})) == 0 {
			t.Errorf("%s in phoneCall passes the check", what)
		}
	}
	elsewhere := "package signer\nfunc early(req *channel.Request) bool { return req.Op == \"open\" }"
	if len(phoneCallProblems(t, map[string]string{"phones.go": src, "other.go": elsewhere})) == 0 {
		t.Error("a look at the name of a call in another function passes the check")
	}
}

// What a passkey does on the pages, asked of the phone, is refused and changes nothing.
func TestAPhoneCannotHandAKeyOverAddAServerOrChangeAPasskey(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	_, v, _ := f.unlock("fleet")
	before, _ := p.Keys("", 0)
	logged := len(f.events())
	for _, op := range []string{
		"seal_key", "hold_key", "confirm_key", "add_hosts", "remove_host", "remove_key", "add_passkey", "rename_passkey",
		"remove_passkey", "allow_phone", "remove_phone", "allow_touch_id", "open", "revoke", "unlock_key", "approve_site", "dismiss_finding",
		"act.begin", "act.finish", "home", "hosts", "passkeys", "inbox", "request", "unlock", "admin", "phone", "keys.lock",
	} {
		body := wire.UIRequest{Action: op, ID: v.ID, Key: "fleet", Text: "vm9 10.9.9.9", Name: "x", Code: p.Code()}
		err := p.Call(op, body, nil)
		wantStatus(t, "the phone asking for "+op, err, 404)
	}
	if after, _ := p.Keys("", 0); after.Have != before.Have {
		t.Error("a call the phone may not make changed a key")
	}
	if n := len(f.events()); n != logged {
		t.Errorf("calls the phone may not make wrote %d entries to the audit log", n-logged)
	}
	if f.core.st.Requests[v.ID].Status != StatusPending || len(f.core.st.Extra) != 0 {
		t.Error("a call the phone may not make decided a request or added a server")
	}
	// The calls that read take no field they do not know, so they cannot be made to do more.
	err := p.Call("keys", map[string]any{"have": "", "lock": "fleet"}, nil)
	wantStatus(t, "keys with a field it does not know", err, 400)
	err = p.Call("activity", map[string]any{"key": "fleet", "host": "vm1"}, nil)
	wantStatus(t, "activity with a field it does not know", err, 400)
}

func TestTheHistoryNamesTheServersAnUnlockWasGivenForWhenTheyWereFewerThanAsked(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	p := f.pairPhone("iphone")
	f.allowPhone(p)
	_, v, _ := f.unlock("fleet")
	if err := p.ApproveFor(&waiting(t, p).Request, 0, []string{"vm2"}); err != nil {
		t.Fatalf("approve on vm2 only: %v", err)
	}
	if s := storyOf(t, f, v.ID); !slices.Equal(s.Hosts, []string{"vm1", "vm2"}) || !slices.Equal(s.Limited, []string{"vm2"}) {
		t.Errorf("the history says the unlock was asked for %v and given for %v, want vm1 and vm2, and vm2 only", s.Hosts, s.Limited)
	}
	act, err := p.Activity("", "")
	if err != nil || len(act.Stories) == 0 || act.Stories[0].ID != v.ID {
		t.Fatalf("a phone is told of %+v (%v)", act, err)
	}
	if got := act.Stories[0].Limited; !slices.Equal(got, []string{"vm2"}) {
		t.Errorf("a phone is told the unlock was given for %v, want vm2 only", got)
	}
}

func TestAnUnlockForEveryServerAskedAndOneFromAnOlderLogNameNoFewer(t *testing.T) {
	f := setup(t)
	f.readyKey("fleet")
	_, v, _ := f.unlock("fleet")
	if status := f.approve(v.ID, ""); status != 200 {
		t.Fatalf("approve: %d", status)
	}
	if s := storyOf(t, f, v.ID); s.Status != "live" || s.Limited != nil {
		t.Errorf("an unlock for every server reads as %+v", s)
	}

	// An approval from before fewer servers could be chosen has no servers in the log. It was
	// for every server asked, and reads as before.
	f = setup(t)
	f.readyKey("fleet")
	_, v, _ = f.unlock("fleet")
	if err := f.core.log.Append("approved", map[string]any{"request": v.ID, "agent": "ops-agent", "approver": "ivan", "duration": "15m0s"}); err != nil {
		t.Fatal(err)
	}
	if s := storyOf(t, f, v.ID); s.Status != "live" || s.Limited != nil || len(s.Hosts) != 2 {
		t.Errorf("an approval with no servers in the log reads as %+v", s)
	}
}

// storyOf is one request's story, as the Activity page is told it.
func storyOf(t *testing.T, f *fixture, id string) wire.Story {
	t.Helper()
	var page wire.UIActivity
	if status := f.ui("activity", wire.UIRequest{Token: f.token}, &page); status != 200 {
		t.Fatalf("activity: got %d", status)
	}
	for _, s := range page.Stories {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("Activity has no story %s", id)
	return wire.Story{}
}
