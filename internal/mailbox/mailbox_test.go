package mailbox

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestAPassLetsOnlyTheKeysOwnMailboxBeListenedOnAndOnlyForAWhile(t *testing.T) {
	key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := NewKey()
	name, err := Name(key)
	if err != nil || !ValidName(name) {
		t.Fatalf("name %q: %v", name, err)
	}
	theirs, _ := Name(other)
	now := time.Unix(1_800_000_000, 0)
	pass, err := Pass(key, now.Add(PassFor))
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(name, pass, now); err != nil {
		t.Fatalf("the mailbox's own pass: %v", err)
	}
	if Check(theirs, pass, now) == nil {
		t.Error("a pass opened another Mac's mailbox")
	}
	if Check(name, pass, now.Add(PassFor+time.Second)) == nil {
		t.Error("a pass worked after its time")
	}
	long, _ := Pass(key, now.Add(24*time.Hour))
	if Check(name, long, now) == nil {
		t.Error("a pass that claims to last a day was taken")
	}
	parts := strings.Split(pass, ".")
	stolen, _ := Pass(other, now.Add(PassFor))
	if Check(name, parts[0]+"."+parts[1]+"."+strings.Split(stolen, ".")[2], now) == nil {
		t.Error("a pass with another key's signature was taken")
	}
	for _, bad := range []string{"", "a.b", "a.b.c", pass + "x", parts[0] + "." + parts[1] + "."} {
		if Check(name, bad, now) == nil {
			t.Errorf("%q was taken for a pass", bad)
		}
	}
}

func TestAMailboxsNameIsThirtyTwoLowerCaseHexLetters(t *testing.T) {
	for s, want := range map[string]bool{
		strings.Repeat("0a", 16): true,
		strings.Repeat("0A", 16): false,
		strings.Repeat("0a", 15): false,
		strings.Repeat("0a", 17): false,
		strings.Repeat("/.", 16): false,
		"":                       false,
	} {
		if ValidName(s) != want {
			t.Errorf("ValidName(%q) = %v", s, !want)
		}
	}
}

// The relay's check is JavaScript and the signer's pass is Go: this holds the two together,
// with the code that runs at Cloudflare.
func TestTheRelayTakesThePassTheSignerSignsAndNoOther(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed; the relay is not checked")
	}
	key, _ := NewKey()
	other, _ := NewKey()
	name, _ := Name(key)
	now := time.Now()
	good, _ := Pass(key, now.Add(PassFor))
	theirs, _ := Pass(other, now.Add(PassFor))
	old, _ := Pass(key, now.Add(-time.Minute))
	script := `
import { checkPass } from "../../relay/src/mailbox.js";
const ask = JSON.parse(process.env.ASK);
const out = [];
for (const p of ask.passes) out.push(await checkPass(ask.name, p, ask.now));
console.log(JSON.stringify(out));`
	ask, _ := json.Marshal(map[string]any{"name": name, "now": now.Unix(), "passes": []string{good, theirs, old}})
	cmd := exec.Command(node, "--input-type=module", "-e", script)
	cmd.Env = append(os.Environ(), "ASK="+string(ask))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	var why []string
	if err := json.Unmarshal(out, &why); err != nil || len(why) != 3 {
		t.Fatalf("the relay said %s", out)
	}
	if why[0] != "" {
		t.Errorf("the relay refused the signer's pass: %s", why[0])
	}
	if why[1] == "" || why[2] == "" {
		t.Errorf("the relay took another Mac's pass or an old one: %q", why)
	}
	// And they agree on why.
	for i, p := range []string{theirs, old} {
		if err := Check(name, p, now); err == nil || err.Error() != why[i+1] {
			t.Errorf("Go says %v, the relay says %q", err, why[i+1])
		}
	}
}
