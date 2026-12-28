package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/policy"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// adminPhone pairs an iPhone whose Face ID is to approve unlocks, lists the paired ones and
// takes one away. Pairing ends here on purpose, as adding a passkey does: a phone counts only
// after a person at this console compared its code, a passkey allowed it, and this Mac put it
// on its own list.
func adminPhone(pos []string, rpc func(string, map[string]string, any) error, noWait, asJSON bool, at, policyPath string) error {
	const usage = "usage: secondkey admin phone add NAME [--url https://ADDRESS] | list | remove NAME | reach on|off"
	if len(pos) == 0 {
		return errors.New(usage)
	}
	switch pos[0] {
	case "list":
		var out []wire.UIPhone
		if err := rpc("phone.list", nil, &out); err != nil {
			return err
		}
		if asJSON {
			return printJSON(out)
		}
		if len(out) == 0 {
			fmt.Println("No phone is paired. To pair one: sudo secondkey admin phone add NAME")
			return nil
		}
		for _, p := range out {
			state := "waits for a passkey to allow it, on the Passkeys page"
			if p.Allowed {
				state = "allowed by " + showName(p.AllowedBy)
				if p.Notifies {
					state += ", told when a request waits"
				} else {
					state += ", not told of requests (turn notifications on in the app)"
				}
			}
			fmt.Printf("%-20s %s  %s\n", showName(p.Name), p.Code, state)
			if len(p.Waits) > 0 {
				fmt.Printf("%-20s %s\n", "", phoneWaitsLine(p.Waits))
			}
		}
		var reach map[string]string
		if rpc("phone.reach", nil, &reach) == nil {
			if line := reachLine(reach["reach"]); line != "" {
				fmt.Println("\n" + line)
			}
		}
	case "reach":
		if len(pos) != 2 || (pos[1] != "on" && pos[1] != "off") {
			return errors.New(usage)
		}
		if err := policy.SetMailbox(policyPath, pos[1] == "on"); err != nil {
			return err
		}
		if err := rpc("reload", nil, nil); err != nil {
			return fmt.Errorf("the policy file is changed, but the signer did not reload it: %w", err)
		}
		if pos[1] == "on" {
			fmt.Println("On. An iPhone's app reaches this Mac through the relay where it cannot reach the Mac's own address.")
			fmt.Println("The relay carries the app's calls and cannot read them. It does see that a phone and this Mac talk, when, and from which addresses.")
			fmt.Println("A phone learns of it the next time its app reaches this Mac the usual way.")
		} else {
			fmt.Println("Off. This Mac no longer connects to the relay for the app's calls: an iPhone's app works only where the phone reaches the Mac's own address.")
			fmt.Println("Notifications to the app still go through the relay. To stop those too, set relay = \"off\" in the policy's [broker] section.")
		}
	case "remove":
		if len(pos) != 2 {
			return errors.New(usage)
		}
		code := phoneCode(rpc, pos[1])
		if err := rpc("phone.remove", map[string]string{"name": pos[1]}, nil); err != nil {
			return err
		}
		fmt.Printf("%s: removed. Its Face ID approves nothing at this broker any more.\n", showName(pos[1]))
		if code != "" {
			// The Mac's own list is the Mac's; the broker never changes it. The person is at
			// the console now, so take it off here too where that can be done.
			if err := trustRemove(client.TrustHome(), code); errors.Is(err, os.ErrPermission) || (err != nil && strings.Contains(err.Error(), "sudo")) {
				fmt.Printf("It may still be on this Mac's own list. To take it off: sudo secondkey trust remove %s\n", code)
			}
		}
	case "add":
		if len(pos) != 2 {
			return errors.New(usage)
		}
		return phoneAdd(pos[1], rpc, noWait, asJSON, at)
	default:
		return errors.New(usage)
	}
	return nil
}

// reachLine says in a sentence whether phones reach this Mac through the relay too.
func reachLine(reach string) string {
	switch reach {
	case wire.ReachUp:
		return "Through the relay: connected. The app reaches this Mac where the phone cannot reach the Mac's own address."
	case wire.ReachDown:
		return "Through the relay: not connected right now, so the app reaches this Mac only at its own address. The Mac keeps trying."
	case wire.ReachOff:
		return "Through the relay: off. The app reaches this Mac only at its own address. To turn it on: sudo secondkey admin phone reach on"
	}
	return ""
}

// phoneWaitsLine says which keys a phone cannot approve yet, and what does something about it.
func phoneWaitsLine(keys []string) string {
	return fmt.Sprintf("It cannot approve %s yet: %s. The password is kept only with your passkeys, and the phone gets its copy at each one's next unlock approved with a passkey. To do that now, as yourself: secondkey phone ready",
		plural(len(keys), "key", "keys"), showName(strings.Join(keys, ", ")))
}

// phoneCode is the code of a paired phone as the signer has it, or "".
func phoneCode(rpc func(string, map[string]string, any) error, name string) string {
	p := phoneState(rpc, name)
	if p == nil {
		return ""
	}
	return p.Code
}

func phoneState(rpc func(string, map[string]string, any) error, name string) *wire.UIPhone {
	var out []wire.UIPhone
	if rpc("phone.list", nil, &out) != nil {
		return nil
	}
	for i := range out {
		if out[i].Name == name {
			return &out[i]
		}
	}
	return nil
}

func phoneAdd(name string, rpc func(string, map[string]string, any) error, noWait, asJSON bool, at string) error {
	var pair wire.PhonePairing
	if err := rpc("phone.pair", map[string]string{"name": name, "url": at}, &pair); err != nil {
		return err
	}
	if asJSON {
		// For a program that shows the code itself. The link holds the one-time secret, as the
		// picture below does.
		return printJSON(map[string]any{"name": pair.Name, "url": pair.URL, "relay": pair.Relay, "link": pair.Link(), "expires": pair.Expires})
	}
	fmt.Printf("Pairing the iPhone %s. It will reach this Mac at %s", showName(name), showName(pair.URL))
	if pair.Relay != "" {
		fmt.Printf(",\nand through the relay at %s where it cannot reach that address.\n\n", showName(pair.Relay))
	} else {
		fmt.Printf(".\n\n")
	}
	fmt.Printf("On the phone, open the SecondKey app and scan this code within ten minutes. It works once.\n\n")
	printQR(os.Stdout, pair.Link())
	fmt.Printf("\nThe code holds a one-time secret: do not photograph it or send it to anybody.\n")
	fmt.Printf("If you did not just ask for it, close this window: it adds nothing by itself.\n\n")
	if noWait || !isTerminal(os.Stdin) {
		fmt.Printf("Then allow the phone on the Passkeys page, and let this Mac accept it: sudo secondkey trust add\n")
		return nil
	}

	fmt.Println("Waiting for the phone...")
	var p *wire.UIPhone
	for deadline := time.Now().Add(10 * time.Minute); p == nil && time.Now().Before(deadline); {
		time.Sleep(2 * time.Second)
		p = phoneState(rpc, name)
	}
	if p == nil {
		return errors.New("no phone scanned the code in time. Nothing was added. To try again: sudo secondkey admin phone add " + name)
	}
	in := bufio.NewReader(os.Stdin)
	yes := func() bool {
		line, _ := in.ReadString('\n')
		a := strings.ToLower(strings.TrimSpace(line))
		return a == "y" || a == "yes"
	}
	fmt.Printf("A phone answered. The app shows a code. Here it is:\n\n  %s\n\nDoes the app show the same code, all five groups?\n%s\nWith a yes, anyone whose face opens that phone can approve an unlock of any key here. [y/N] ", p.Code, olderShowsThree("the phone"))
	if !yes() {
		_ = rpc("phone.remove", map[string]string{"name": name}, nil)
		return errors.New("not paired: the phone was taken off again. If the codes differ, somebody else's phone scanned the code, or the app is not the real one; do not go on until you know which")
	}

	fmt.Printf("\nNow allow it with your passkey. Open the approval pages, go to Passkeys, find\n\"Face ID on the iPhone %s\" with the code %s, and choose Allow with Passkey.\nWithout Tailscale on the phone, do it in Safari on this Mac, with the same passkey.\n\nWaiting for the passkey...\n", showName(name), p.Code)
	allowed := false
	for deadline := time.Now().Add(10 * time.Minute); !allowed && time.Now().Before(deadline); {
		time.Sleep(2 * time.Second)
		now := phoneState(rpc, name)
		if now == nil || now.Code != p.Code {
			return errors.New("the phone was removed or changed its keys while waiting. Nothing was added to this Mac's list")
		}
		allowed = now.Allowed
	}
	if !allowed {
		fmt.Printf("No passkey allowed it in time. The phone stays paired and approves nothing.\nAllow it on the Passkeys page when you can, then run: sudo secondkey trust add\n")
		return nil
	}
	acceptPhoneOnThisMac(rpc, name, p.Code)
	return nil
}

// acceptPhoneOnThisMac puts the phone on the list of the local agent on this machine: the
// person at the console has just compared its code, and a passkey has allowed it. It never
// fails the command it ends; the message says what is left to do.
func acceptPhoneOnThisMac(rpc func(string, map[string]string, any) error, name, code string) {
	home := client.TrustHome()
	const again = "sudo secondkey trust add"
	if st, err := os.Stat(home); err != nil || !st.IsDir() {
		fmt.Printf("A passkey allowed the phone. No local agent is set up on this machine; a Mac that uses this broker must accept the phone itself:\n  here:    secondkey admin approver export > passkeys.json\n  on it:   sudo secondkey trust add < passkeys.json\n")
		return
	}
	var offered wire.TrustList
	if err := rpc("approver.export", map[string]string{"name": ""}, &offered); err != nil {
		fmt.Printf("A passkey allowed the phone, but this Mac does not accept it yet (%v). Run: %s\n", err, again)
		return
	}
	switch err := trustAcceptPhone(home, &offered, name, code); {
	case errors.Is(err, os.ErrPermission):
		fmt.Printf("A passkey allowed the phone, but this Mac does not accept it yet: its list belongs to the local agent's account. Run: %s\n", again)
	case err != nil:
		fmt.Printf("A passkey allowed the phone, but this Mac does not accept it yet: %v\nRun: %s\n", err, again)
	default:
		fmt.Printf("Done. This Mac now unlocks on Face ID from the iPhone %s (%s).\n", showName(name), code)
		if p := phoneState(rpc, name); p != nil && len(p.Waits) > 0 {
			fmt.Printf("%s\n", phoneWaitsLine(p.Waits))
		}
		fmt.Printf("To take the phone away: sudo secondkey admin phone remove %s\n", name)
	}
}

// trustAcceptPhone puts the offered phone with this name and code on the Mac's list without
// asking: the caller has just had the person compare that code with the phone's app. The code
// is worked out here from the keys, and the passkey's signature that allowed them is checked
// against the list, so the broker's word counts for nothing.
func trustAcceptPhone(home string, offered *wire.TrustList, name, code string) error {
	list, err := client.LoadTrust(home)
	if err != nil {
		return err
	}
	if list == nil {
		return errors.New("this Mac accepts no passkey yet, so no passkey can have allowed a phone; run: sudo secondkey trust add")
	}
	for _, p := range offered.Phones {
		if p.Name != name || !validPhone(&p) || p.Code != code {
			continue
		}
		if err := client.CheckPhoneAllowed(list, p.Name, p.PublicKey, p.BoxKey, p.Proof); err != nil {
			return fmt.Errorf("no passkey on this Mac's list has allowed it (%v)", err)
		}
		putPhone(list, p)
		return client.SaveTrust(home, list)
	}
	return fmt.Errorf("the broker lists no phone %s with code %s that a passkey allowed", name, code)
}

// validPhone checks a phone from a broker's list and works its code out from its keys.
func validPhone(p *wire.TrustedPhone) bool {
	if !wire.ValidName(p.Name) {
		return false
	}
	if _, err := wire.TouchIDKey(p.PublicKey); err != nil || wire.TouchIDBoxKey(p.BoxKey) != nil {
		return false
	}
	p.Code = wire.TouchIDCode(p.PublicKey, p.BoxKey)
	return true
}

// putPhone adds a phone to the list, in place of one of the same name.
func putPhone(list *wire.TrustList, p wire.TrustedPhone) {
	for i := range list.Phones {
		if list.Phones[i].Name == p.Name {
			list.Phones[i] = p
			return
		}
	}
	list.Phones = append(list.Phones, p)
}

// trustAddPhones asks about each phone whose Face ID a passkey on this Mac's list allowed, and
// puts those the person vouches for on the list. The broker's word counts for nothing here: the
// passkey's signature is checked against the list, and the person compares the code with the
// one the phone's app shows.
func trustAddPhones(list, offered *wire.TrustList, in *bufio.Reader) int {
	added := 0
	for _, p := range offered.Phones {
		if !validPhone(&p) {
			continue
		}
		known := false
		for _, have := range list.Phones {
			if have.Name == p.Name && bytes.Equal(have.PublicKey, p.PublicKey) && bytes.Equal(have.BoxKey, p.BoxKey) &&
				client.CheckPhoneAllowed(list, have.Name, have.PublicKey, have.BoxKey, have.Proof) == nil {
				known = true
			}
		}
		if known {
			continue
		}
		if err := client.CheckPhoneAllowed(list, p.Name, p.PublicKey, p.BoxKey, p.Proof); err != nil {
			fmt.Printf("Skipped Face ID on the iPhone %s: no passkey on this Mac's list has allowed it (%v).\n", showName(p.Name), err)
			continue
		}
		fmt.Printf("\nFace ID on the iPhone %s asks to approve unlocks of this Mac's keys. Its code:\n\n  %s\n\nOn that phone, open the SecondKey app. Does it show the same code, all five groups?\n%s\nWith a yes, anyone whose face opens that phone can approve an unlock of any key here. [y/N] ", showName(p.Name), p.Code, olderShowsThree("the phone"))
		line, _ := in.ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			fmt.Println("Not added.")
			continue
		}
		putPhone(list, p)
		added++
	}
	return added
}

// cmdPhone is what a person does about their iPhones as themselves, with no root: for now,
// giving a phone its copy of the keys it cannot approve yet.
func cmdPhone(args []string) error {
	const usage = "usage: secondkey phone ready"
	if len(args) != 1 || args[0] != "ready" {
		return errors.New(usage + "\nTo pair an iPhone, list them or take one away: sudo secondkey admin phone add NAME | list | remove NAME")
	}
	return phoneReady(client.NewFront(client.Home()))
}

// phoneReady walks the keys an iPhone on this Mac's list cannot approve yet. Such a key's
// password is kept only with passkeys, and the local agent can lock a copy of its half to the
// phone only while it has the half: during an unlock. So each key is unlocked once, for a
// minute and for this command alone, and locked again as soon as the phone has its copy. Every
// one of those is an unlock like any other: asked, approved with a passkey, and in the log.
func phoneReady(f *client.Front) error {
	// The keys some iPhone on this Mac's list cannot approve yet, as the local agent says.
	waits := func() ([]client.AgentKey, error) {
		rep, err := f.Call(&client.AgentRequest{Op: "status"}, false)
		if err := agentErr(rep, err); err != nil {
			return nil, err
		}
		var out []client.AgentKey
		for _, k := range rep.Keys {
			if len(k.PhonesNext) > 0 {
				out = append(out, k)
			}
		}
		return out, nil
	}
	keys, err := waits()
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		fmt.Println("Nothing to do: every iPhone this Mac accepts can approve every key here.")
		return nil
	}
	fmt.Printf("%s kept only with your passkeys, so an iPhone cannot approve %s until it has its copy.\n", plural(len(keys), "key is", "keys are"), plural2(len(keys), "it", "them"))
	fmt.Printf("For each, this asks an unlock for one minute that only this command can use. Approve it with your passkey;\nthe key is locked again as soon as the phone has its copy.\n\n")
	failed := 0
	for i, k := range keys {
		key := k.Name
		if k.OpenOnly {
			// The Mac cannot ask for such a key.
			fmt.Printf("%s: skipped. Only the approval pages unlock it: open it there once with your passkey, and the iPhone gets its copy.\n", showName(key))
			failed++
			continue
		}
		// Another unlock of the key, approved with a passkey meanwhile, gave the phone its copy.
		if now, err := waits(); err == nil && !slices.ContainsFunc(now, func(o client.AgentKey) bool { return o.Name == key }) {
			fmt.Printf("%s (%d of %d): the iPhone has its copy by now. Nothing to approve.\n", showName(key), i+1, len(keys))
			continue
		}
		fmt.Printf("%s (%d of %d), for the iPhone %s:\n", showName(key), i+1, len(keys), showName(strings.Join(k.PhonesNext, ", ")))
		rep, err := f.Call(&client.AgentRequest{Op: "unlock", Key: key, Duration: "1m", Scope: client.ScopeProcess,
			// The count is in the reason, which the approver is shown: a request of this walk
			// is told from one that another program makes meanwhile.
			Reason: fmt.Sprintf("secondkey phone ready, %d of %d: so that the iPhone can approve this key", i+1, len(keys))}, false)
		if err == nil {
			rep, err = waitApproval(f, rep)
		}
		if err != nil {
			fmt.Printf("  not done: %v\n", err)
			failed++
			continue
		}
		// The agent picks new halves, and makes the copies, just after the unlock.
		ready := false
		for deadline := time.Now().Add(30 * time.Second); !ready && time.Now().Before(deadline); {
			time.Sleep(time.Second)
			if now, err := waits(); err == nil {
				ready = !slices.ContainsFunc(now, func(o client.AgentKey) bool { return o.Name == key })
			}
		}
		lrep, lerr := f.Call(&client.AgentRequest{Op: "lock", ID: rep.ID}, false)
		if err := agentErr(lrep, lerr); err != nil {
			fmt.Printf("  it could not be locked again (%v). It locks by itself within a minute, or when this command ends.\n", err)
		}
		if !ready {
			fmt.Printf("  unlocked and locked again, but the broker does not show the phone's copy. `secondkey status` says more; try again later.\n")
			failed++
			continue
		}
		fmt.Printf("  done: the iPhone can approve it now. It is locked again.\n")
	}
	_, _ = f.Sync()
	if failed > 0 {
		return fmt.Errorf("%s still to do. Run this again when you can: secondkey phone ready", plural(failed, "key is", "keys are"))
	}
	fmt.Println("\nDone. Face ID on the iPhone approves every key here from now on.")
	return nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func plural2(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
