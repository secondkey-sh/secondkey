package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/policy"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// A key's settings in the policy that a person changes with a command rather than by editing
// the file: whether the Mac may ask for an unlock (open-only), who the key logs in as (users),
// and its servers (remove-server, move-server; adding is `secondkey import` and the app's Add
// servers). Root
// edits the policy, as for a key's times; the person's command runs the installed program
// through sudo at the terminal, and does over its own ssh what only it can: taking the key's
// line off a server.
//
// None of these unlocks anything. Every unlock is still approved with a passkey or Touch ID,
// and the text that is signed names the servers and users, which the local agent goes by.

type rpcFunc func(string, map[string]string, any) error

// splitUsers reads "root,deploy" or "root deploy".
func splitUsers(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}

func openOnlyText(name string, on bool) string {
	if on {
		return "key " + name + ": unlocked only from the approval pages; the Mac and its programs cannot ask"
	}
	return "key " + name + ": the Mac and its programs may ask for an unlock, and each one is approved"
}

func untilLockedText(name string, on bool) string {
	if on {
		return "key " + name + ": an unlock a program asks for stays until you lock it, for at most " + shortDuration(wire.UntilLockedLongest) +
			", for that app or terminal session only; an unlock for any program ends within " + shortDuration(wire.AnyProgramLongest) +
			" unless it is asked for longer (`secondkey unlock " + name + " --scope any --for 168h`, or Unlock… in the app)"
	}
	return "key " + name + ": each unlock ends after its time"
}

// adminKeySetting is `admin key open-only NAME [on|off]`, `admin key until-locked NAME [on|off]`
// and `admin key users NAME [A,B]`: with no value it shows the setting, with one it changes the
// policy and reloads it.
func adminKeySetting(path, what string, args []string, rpc rpcFunc) error {
	cur, _, err := policy.Load(path)
	if err != nil {
		return err
	}
	name := args[0]
	k := cur.Key(name)
	if k == nil {
		return fmt.Errorf("there is no key called %q in the policy", name)
	}
	switch {
	case what == "open-only" && len(args) == 1:
		fmt.Println(openOnlyText(name, k.OpenOnly))
		return nil
	case what == "until-locked" && len(args) == 1:
		fmt.Println(untilLockedText(name, k.UntilLocked))
		return nil
	case what == "until-locked":
		on, err := onOff(args[1])
		if err != nil {
			return err
		}
		if err := policy.SetUntilLocked(path, name, on); err != nil {
			return err
		}
		if err := rpc("reload", nil, nil); err != nil {
			return fmt.Errorf("the policy file is changed, but the signer did not reload it: %w", err)
		}
		fmt.Println(untilLockedText(name, on) + ". Every unlock is still approved, with its time shown.")
		return nil
	case what == "users" && len(args) == 1:
		fmt.Printf("key %s logs in as %s\n", name, keyUsersText(k))
		return nil
	case what == "open-only":
		on, err := onOff(args[1])
		if err != nil {
			return err
		}
		if err := policy.SetOpenOnly(path, name, on); err != nil {
			return err
		}
		if err := rpc("reload", nil, nil); err != nil {
			return fmt.Errorf("the policy file is changed, but the signer did not reload it: %w", err)
		}
		fmt.Println(openOnlyText(name, on) + ".")
		return nil
	}
	if err := policy.SetUsers(path, name, splitUsers(args[1])); err != nil {
		return err
	}
	if err := rpc("reload", nil, nil); err != nil {
		return fmt.Errorf("the policy file is changed, but the signer did not reload it: %w", err)
	}
	if cur, _, err = policy.Load(path); err == nil && cur.Key(name) != nil {
		fmt.Printf("key %s now logs in as %s. Every unlock is still approved, and names its users.\n", name, keyUsersText(cur.Key(name)))
	}
	fmt.Printf("Next, as yourself (not root): secondkey key install %s, so that its servers accept the key as the new users.\n", name)
	return nil
}

// keyUsersText is a key's users, with the servers that have their own.
func keyUsersText(k *policy.Key) string {
	out := strings.Join(k.Users, ", ")
	var own []string
	for _, h := range k.HostNames {
		if us, ok := k.HostUsers[h]; ok {
			own = append(own, strings.Join(us, ",")+"@"+h)
		}
	}
	if len(own) > 0 {
		out += "; on servers of their own: " + strings.Join(own, ", ")
	}
	return out
}

func onOff(s string) (bool, error) {
	switch s {
	case "on", "true", "yes":
		return true, nil
	case "off", "false", "no":
		return false, nil
	}
	return false, fmt.Errorf("%q: say on or off", s)
}

// adminRemoveServer is `admin key remove-server NAME SERVER`: the server leaves the key's hosts
// in the policy, and the policy itself when nothing else uses it.
func adminRemoveServer(path, name, server string, rpc rpcFunc) error {
	gone, err := policy.RemoveServer(path, name, server)
	if err != nil {
		return err
	}
	if err := rpc("reload", nil, nil); err != nil {
		return fmt.Errorf("the policy file is changed, but the signer did not reload it: %w", err)
	}
	fmt.Printf("%s taken out of key %s", server, name)
	if gone {
		fmt.Print(", and out of the policy: no other key or rule used it")
	}
	fmt.Println(".")
	// A server added on the approval pages as well stays with the key until it is taken out
	// there; the console cannot change what a passkey signed for.
	var keys []wire.KeyView
	if rpc("keys", nil, &keys) == nil {
		for _, k := range keys {
			if k.Name == name && slices.ContainsFunc(k.Hosts, func(h wire.HostAddr) bool { return h.Name == server }) {
				fmt.Printf("%s was also added to the key on the approval pages, so the key still has it. Remove it there too, on the key's page, with your passkey.\n", server)
			}
		}
	}
	return nil
}

// keyOpenOnly is `key open-only NAME [on|off]`.
func keyOpenOnly(f *client.Front, args []string) error {
	if len(args) < 1 || len(args) > 2 {
		return errors.New("usage: secondkey key open-only NAME [on|off]")
	}
	name := args[0]
	if len(args) == 1 {
		k, err := findKey(f, name)
		if err != nil {
			return err
		}
		if k == nil {
			return fmt.Errorf("the policy declares no key %q for this Mac; see secondkey key list", name)
		}
		fmt.Println(openOnlyText(name, k.OpenOnly))
		fmt.Printf("To change: secondkey key open-only %s on|off\n", name)
		return nil
	}
	on, err := onOff(args[1])
	if err != nil {
		return err
	}
	if !wire.ValidName(name) {
		return fmt.Errorf("%q is not a key name", name)
	}
	what := "Letting the Mac ask for the key, in the policy"
	if on {
		what = "Making the key open only from the approval pages, in the policy"
	}
	if err := asRoot([]string{"admin", "key", "open-only", name, map[bool]string{true: "on", false: "off"}[on]}, what); err != nil {
		return err
	}
	_, _ = f.Sync()
	return nil
}

// keyUntilLocked is `key until-locked NAME [on|off]`. Turning it on changes nothing that is
// unlocked now: the next unlock is the first that may stay. Turning it off locks nothing either;
// an unlock approved for longer stays until its time or a lock.
func keyUntilLocked(f *client.Front, args []string) error {
	if len(args) < 1 || len(args) > 2 {
		return errors.New("usage: secondkey key until-locked NAME [on|off]")
	}
	name := args[0]
	k, err := findKey(f, name)
	if err != nil {
		return err
	}
	if k == nil {
		return fmt.Errorf("the policy declares no key %q for this Mac; see secondkey key list", name)
	}
	if len(args) == 1 {
		fmt.Println(untilLockedText(name, k.UntilLocked))
		fmt.Printf("To change: secondkey key until-locked %s on|off\n", name)
		return nil
	}
	on, err := onOff(args[1])
	if err != nil {
		return err
	}
	if on && k.Signs() != nil {
		return fmt.Errorf("key %s signs files, and an unlock of it is given back as soon as they are signed; it does not stay unlocked", name)
	}
	if on == k.UntilLocked {
		fmt.Println(untilLockedText(name, on) + " already; nothing was changed")
		return nil
	}
	what := "Letting an unlock of the key stay until you lock it, in the policy"
	if !on {
		what = "Making each unlock of the key end after its time, in the policy"
	}
	if err := asRoot([]string{"admin", "key", "until-locked", name, map[bool]string{true: "on", false: "off"}[on]}, what); err != nil {
		return err
	}
	_, _ = f.Sync()
	if on {
		fmt.Printf("The next unlock of %s is the first that stays; one already unlocked keeps its time. "+
			"Anything that runs in the app or terminal it is unlocked for can use the key until you lock it: secondkey lock %s\n"+
			"For every program it stays only when asked: secondkey unlock %s --scope any --for 168h\n", name, name, name)
	} else if k.Unlocked {
		fmt.Printf("%s stays unlocked for the time already approved. To lock it now: secondkey lock %s\n", name, name)
	}
	return nil
}

// fixedUsersErr refuses, before anything is done, a key whose user marks what it is for. Root's
// edit refuses it again from the policy itself.
func fixedUsersErr(k *client.AgentKey) error {
	switch {
	case k.Cloud != nil:
		return fmt.Errorf("key %s is for %s %s: its one user is %s, and that does not change", k.Name, wire.CloudWord(k.Cloud.Cloud), k.Cloud.Account, wire.CloudUser(k.Cloud.Cloud))
	case k.Signs() != nil:
		return fmt.Errorf("key %s signs files: its one user is %s, and that does not change", k.Name, wire.SignUser)
	case wire.GitUsers(k.Users):
		return fmt.Errorf("key %s is for git hosts: its one user is %s, and that does not change", k.Name, wire.GitUser)
	}
	return nil
}

// keyUsers is `key users NAME [A,B]`. A user added needs `key install` afterwards, which it
// says. A user taken away keeps this Mac's line on the servers, which the key can no longer use:
// the key is locked first, so no unlock signed for the old users is left, and every unlock after
// names the new ones.
func keyUsers(f *client.Front, args []string) error {
	if len(args) < 1 || len(args) > 2 {
		return errors.New("usage: secondkey key users NAME [root,deploy]")
	}
	name := args[0]
	k, err := findKey(f, name)
	if err != nil {
		return err
	}
	if k == nil {
		return fmt.Errorf("the policy declares no key %q for this Mac; see secondkey key list", name)
	}
	if len(args) == 1 {
		fmt.Printf("key %s opens %s\n", name, wire.OpensText(k.Hosts, k.Users))
		fmt.Printf("To change who it logs in as: secondkey key users %s root,deploy\n", name)
		return nil
	}
	if err := fixedUsersErr(k); err != nil {
		return err
	}
	users := splitUsers(args[1])
	if len(users) == 0 {
		return errors.New("say which users the key logs in as: secondkey key users " + name + " root,deploy")
	}
	for _, u := range users {
		if !wire.ValidUser(u) {
			return fmt.Errorf("%q is not a user name", u)
		}
	}
	// Who it logs in as on the servers that name nobody of their own. Where users differ by
	// server, this Mac is not told which those are, so it compares nothing and locks anyway.
	own := k.Users
	if slices.ContainsFunc(k.Hosts, func(h wire.HostAddr) bool { return len(h.Users) > 0 }) {
		own = nil
	}
	var dropped, added []string
	for _, u := range own {
		if !slices.Contains(users, u) {
			dropped = append(dropped, u)
		}
	}
	for _, u := range users {
		if !slices.Contains(own, u) && !slices.Contains(added, u) {
			added = append(added, u)
		}
	}
	if own != nil && len(dropped) == 0 && len(added) == 0 {
		fmt.Printf("key %s already logs in as %s; nothing was changed\n", name, strings.Join(own, ", "))
		return nil
	}
	if own == nil || len(dropped) > 0 {
		if err := lockFirst(f, *k); err != nil {
			return err
		}
	}
	if err := asRoot([]string{"admin", "key", "users", name, strings.Join(users, ",")}, "Changing who the key logs in as, in the policy"); err != nil {
		return err
	}
	_, _ = f.Sync()
	if len(dropped) > 0 && onServers(k) {
		fmt.Printf("The key's line for %s is still on its servers. The key cannot log in with it: every unlock names the users it is for. "+
			"To take it off, give the key its old users back, run secondkey key uninstall %s, and change the users again.\n",
			strings.Join(dropped, ", "), name)
	}
	if len(added) > 0 && onServers(k) {
		fmt.Printf("Now put the key on its servers for %s: secondkey key install %s\n", strings.Join(added, ", "), name)
	}
	return nil
}

// keyRemoveServer is `key remove-server NAME SERVER [--via H] [--force]`: this Mac's line for
// the key comes off the server with the person's own ssh first, then root takes the server out
// of the key in the policy. A server added on the approval pages is taken out there.
func keyRemoveServer(f *client.Front, args []string, force bool) error {
	usage := errors.New("usage: secondkey key remove-server NAME SERVER [--via SSH-HOST] [--force]")
	var pos []string
	via := ""
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case (a == "--via" || a == "-via") && i+1 < len(args):
			via = args[i+1]
			i++
		case strings.HasPrefix(a, "--via="):
			via = strings.TrimPrefix(a, "--via=")
		case !strings.HasPrefix(a, "-"):
			pos = append(pos, a)
		default:
			return usage
		}
	}
	if len(pos) != 2 || strings.HasPrefix(via, "-") {
		return usage
	}
	name, server := pos[0], pos[1]
	k, err := findKey(f, name)
	if err != nil {
		return err
	}
	if k == nil {
		return fmt.Errorf("the policy declares no key %q for this Mac; see secondkey key list", name)
	}
	if !slices.ContainsFunc(k.Hosts, func(h wire.HostAddr) bool { return h.Name == server }) {
		return fmt.Errorf("key %s is not for a server called %q", name, server)
	}
	switch {
	case len(k.Hosts) == 1:
		return fmt.Errorf("%s is the last server of key %s, and a key needs one. To stop using the key, delete it: secondkey key delete %s", server, name, name)
	case k.ByLabel:
		return fmt.Errorf("key %s names its servers by label in the policy; take the label off %s there instead", name, server)
	}
	added := slices.Contains(k.Added, server)
	took := false
	if onServers(k) {
		// Over your own access only: locked, so it cannot be this key that logs in.
		if err := lockFirst(f, *k); err != nil {
			return err
		}
		failed, err := uninstall(f, *k, server, via)
		if err != nil {
			return err
		}
		if len(failed) > 0 && !force {
			return fmt.Errorf("%s was not taken out of key %s. Your own ssh could not log in to it, so the key's line is still there. "+
				"If you reach it under another name, add --via THAT-NAME. To take it out anyway and leave the line: secondkey key remove-server %s %s --force",
				server, name, name, server)
		}
		if len(failed) > 0 {
			fmt.Printf("going on, as --force says. The key's line stays on %s. The key cannot log in there once the server is out of it: every unlock names its servers.\n", server)
		}
		took = len(failed) == 0
	}
	if added {
		fmt.Printf("%s was added to key %s on the approval pages, not in the policy. Take it out there: on the key's page, with your passkey.\n", server, name)
		return nil
	}
	if err := asRoot([]string{"admin", "key", "remove-server", name, server}, "Taking the server out of the key, in the policy"); err != nil {
		if took {
			return fmt.Errorf("%w. The key's line is already off %s; to put it back: secondkey key install %s %s", err, server, name, server)
		}
		return err
	}
	keys, _ := f.Sync()
	if !slices.ContainsFunc(keys, func(o client.AgentKey) bool {
		return slices.ContainsFunc(o.Hosts, func(h wire.HostAddr) bool { return h.Name == server })
	}) {
		fmt.Printf("No key of this Mac is for %s now. The Mac still remembers its host key; if the name is later used for another machine: sudo secondkey trust host %s\n", server, server)
	}
	return nil
}

// adminMoveServer is `admin key move-server FROM SERVER TO`: the server leaves one key for
// another, new or not, in one change of the policy.
func adminMoveServer(path, from, server, to string, rpc rpcFunc) error {
	created, retired, err := policy.MoveServer(path, from, server, to)
	if err != nil {
		return err
	}
	if err := rpc("reload", nil, nil); err != nil {
		return fmt.Errorf("the policy file is changed, but the signer did not reload it: %w", err)
	}
	if created {
		fmt.Printf("%s moved from key %s to a new key, %s, with the same users, times and open-only.\n", server, from, to)
	} else {
		fmt.Printf("%s moved from key %s to key %s.\n", server, from, to)
	}
	if retired {
		fmt.Printf("Key %s had no other server, so it is out of the policy. Its agent deletes it from its Mac: secondkey key delete %s\n", from, from)
	}
	var keys []wire.KeyView
	if rpc("keys", nil, &keys) == nil {
		for _, k := range keys {
			if k.Name == from && slices.ContainsFunc(k.Hosts, func(h wire.HostAddr) bool { return h.Name == server }) {
				fmt.Printf("%s was also added to key %s on the approval pages, so that key still has it. Remove it there too, on the key's page, with your passkey.\n", server, from)
			}
		}
	}
	return nil
}

// keyMoveServer is `key move-server FROM SERVER [--to KEY] [--via H] [--force]`: SERVER stops
// using key FROM and gets a key of its own, or KEY. In order: FROM's line comes off SERVER with
// your own ssh, root moves the server in the policy, the local agent makes the new key, you
// confirm it with a passkey, and its line goes on SERVER with your own ssh. Run again, it goes on
// from where it stopped.
func keyMoveServer(f *client.Front, args []string, force bool) error {
	usage := errors.New("usage: secondkey key move-server FROM SERVER [--to KEY] [--via SSH-HOST] [--force]")
	var pos []string
	via, to, toGiven := "", "", false
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case (a == "--via" || a == "-via") && i+1 < len(args):
			via = args[i+1]
			i++
		case strings.HasPrefix(a, "--via="):
			via = strings.TrimPrefix(a, "--via=")
		case (a == "--to" || a == "-to") && i+1 < len(args):
			to, toGiven = args[i+1], true
			i++
		case strings.HasPrefix(a, "--to="):
			to, toGiven = strings.TrimPrefix(a, "--to="), true
		case !strings.HasPrefix(a, "-"):
			pos = append(pos, a)
		default:
			return usage
		}
	}
	if len(pos) != 2 || strings.HasPrefix(via, "-") || strings.HasPrefix(to, "-") {
		return usage
	}
	from, server := pos[0], pos[1]
	if !toGiven {
		to = server
	}
	if !wire.ValidName(to) {
		return fmt.Errorf("%q is not a key name: letters, digits, dot, dash and underscore", to)
	}
	again := fmt.Sprintf("secondkey key move-server %s %s --to %s", from, server, to)
	keys, err := f.Sync()
	if err != nil {
		return err
	}
	fk, tk := agentKey(keys, from), agentKey(keys, to)
	// Moved already, on an earlier run: go on with the new key.
	// A key this Mac has that the broker, which answered for TO, no longer lists: it left the
	// policy with its only server on an earlier run.
	leftover := fk != nil && fk.Status == "" && tk != nil && tk.Status != ""
	moved := tk != nil && hasServer(tk, server) && (fk == nil || leftover || !hasServer(fk, server))
	if moved && leftover {
		// What this Mac keeps of it goes too, as when the administrator's step runs inside this
		// command. The broker deletes only this Mac's own key of that name.
		if _, err := lastStep(f, "delete", from); err != nil {
			fmt.Printf("key %s is out of the policy, but this Mac still has it (%v). To delete it: secondkey key delete %s\n", from, err, from)
		} else {
			fmt.Printf("key %s had no other server, so it is deleted, here and on the broker.\n", from)
		}
	}
	if !moved {
		if err := moveRefusal(fk, tk, from, server, to, toGiven); err != nil {
			return err
		}
		took := false
		if onServers(fk) {
			if err := lockFirst(f, *fk); err != nil {
				return err
			}
			failed, err := uninstall(f, *fk, server, via)
			if err != nil {
				return err
			}
			if len(failed) > 0 && !force {
				return fmt.Errorf("%s was not moved. Your own ssh could not log in to it, so key %s's line is still there. "+
					"If you reach it under another name, add --via THAT-NAME. To move it anyway and leave the line: %s --force",
					server, from, again)
			}
			if len(failed) > 0 {
				fmt.Printf("going on, as --force says. Key %s's line stays on %s. It cannot log in there once the server is out of it: every unlock names its servers.\n", from, server)
			}
			took = len(failed) == 0
		}
		if err := asRoot([]string{"admin", "key", "move-server", from, server, to}, "Moving "+server+" to key "+to+", in the policy"); err != nil {
			if took {
				return fmt.Errorf("%w. Key %s's line is already off %s; to put it back: secondkey key install %s %s", err, from, server, from, server)
			}
			return err
		}
		// The server was the old key's only one: the key left the policy with it, and is of no
		// use any more. Its chip key goes too, as secondkey key delete does.
		if len(fk.Hosts) == 1 {
			if _, err := lastStep(f, "delete", from); err != nil {
				fmt.Printf("key %s is out of the policy, but this Mac still has it (%v). To delete it: secondkey key delete %s\n", from, err, from)
			} else {
				fmt.Printf("key %s had no other server, so it is deleted, here and on the broker.\n", from)
			}
		}
		if keys, err = f.Sync(); err != nil {
			return err
		}
		if tk = agentKey(keys, to); tk == nil {
			return fmt.Errorf("the broker does not list key %s yet: the signer did not reload. Then run again: %s", to, again)
		}
	}
	if tk.Status == "missing" {
		rep, err := f.Call(&client.AgentRequest{Op: "key.create", Key: to}, true)
		if err := agentErr(rep, err); err != nil {
			return fmt.Errorf("key %s: %w", to, err)
		}
		fmt.Printf("key %s: made in this Mac's chip; code to compare on the approval site: %s\n", to, wire.KeyCode(rep.Fingerprint))
		if keys, err = f.Sync(); err != nil {
			return err
		}
		tk = agentKey(keys, to)
	}
	if tk != nil && tk.Status == "unconfirmed" {
		if !isTerminal(os.Stdin) {
			fmt.Printf("Confirm key %s on the approval site (code %s), then run again: %s\n", to, wire.KeyCode(tk.Fingerprint), again)
			return nil
		}
		if err := waitConfirmed(f, &wire.ImportPlan{Keys: []wire.ImportKey{{Name: to}}}, again); err != nil {
			return err
		}
	}
	install := []string{to, server}
	if via != "" {
		install = append(install, "--via", via)
	}
	if err := keyInstall(f, install); err != nil {
		return fmt.Errorf("%w. Once that is fixed, run again: %s", err, again)
	}
	fmt.Printf("%s now opens with key %s, and no longer with %s. ssh %s uses it after an unlock of %s.\n", server, to, from, server, to)
	return nil
}

// moveRefusal says why a server cannot move from one key to another, before anything is done.
// Root's edit checks the policy again.
func moveRefusal(fk, tk *client.AgentKey, from, server, to string, toGiven bool) error {
	switch {
	case fk == nil:
		return fmt.Errorf("the policy declares no key %q for this Mac; see secondkey key list", from)
	case !hasServer(fk, server):
		return fmt.Errorf("key %s is not for a server called %q", from, server)
	case fk.Signs() != nil:
		return fmt.Errorf("key %s signs files, and %s is what it signs as, not a server. A new key for it: secondkey sign add NAME --as NAMESPACE", from, server)
	case fk.Cloud != nil || wire.GitUsers(fk.Users):
		return fmt.Errorf("key %s is for git hosts or a cloud account, which keep their key. To replace it: secondkey key rotate %s", from, from)
	case len(fk.Hosts) == 1 && tk == nil:
		return fmt.Errorf("%s is the only server of key %s. To give it a new key, replace the key itself: secondkey key rotate %s. "+
			"To put it on a key you have, and delete %s: --to KEY", server, from, from, from)
	case fk.ByLabel:
		return fmt.Errorf("key %s names its servers by label in the policy; move %s in the policy file by hand", from, server)
	case slices.Contains(fk.Added, server):
		return fmt.Errorf("%s was added to key %s on the approval pages, not in the policy. Take it out there, on the key's page, then add it to a key of its own: secondkey import", server, from)
	case to == from:
		return fmt.Errorf("%s is already a server of key %s; name another key with --to", server, from)
	case tk == nil:
		return nil
	case !toGiven:
		return fmt.Errorf("there is already a key called %s. To move %s to it: --to %s; for a new key, give it another name with --to", to, server, to)
	case tk.Cloud != nil || tk.Signs() != nil || wire.GitUsers(tk.Users):
		return fmt.Errorf("key %s is for git hosts, a cloud account or signing files, and takes no servers; name another key with --to", to)
	case tk.ByLabel:
		return fmt.Errorf("key %s names its servers by label in the policy; give %s that label in the policy file by hand", to, server)
	case hasServer(tk, server):
		return fmt.Errorf("%s is already a server of key %s", server, to)
	}
	return nil
}

func agentKey(keys []client.AgentKey, name string) *client.AgentKey {
	for i := range keys {
		if keys[i].Name == name {
			return &keys[i]
		}
	}
	return nil
}

func hasServer(k *client.AgentKey, server string) bool {
	return slices.ContainsFunc(k.Hosts, func(h wire.HostAddr) bool { return h.Name == server })
}
