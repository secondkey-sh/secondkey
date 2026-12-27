package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/hostsetup"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// ownMark is the last word of this Mac's line for a key on a server, worked out from the local
// agent's own name and key, never taken from the broker.
func ownMark(f *client.Front, name string) (string, error) {
	info, err := f.Call(&client.AgentRequest{Op: "info"}, false)
	if err := agentErr(info, err); err != nil {
		return "", err
	}
	agentKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(info.Pubkey))
	if err != nil || !wire.ValidName(info.Agent) {
		return "", fmt.Errorf("the local agent did not say who it is: %v", err)
	}
	return wire.KeyMark(name, info.Agent, agentKey.Marshal()), nil
}

// loginFor: log in as root if it is one of the key's users, else as its first user. Who you are
// on the server decides how a script runs: root and the key's only user write their own files;
// anyone else needs sudo for the others'.
func loginFor(users []string) (login, only string) {
	login = users[0]
	if slices.Contains(users, "root") {
		login = "root"
	}
	if len(users) == 1 {
		only = users[0]
	}
	return login, only
}

// ownSSH is how the person's own ssh reaches one of a key's servers: as `ssh VIA` if given, else
// through the name their ~/.ssh/config has for its address (their user, key and jump host), else
// as LOGIN@ADDRESS. With no terminal, as from the menu bar app, ssh may not ask anything.
func ownSSH(f *client.Front, h wire.HostAddr, login, via string) (dest, pre []string, done func(), err error) {
	done = func() {}
	if via == "" {
		via = client.SSHAlias(h.Address, h.Port, h.Name)
	}
	dest = []string{"-p", strconv.Itoa(h.Port), login + "@" + h.Address}
	if via != "" {
		dest = []string{via}
	}
	// A fresh connection every time: one shared with an earlier ssh session (ControlMaster)
	// may have been opened with SecondKey's key, and would pass for a way in that is not.
	pre = []string{"-o", "ConnectTimeout=15", "-o", "ControlMaster=no", "-o", "ControlPath=none"}
	if !isTerminal(os.Stdin) {
		pre = append(pre, "-o", "BatchMode=yes")
	}
	// A name SecondKey's ssh_config also uses would reach SecondKey's own key, which comes first
	// in ~/.ssh/config. Then go through a copy of the file without it.
	if shadowed(dest, client.ResolveSocket(f.Home)) {
		cfg, d, err := client.WithoutUs(f.Home)
		if err != nil {
			return nil, nil, done, err
		}
		done = d
		if cfg != "" {
			pre = append(pre, "-F", cfg)
			fmt.Printf("%s: %s is also a SecondKey name; using your ~/.ssh/config without SecondKey\n", h.Name, dest[len(dest)-1])
		}
	}
	return dest, pre, done, nil
}

// lockFirst locks a key that is unlocked or waiting, so that what follows reaches its servers
// with the person's own access and not with this key. If it cannot, nothing follows.
func lockFirst(f *client.Front, k client.AgentKey) error {
	if !k.Unlocked && k.Pending == "" {
		return nil
	}
	rep, err := f.Call(&client.AgentRequest{Op: "lock", Key: k.Name}, false)
	if err := agentErr(rep, err); err != nil {
		return fmt.Errorf("key %s could not be locked first, so your own access could not be told apart from it: %w", k.Name, err)
	}
	fmt.Printf("%s: locked first, so that only your own ssh access is used below\n", k.Name)
	return nil
}

// keyServers are the key's servers, or the one named.
func keyServers(k client.AgentKey, server string) ([]wire.HostAddr, error) {
	if server == "" {
		return k.Hosts, nil
	}
	hosts := slices.DeleteFunc(slices.Clone(k.Hosts), func(h wire.HostAddr) bool { return h.Name != server })
	if len(hosts) == 0 {
		return nil, fmt.Errorf("key %s is not for a server called %q", k.Name, server)
	}
	return hosts, nil
}

// uninstall takes this Mac's line for a key off its servers over the person's own ssh, and
// returns the servers it could not log in to.
func uninstall(f *client.Front, k client.AgentKey, server, via string) (failed []string, err error) {
	pub := strings.Fields(k.PublicKey)
	if len(pub) < 2 || len(k.Users) == 0 {
		return nil, fmt.Errorf("this Mac has no public key or no users for %s", k.Name)
	}
	hosts, err := keyServers(k, server)
	if err != nil {
		return nil, err
	}
	if via != "" && len(hosts) > 1 {
		return nil, fmt.Errorf("--via is for one server; name it: secondkey key uninstall %s SERVER --via %s", k.Name, via)
	}
	mark, err := ownMark(f, k.Name)
	if err != nil {
		return nil, err
	}
	for _, h := range hosts {
		if gitHost(k, h) {
			gitUninstall(k, h)
			continue
		}
		users := k.UsersOn(h)
		if len(users) == 0 {
			return nil, fmt.Errorf("key %s names no user for %s", k.Name, h.Name)
		}
		login, only := loginFor(users)
		remote := fmt.Sprintf(`if [ "$(id -u)" = 0 ] || [ "$(id -un)" = "%s" ]; then sh; else sudo -n sh; fi`, only)
		script, err := hostsetup.UsersKeyRemoveScript(users, k.Name, mark, pub[1], h.Name)
		if err != nil {
			return nil, err
		}
		dest, pre, done, err := ownSSH(f, h, login, via)
		if err != nil {
			return nil, err
		}
		fmt.Printf("%s: ssh %s\n", h.Name, strings.Join(dest, " "))
		cmd := exec.Command("ssh", append(append(pre, dest...), remote)...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(script), os.Stdout, os.Stderr
		err = cmd.Run()
		done()
		if err != nil {
			fmt.Printf("%s: not done (%v)\n", h.Name, err)
			failed = append(failed, h.Name)
		}
	}
	return failed, nil
}

// reachable asks the person's own ssh to log in to each of a key's servers and do nothing, and
// returns those it could not log in to.
func reachable(f *client.Front, k client.AgentKey) (failed []string, err error) {
	for _, h := range k.Hosts {
		if gitHost(k, h) {
			// Nobody is locked out of a git host by a new key: the site's own pages take it.
			fmt.Printf("%s: a git host; you add the new key to your account there yourself\n", h.Name)
			continue
		}
		users := k.UsersOn(h)
		if len(users) == 0 {
			return nil, fmt.Errorf("key %s names no user for %s", k.Name, h.Name)
		}
		login, _ := loginFor(users)
		dest, pre, done, err := ownSSH(f, h, login, "")
		if err != nil {
			return nil, err
		}
		cmd := exec.Command("ssh", append(append(pre, dest...), "true")...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, os.Stdout, os.Stderr
		err = cmd.Run()
		done()
		if err != nil {
			fmt.Printf("%s: your own ssh could not log in (ssh %s: %v)\n", h.Name, strings.Join(dest, " "), err)
			failed = append(failed, h.Name)
		} else {
			fmt.Printf("%s: your own ssh logs in\n", h.Name)
		}
	}
	return failed, nil
}

func findKey(f *client.Front, name string) (*client.AgentKey, error) {
	keys, err := f.Sync()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(keys, func(k client.AgentKey) bool { return k.Name == name })
	if i < 0 {
		return nil, nil
	}
	return &keys[i], nil
}

// onServers says whether a key's line may be on its servers: it was made here and confirmed.
func onServers(k *client.AgentKey) bool {
	// A key for a cloud account, or one that signs files, is on no server: nothing was installed,
	// nothing is to take off.
	return k != nil && !k.NoServers() && k.PublicKey != "" && k.Status != "unconfirmed" && k.Status != "missing" && len(k.Hosts) > 0 && len(k.Users) > 0
}

// notOnServers is the answer to a command that puts a key on servers or takes it off, for a key
// that is for a cloud account or signs files.
func notOnServers(k *client.AgentKey) error {
	if ns := k.Signs(); ns != nil {
		return fmt.Errorf("key %s signs files as %s, and is on no server: there is nothing to install or to take off. To sign: secondkey sign file %s FILE",
			k.Name, strings.Join(ns, ", "), k.Name)
	}
	if k.Cloud != nil && k.Cloud.Cloud == wire.CloudDigitalOcean {
		return fmt.Errorf("key %s is for DigitalOcean team %s, not for servers: there is nothing to install or to take off. Its API token: secondkey digitalocean add %s, secondkey digitalocean remove %s",
			k.Name, k.Cloud.Account, k.Name, k.Name)
	}
	if k.Cloud != nil && k.Cloud.Cloud == wire.CloudAzure {
		return fmt.Errorf("key %s is for Azure tenant %s, not for servers: there is nothing to install or to take off. Its sign-in: secondkey azure signin %s, secondkey azure remove %s",
			k.Name, k.Cloud.Account, k.Name, k.Name)
	}
	return fmt.Errorf("key %s is for AWS account %s, not for servers: there is nothing to install or to take off. Its access key: secondkey aws add %s, secondkey aws remove %s",
		k.Name, k.Cloud.Account, k.Name, k.Name)
}

func keyUninstallCmd(f *client.Front, args []string) error {
	usage := errors.New("usage: secondkey key uninstall NAME [SERVER] [--via SSH-HOST]")
	name, server, via := args[0], "", ""
	for i := 1; i < len(args); i++ {
		switch a := args[i]; {
		case (a == "--via" || a == "-via") && i+1 < len(args):
			via = args[i+1]
			i++
		case strings.HasPrefix(a, "--via="):
			via = strings.TrimPrefix(a, "--via=")
		case server == "" && !strings.HasPrefix(a, "-"):
			server = a
		default:
			return usage
		}
	}
	if strings.HasPrefix(via, "-") {
		return usage
	}
	k, err := findKey(f, name)
	if err != nil {
		return err
	}
	if k == nil || k.PublicKey == "" {
		return fmt.Errorf("this Mac has no key %q; see secondkey key list", name)
	}
	if k.NoServers() {
		return notOnServers(k)
	}
	// Taking the line off is safe only over your own access: locked, so it cannot be this key.
	if err := lockFirst(f, *k); err != nil {
		return err
	}
	failed, err := uninstall(f, *k, server, via)
	if err != nil {
		return err
	}
	if len(failed) > 0 {
		return fmt.Errorf("the line is still on %s: your own ssh could not log in. If you reach it under another name, add --via THAT-NAME", strings.Join(failed, ", "))
	}
	return nil
}

// keyDelete takes the key's line off its servers with the person's own ssh, then deletes the
// key here and on the broker. A server that own ssh cannot log in to may be one that only
// SecondKey opens; deleting the key would lock the person out of it, so that needs --force.
//
// A key in use is deleted by an administrator. The password for that is asked for first, so that
// the key is not off its servers when nobody has it. prepare stops before that step: the menu
// bar app does it through the system's dialog.
func keyDelete(f *client.Front, name string, force, prepare bool) error {
	k, err := findKey(f, name)
	if err != nil {
		return err
	}
	if k != nil && k.NeedsAdmin && !prepare {
		if err := adminAhead(name, "delete", onServers(k)); err != nil {
			return err
		}
	}
	took := false
	if onServers(k) {
		if err := lockFirst(f, *k); err != nil {
			return err
		}
		failed, err := uninstall(f, *k, "", "")
		if err != nil {
			return err
		}
		if len(failed) > 0 && !force {
			return fmt.Errorf("key %s was not deleted. Your own ssh could not log in to %s, so the key's line is still there, "+
				"and if SecondKey is your only way in, deleting the key would lock you out. Put a key of your own on it first "+
				"(`secondkey ssh %s` gets you in while this key still works), or name the server you reach it by: "+
				"secondkey key uninstall %s %s --via NAME. To delete anyway: secondkey key delete %s --force",
				name, strings.Join(failed, ", "), failed[0], name, failed[0], name)
		}
		if len(failed) > 0 {
			fmt.Printf("going on, as --force says. The line stays on %s; it is harmless once the key is gone\n", strings.Join(failed, ", "))
		}
		took = len(failed) < len(k.Hosts)
	}
	if prepare {
		return nil
	}
	if _, err := lastStep(f, "delete", name); err != nil {
		if took {
			return fmt.Errorf("%w. Key %s is still on this Mac and on the broker, but its line is already off its servers, so it opens nothing there. "+
				"To finish: secondkey key delete %s. To put it back instead: secondkey key install %s", err, name, name, name)
		}
		return fmt.Errorf("key %s was not deleted: %w", name, err)
	}
	_, _ = f.Sync()
	if k != nil && k.Cloud != nil && k.Cloud.Stored && k.Cloud.Cloud == wire.CloudDigitalOcean {
		fmt.Printf("%s: the API token it kept is gone from this Mac, and still works at DigitalOcean. If it is used nowhere else, delete it in the control panel, under API.\n", name)
	} else if k != nil && k.Cloud != nil && k.Cloud.Stored && k.Cloud.Cloud == wire.CloudAzure {
		fmt.Printf("%s: the sign-in of %s it kept is gone from this Mac. Microsoft still takes it until it ends by itself.\n", name, k.Cloud.Identity)
	} else if k != nil && k.Cloud != nil && k.Cloud.Stored {
		fmt.Printf("%s: the access key %s it kept is gone from this Mac, and still works at AWS. If it is used nowhere else, delete it in the IAM console.\n", name, k.Cloud.KeyID)
	}
	fmt.Printf("%s: deleted here and on the broker. The policy still names it, so it shows as not made; to take it out: sudo secondkey admin key remove %s\n", name, name)
	return nil
}

// rotateGuard runs before a rotation of a key that is on its servers. The old key stops working
// at once, and the new one is put on the servers with the person's own ssh, so that ssh must
// reach them; otherwise a rotation could lock the person out. --force skips the check.
func rotateGuard(f *client.Front, name string, force, prepare bool) error {
	k, err := findKey(f, name)
	if err != nil {
		return err
	}
	if k != nil && k.NeedsAdmin && !prepare {
		// Nothing is changed before that step, so the password can wait for it.
		if err := adminAhead(name, "rotate", false); err != nil {
			return err
		}
	}
	if !onServers(k) {
		return nil
	}
	if err := lockFirst(f, *k); err != nil {
		return err
	}
	if force {
		return nil
	}
	failed, err := reachable(f, *k)
	if err != nil {
		return err
	}
	if len(failed) > 0 {
		return fmt.Errorf("key %s was not rotated. The old key stops working at once, and the new one is put on its servers with your own ssh, "+
			"which could not log in to %s. If SecondKey is your only way in, rotating would lock you out. Put a key of your own on it "+
			"first, or rotate anyway: secondkey key rotate %s --force", name, strings.Join(failed, ", "), name)
	}
	return nil
}

// makeKey has the local agent make a key, or replace one: for an administrator, when it is in
// use. The reply says which key it is now.
func makeKey(f *client.Front, what, name string) (*client.AgentReply, error) {
	if what == "create" {
		rep, err := f.Call(&client.AgentRequest{Op: "key.create", Key: name}, true)
		return rep, agentErr(rep, err)
	}
	rep, err := lastStep(f, "rotate", name)
	if err != nil {
		return nil, fmt.Errorf("key %s was not replaced, and is as it was: %w", name, err)
	}
	if rep == nil {
		k, err := findKey(f, name)
		if err != nil || k == nil {
			return nil, fmt.Errorf("key %s was replaced, but the local agent does not say by which: %v. See: secondkey key list", name, err)
		}
		rep = &client.AgentReply{Fingerprint: k.Fingerprint, Pubkey: k.PublicKey}
	}
	return rep, nil
}
