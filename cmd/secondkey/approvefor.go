package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/BurntSushi/toml"

	"github.com/secondkey-sh/secondkey/internal/client"
)

// secondkey approve-for: let this Mac's Touch ID approve the requests of a Mac that has another
// broker. This Mac keeps its own broker and keys; at the other broker it is only an approver,
// under a name of its own, with the enrolment key it already has.
//
// It changes the local agent's config.toml, which is the agent's own file, so it needs root on
// a Mac where the agent is a service. It approves nothing by itself: the other broker must take
// this Mac as an agent, a passkey there must allow its Touch ID keys, and the other Mac must put
// them on its own list after a person compared the code.

const approveForUsage = `usage: secondkey approve-for list
       secondkey approve-for add URL NAME     let this Mac's Touch ID approve for the Mac whose approval
                                              page is at URL; NAME is what this Mac is called there
       secondkey approve-for remove URL`

func approveForCmd(args []string) error {
	if len(args) == 0 {
		return errors.New(approveForUsage)
	}
	home := client.TrustHome()
	path := filepath.Join(home, "config.toml")
	read := func() (*client.Config, string, error) {
		b, err := os.ReadFile(path)
		if errors.Is(err, os.ErrPermission) {
			return nil, "", fmt.Errorf("%s belongs to the local agent's account. Run it with sudo: sudo secondkey approve-for %s", path, strings.Join(args, " "))
		}
		if err != nil {
			return nil, "", err
		}
		var cfg client.Config
		if _, err := toml.Decode(string(b), &cfg); err != nil {
			return nil, "", fmt.Errorf("%s: %v", path, err)
		}
		return &cfg, string(b), nil
	}
	switch {
	case args[0] == "list" && len(args) == 1:
		cfg, _, err := read()
		if err != nil {
			return err
		}
		if len(cfg.ApproveFor) == 0 {
			fmt.Println("This Mac approves for no other Mac's broker.")
			return nil
		}
		for _, f := range cfg.ApproveFor {
			fmt.Printf("%s  as %s\n", showName(f.Broker), showName(f.Agent))
		}
		return nil
	case args[0] == "add" && len(args) == 3:
		broker, name := strings.TrimRight(args[1], "/"), args[2]
		if err := client.CheckApproveFor(broker, name); err != nil {
			return err
		}
		cfg, text, err := read()
		if err != nil {
			return err
		}
		if strings.TrimRight(cfg.Broker, "/") == broker {
			return errors.New("that is this Mac's own broker: its Touch ID approves there already, once it is turned on in the app")
		}
		c, err := client.Open(home)
		if err != nil {
			return err
		}
		known := false
		for _, f := range cfg.ApproveFor {
			if strings.TrimRight(f.Broker, "/") == broker {
				if f.Agent != name {
					return fmt.Errorf("this Mac already approves there, under the name %s. Remove that first: secondkey approve-for remove %s", showName(f.Agent), broker)
				}
				known = true
			}
		}
		if !known {
			text = strings.TrimRight(text, "\n") + "\n\n[[approve_for]]\nbroker = " + strconv.Quote(broker) + "\nagent  = " + strconv.Quote(name) + "\n"
			if err := writeConfig(home, path, text); err != nil {
				return err
			}
			restartAgent(home)
		}
		fmt.Printf(`This Mac's local agent now also talks to %s, as %s. Nothing is approved yet. Three steps:

1. On the Mac with that broker, in Terminal:

   sudo secondkey admin agent add %s '%s'

2. Here, in the SecondKey app, Settings: turn on "Approve unlocks on this Mac with Touch ID" if it
   is off. It shows a code. On your phone, open that Mac's approval page, Passkeys: under
   "Touch ID on the Mac" it shows %s with a code. If it is the same code, tap Allow with passkey.

3. On the Mac with that broker again:

   sudo secondkey trust add

   and say yes when it shows that same code.
`, broker, name, name, c.PubkeyLine(), name)
		return nil
	case args[0] == "remove" && len(args) == 2:
		broker := strings.TrimRight(args[1], "/")
		_, text, err := read()
		if err != nil {
			return err
		}
		// The section is the three lines add wrote.
		lines := strings.Split(text, "\n")
		var out []string
		removed := false
		for i := 0; i < len(lines); i++ {
			if strings.TrimSpace(lines[i]) == "[[approve_for]]" && i+1 < len(lines) && strings.TrimSpace(lines[i+1]) == "broker = "+strconv.Quote(broker) {
				i += 2
				removed = true
				continue
			}
			out = append(out, lines[i])
		}
		if !removed {
			return fmt.Errorf("this Mac does not approve at %s. See: secondkey approve-for list", showName(broker))
		}
		if err := writeConfig(home, path, strings.TrimRight(strings.Join(out, "\n"), "\n")+"\n"); err != nil {
			return err
		}
		restartAgent(home)
		fmt.Printf("This Mac no longer approves at %s. To take it away there too: remove its Touch ID on that Mac's Passkeys page, and run there: sudo secondkey trust remove CODE\n", broker)
		return nil
	}
	return errors.New(approveForUsage)
}

// writeConfig puts the new config.toml in place, checked first, with the old file's owner.
func writeConfig(home, path, text string) error {
	var cfg client.Config
	if _, err := toml.Decode(text, &cfg); err != nil {
		return fmt.Errorf("the change would damage %s, so nothing was changed: %v", path, err)
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(text), st.Mode().Perm()); err != nil {
		return err
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
		if err := os.Chown(tmp, int(sys.Uid), int(sys.Gid)); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	return os.Rename(tmp, path)
}

// restartAgent starts the local agent again so that it reads its config. A key that is
// unlocked on this Mac locks.
func restartAgent(home string) {
	if home != client.ServiceHome {
		fmt.Println("Restart the local agent (secondkey agent) so that it reads the change.")
		return
	}
	if err := exec.Command("/bin/launchctl", "kickstart", "-k", "system/dev.secondkey.agent").Run(); err != nil {
		fmt.Printf("The local agent could not be restarted (%v). Restart it from the SecondKey app, Agent page.\n", err)
		return
	}
	fmt.Println("The local agent was restarted to read the change; any key that was unlocked on this Mac is locked again.")
}
