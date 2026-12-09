package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// cmdName is `secondkey name [NEW | --clear]`: what this Mac is called on the person's other
// Macs and in its own app. A label kept by the broker: the agent's name in the policy, which
// approvals sign and other Macs added after comparing a code, stays as it is.
func cmdName(args []string) error {
	usage := errors.New(`usage: secondkey name ["Office Mac" | --clear]`)
	f := client.NewFront(client.Home())
	switch {
	case len(args) == 0:
		rep, err := f.Call(&client.AgentRequest{Op: "status"}, false)
		if err := agentErr(rep, err); err != nil {
			return err
		}
		info, err := f.Call(&client.AgentRequest{Op: "info"}, false)
		if err := agentErr(info, err); err != nil {
			return err
		}
		if rep.Name == "" {
			fmt.Printf("This Mac has no name of its own; it is shown as %s, its name in the policy. To name it: secondkey name \"Office Mac\"\n", info.Agent)
		} else {
			fmt.Printf("%s (%s in the policy)\n", rep.Name, info.Agent)
		}
		return nil
	case len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "-help"):
		fmt.Println(strings.TrimPrefix(usage.Error(), "usage: "))
		return nil
	case len(args) == 1 && args[0] == "--clear":
		rep, err := f.Call(&client.AgentRequest{Op: "name.set"}, false)
		if err := agentErr(rep, err); err != nil {
			return err
		}
		fmt.Println("This Mac has no name of its own any more; it is shown by its name in the policy.")
		return nil
	case len(args) >= 1 && !strings.HasPrefix(args[0], "-"):
		name := strings.TrimSpace(strings.Join(args, " "))
		if !wire.ValidDisplayName(name) {
			return fmt.Errorf("a Mac's name is one line of at most %d characters", wire.MaxDisplayName)
		}
		rep, err := f.Call(&client.AgentRequest{Op: "name.set", Name: name}, false)
		if err := agentErr(rep, err); err != nil {
			return err
		}
		fmt.Printf("This Mac is now called %s on your other Macs and in its app. Its name in the policy, which approvals name, stays.\n", name)
		return nil
	}
	return usage
}
