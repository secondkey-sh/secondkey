package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Deleting or replacing a key that is in use, and forgetting the access key it keeps, takes an
// administrator: neither can be got back, and every program of the person reaches the local
// agent (internal/client/destroy.go). The person runs the same command as ever. It does its
// checks and its work on the servers as them, and only the last step goes through sudo, to the
// installed program, which does that one thing:
//
//	secondkey agent-admin delete|rotate|forget-access-key NAME

// adminSteps is what each step is called on the agent's socket.
var adminSteps = map[string]string{"delete": "key.delete", "rotate": "key.rotate", "forget-access-key": "cloud.remove"}

// Variables for the tests, which have no terminal and install nothing.
var (
	installedProgram = "/Library/SecondKey/bin/secondkey"
	atTerminal       = func() bool { return isTerminal(os.Stdin) }
)

// cmdAgentAdmin is the root side. It takes a key's name, and asks the installed local agent.
func cmdAgentAdmin(args []string) error {
	return agentAdmin(args, os.Geteuid(), client.SystemSocket, os.Stdout)
}

func agentAdmin(args []string, euid int, sock string, out io.Writer) error {
	if len(args) != 2 || adminSteps[args[0]] == "" {
		return errors.New("usage: sudo secondkey agent-admin delete|rotate|forget-access-key NAME\n" +
			"This is only the last step of secondkey key delete, key rotate, aws remove, azure remove and digitalocean remove, which check your servers first: run those, as yourself")
	}
	step, name := args[0], args[1]
	if !wire.ValidName(name) {
		return fmt.Errorf("%q is not a key name", name)
	}
	if euid != 0 {
		return errors.New("agent-admin is an administrator's step. Run the command it belongs to, as yourself: " + personsCommand(step, name))
	}
	rep, err := (&client.Front{Sock: sock}).Call(&client.AgentRequest{Op: adminSteps[step], Key: name}, false)
	if err := agentErr(rep, err); err != nil {
		return err
	}
	switch step {
	case "delete":
		fmt.Fprintf(out, "key %s: deleted on this Mac and on the broker\n", name)
	case "rotate":
		fmt.Fprintf(out, "key %s: replaced by a new one in this Mac's chip; code to compare when you confirm it: %s\n", name, wire.KeyCode(rep.Fingerprint))
	default:
		fmt.Fprintf(out, "key %s: what it kept is forgotten on this Mac\n", name)
	}
	return nil
}

func personsCommand(step, name string) string {
	if step == "forget-access-key" {
		return "secondkey aws remove " + name + " (for Azure: secondkey azure remove " + name + "; for DigitalOcean: secondkey digitalocean remove " + name + ")"
	}
	return "secondkey key " + step + " " + name
}

// adminAhead is for a command that changes something before its last step: it makes sure, before
// anything is changed, that there is an administrator for that step. With no terminal, as for
// an AI agent, there is nobody to ask. ask: take the password now, which sudo then remembers.
func adminAhead(name, step string, ask bool) error {
	if !atTerminal() {
		return fmt.Errorf("nothing was changed. Key %s has no backup, so this takes an administrator of this Mac. "+
			"A person runs it in Terminal, and gives their password: %s", name, personsCommand(step, name))
	}
	if !ask {
		return nil
	}
	fmt.Println("The last step takes an administrator, so sudo asks for your password first, before anything is changed:")
	cmd := exec.Command("sudo", "-v")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nothing was changed, and key %s is as it was: sudo got no administrator's password (%v)", name, err)
	}
	return nil
}

// lastStep asks the local agent to destroy something, and goes through sudo when the agent says
// that is for an administrator. The reply is nil when root had it done.
func lastStep(f *client.Front, step, name string) (*client.AgentReply, error) {
	rep, err := f.Call(&client.AgentRequest{Op: adminSteps[step], Key: name}, true)
	if err != nil || !rep.NeedsAdmin {
		return rep, agentErr(rep, err)
	}
	if !atTerminal() {
		return nil, errors.New(rep.Error)
	}
	if _, err := os.Stat(installedProgram); err != nil {
		return nil, fmt.Errorf("%s is not there, and only the installed program is run as root: %w", installedProgram, err)
	}
	what := map[string]string{"delete": "Deleting key " + name, "rotate": "Replacing key " + name, "forget-access-key": "Forgetting what key " + name + " keeps"}[step]
	fmt.Println(what + " takes an administrator (sudo asks for your password):")
	cmd := exec.Command("sudo", installedProgram, "agent-admin", step, name)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("the administrator's step was not done (%w)", err)
	}
	return nil, nil
}
