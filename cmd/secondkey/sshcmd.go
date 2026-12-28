package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/secondkey-sh/secondkey/internal/client"
)

const sshUsage = `usage: secondkey ssh [--for 30m] [--reason TEXT] [--key NAME] [--scope process] [ssh options] SERVER [COMMAND...]

Connects with ssh. If the key that reaches SERVER is locked, it first asks for an unlock of
that server only and waits for your approval. The unlock is for this terminal tab
or agent; with --scope process it is for this one connection, and ends with it.`

// sshDefaultFor is how long an unlock asked for by `secondkey ssh` lasts, unless --for or the
// key's usual time says otherwise, or the key's limit is shorter.
const sshDefaultFor = 30 * time.Minute

// cmdSSH runs ssh to a server, unlocking its key for that one server first if it is locked.
// SecondKey's own options come first; everything from the first other argument on is ssh's.
func cmdSSH(args []string) error {
	var dur, reason, keyName, usr, grant, scope string
	opts := map[string]*string{"--for": &dur, "--reason": &reason, "--key": &keyName, "--user": &usr, "--grant": &grant, "--scope": &scope}
	for len(args) > 0 {
		name, value, inline := strings.Cut(args[0], "=")
		p := opts[name]
		if p == nil {
			break
		}
		switch {
		case inline:
			*p, args = value, args[1:]
		case len(args) > 1:
			*p, args = args[1], args[2:]
		default:
			return fmt.Errorf("%s needs a value\n%s", name, sshUsage)
		}
	}
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Println(sshUsage)
		return nil
	}
	at, server := client.SSHDestination(args)
	if server == "" {
		return errors.New(sshUsage)
	}
	// `secondkey ssh SERVER -- COMMAND` worked before; ssh itself would send the -- along.
	if at+1 < len(args) && args[at+1] == "--" {
		args = append(args[:at+1:at+1], args[at+2:]...)
	}
	home := client.Home()
	f := client.NewFront(home)
	keys, kerr := f.Sync()
	var reach []client.AgentKey
	for _, k := range keys {
		if _, ok := k.ServerName(server); ok && (keyName == "" || k.Name == keyName) {
			reach = append(reach, k)
		}
	}
	if len(reach) == 0 {
		if keyName != "" {
			return fmt.Errorf("key %q does not reach %s. `secondkey status` lists each key's servers", keyName, server)
		}
		return certificateSSH(home, usr, grant, args, at, server, kerr)
	}
	k := reach[0]
	for _, r := range reach {
		if r.Covers(server) {
			k = r
		}
	}
	if len(reach) > 1 && !k.Covers(server) {
		names := make([]string, len(reach))
		for i, r := range reach {
			names[i] = r.Name
		}
		return fmt.Errorf("%s is reached by more than one key (%s). Say which to unlock: secondkey ssh --key NAME %s", server, strings.Join(names, ", "), server)
	}
	name, _ := k.ServerName(server)
	if held := client.Held(home, name); held != nil {
		return errors.New(held.Text())
	}
	switch {
	case k.Status == "missing":
		return fmt.Errorf("key %s is declared but not made yet. Run: secondkey key create %s", k.Name, k.Name)
	case k.Status == "mismatch":
		return fmt.Errorf("key %s on this Mac is not the one the broker has under that name. Run: secondkey key list, and secondkey key rotate %s to make one both agree on", k.Name, k.Name)
	case k.Status == "unconfirmed":
		return fmt.Errorf("key %s waits for you to confirm it with your passkey on the approval site's first page", k.Name)
	case k.Covers(name):
	case k.WaitingHere() != "":
		return fmt.Errorf("request %s to unlock key %s is already waiting. Approve or deny it, then run this again", k.WaitingHere(), k.Name)
	default:
		if err := unlockForSSH(f, &k, name, dur, reason, scope); err != nil {
			return err
		}
	}
	return execSSH(home, args, at)
}

// unlockForSSH asks for an unlock of the key for one server and waits for the answer.
// scope is who may use the unlock: empty for this terminal tab or agent, or "process" for this
// one command, which becomes ssh, so that the unlock ends with the connection.
func unlockForSSH(f *client.Front, k *client.AgentKey, server, dur, reason, scope string) error {
	if reason == "" {
		// A person at a terminal typed the server's name; that is the reason. A script or an AI
		// agent has to say why, so its request does not look like one of yours on the phone.
		if !isTerminal(os.Stdin) {
			return fmt.Errorf("key %s is locked, and with no terminal an unlock needs a reason. Add one: secondkey ssh --reason \"what it is for\" %s", k.Name, server)
		}
		reason = "ssh " + server + ", typed at the terminal"
	}
	if dur == "" {
		d := sshDefaultFor
		if usual, err := time.ParseDuration(k.DefaultTTL); err == nil && usual > 0 {
			d = usual
		}
		if max, err := time.ParseDuration(k.MaxTTL); err == nil && max > 0 && max < d {
			d = max
		}
		dur = d.String()
	}
	shown := dur
	if d, err := time.ParseDuration(dur); err == nil {
		shown = shortDuration(d)
	}
	fmt.Fprintf(os.Stderr, "secondkey: key %s is locked. Asking to unlock it for %s only, for %s.\n", k.Name, server, shown)
	rep, err := f.Call(&client.AgentRequest{Op: "unlock", Key: k.Name, Duration: dur, Reason: reason, Hosts: []string{server}, Scope: scope}, true)
	if err != nil {
		return err
	}
	if rep, err = waitApproval(f, rep); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "secondkey: key %s is unlocked for %s, for %s. To lock it sooner: secondkey lock %s\n",
		k.Name, server, shortDuration(time.Duration(rep.Left)*time.Second), k.Name)
	return nil
}

// shortDuration writes 30m for 30m0s, and 1h30m for 1h30m0s.
func shortDuration(d time.Duration) string {
	if d >= 48*time.Hour && d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%d days", d/(24*time.Hour))
	}
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// approveWhere says where an unlock can be approved, from AgentKey.TouchID.
func approveWhere(touchID string) string {
	switch touchID {
	case "ready":
		return "Approve with Touch ID on this Mac, or on the approval site."
	case "next":
		return "Approve with a passkey on the approval site. That approval also sets up Touch ID on this Mac for this key, for next time."
	}
	return "Approve on the approval site, or in the iPhone app if one is paired."
}

// waitApproval waits while an unlock request is pending and says how it ended.
func waitApproval(f *client.Front, rep *client.AgentReply) (*client.AgentReply, error) {
	var err error
	if rep.Status == "pending" {
		fmt.Fprintf(os.Stderr, "request %s is waiting for approval. %s\n", rep.ID, approveWhere(rep.KeyTouchID))
	}
	for rep.Status == "pending" {
		if rep, err = f.Call(&client.AgentRequest{Op: "wait", ID: rep.ID, Wait: 30}, false); err != nil {
			return nil, err
		}
	}
	switch {
	case rep.Status == "denied":
		return nil, fmt.Errorf("%w: %s", client.ErrDenied, rep.Error)
	case rep.Error != "":
		return nil, errors.New(rep.Error)
	}
	return rep, nil
}

// execSSH becomes ssh with the person's arguments. Through ~/.ssh/config when it includes
// SecondKey's file, so their own settings apply; otherwise through SecondKey's file alone.
func execSSH(home string, args []string, at int) error {
	bin, err := exec.LookPath("ssh")
	if err != nil {
		return err
	}
	argv := []string{"ssh"}
	ownConfig := false
	for _, a := range args[:at] {
		ownConfig = ownConfig || strings.HasPrefix(a, "-F")
	}
	if !ownConfig && !client.SSHConfigIncluded(home) {
		argv = append(argv, "-F", filepath.Join(home, "ssh_config"))
	}
	return syscall.Exec(bin, append(argv, args...), os.Environ())
}

// certificateSSH is the older way, for a server reached with a certificate the broker signs.
func certificateSSH(home, usr, grant string, args []string, at int, server string, kerr error) error {
	c, err := client.Open(home)
	if err != nil {
		if kerr == nil {
			return fmt.Errorf("no SecondKey key reaches %s. `secondkey status` lists the servers each key opens", server)
		}
		return err
	}
	l, err := c.Ensure(server, usr, grant, len(args) > at+1)
	if err != nil {
		return err
	}
	bin, err := exec.LookPath("ssh")
	if err != nil {
		return err
	}
	sshArgs, err := c.SSHArgs(l, server)
	if err != nil {
		return err
	}
	argv := append([]string{"ssh"}, args[:at]...)
	argv = append(append(argv, sshArgs...), args[at+1:]...)
	return syscall.Exec(bin, argv, os.Environ())
}

// isTerminal says whether f is a terminal a person types at (not /dev/null, a pipe or a file).
func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), ioctlGetTermios)
	return err == nil
}
