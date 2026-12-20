package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Signing commits and tags.
//
// With gpg.format = ssh, git signs and checks by running one program as it would ssh-keygen:
// `PROGRAM -Y sign -n git -f KEYFILE [-U] FILE` to sign, and -Y find-principals, verify and
// check-novalidate to check. The program is named whole in gpg.ssh.program, with no arguments
// of ours, so `secondkey -Y ...` is that program: it signs when the key named is one of this
// Mac's keys that sign files, and hands everything else to the real ssh-keygen unchanged, so
// that checking signatures, and signing with a key in a file, go on as before.
//
// Plain ssh-keygen cannot use such a key: the local agent lists it to no program (rule 14).
// This asks for the signature by the public key instead, and the agent signs only what
// OpenSSH has a key sign for a file, for a namespace the approval names.

const sshKeygenUsage = `usage: secondkey -Y sign -n NAMESPACE -f KEYFILE [FILE...]

What git runs to sign a commit or a tag, when gpg.ssh.program is this program. KEYFILE holds
the public key of a key that signs files (secondkey sign add NAME --as git). Anything else,
and every other -Y action, goes to ssh-keygen as it is. To set git up: secondkey sign git NAME`

// keygenArgs is what of ssh-keygen's command line this reads.
type keygenArgs struct {
	action, namespace, keyFile string
	files                      []string
}

// parseKeygen reads ssh-keygen's arguments for -Y. ok is false for a command line this does
// not understand, which then goes to ssh-keygen untouched.
func parseKeygen(args []string) (k keygenArgs, ok bool) {
	// Of ssh-keygen's options that -Y actions take: these have a value, the rest have none.
	valued := "YnfOIsr"
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			k.files = append(k.files, args[i+1:]...)
			break
		}
		if len(a) < 2 || a[0] != '-' {
			k.files = append(k.files, a)
			continue
		}
		if !strings.ContainsRune(valued, rune(a[1])) {
			if len(a) != 2 || !strings.ContainsRune("Uqv", rune(a[1])) {
				return k, false
			}
			continue
		}
		v := a[2:]
		if v == "" {
			if i+1 >= len(args) {
				return k, false
			}
			i++
			v = args[i]
		}
		switch a[1] {
		case 'Y':
			k.action = v
		case 'n':
			k.namespace = v
		case 'f':
			k.keyFile = v
		}
	}
	return k, k.action != ""
}

// cmdSSHKeygen is `secondkey -Y ...`. args starts at -Y.
func cmdSSHKeygen(args []string) error {
	if len(args) == 2 && (args[1] == "-h" || args[1] == "--help" || args[1] == "help") {
		fmt.Println(sshKeygenUsage)
		return nil
	}
	k, ok := parseKeygen(args)
	if !ok || k.action != "sign" || k.keyFile == "" || !wire.ValidSignNamespace(k.namespace) {
		return realSSHKeygen(args)
	}
	// The key file is a public key when git was given the key itself (user.signingkey =
	// key::...), or the path of a .pub file. A private key in a file is ssh-keygen's to use.
	b, err := os.ReadFile(k.keyFile)
	if err != nil {
		return realSSHKeygen(args)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		return realSSHKeygen(args)
	}
	f := client.NewFront(client.Home())
	keys, err := f.Sync()
	if err != nil {
		// With no local agent there is no telling whose key this is. ssh-keygen says what it
		// can do with it; if the key is one of ours, that is nothing, and this says why.
		fmt.Fprintf(os.Stderr, "secondkey: the local agent does not answer (%v), so this goes to ssh-keygen, which cannot use a SecondKey key.\n", err)
		return realSSHKeygen(args)
	}
	var key *client.AgentKey
	for i := range keys {
		p, _, _, _, err := ssh.ParseAuthorizedKey([]byte(keys[i].PublicKey))
		if err == nil && bytes.Equal(p.Marshal(), pub.Marshal()) {
			key = &keys[i]
		}
	}
	if key == nil {
		return realSSHKeygen(args)
	}
	ns := key.Signs()
	server := wire.SignServer(k.namespace)
	switch {
	case ns == nil:
		return fmt.Errorf("key %s logs in to servers and signs no file. Make one that signs: secondkey sign add NAME --as %s", key.Name, k.namespace)
	case !slices.Contains(ns, k.namespace):
		return fmt.Errorf("key %s signs as %s, not as %s. Make one that does: secondkey sign add NAME --as %s", key.Name, strings.Join(ns, ", "), k.namespace, k.namespace)
	case key.Status == "missing":
		return fmt.Errorf("key %s is declared but not made yet. Run: secondkey key create %s", key.Name, key.Name)
	case key.Status == "mismatch":
		return fmt.Errorf("key %s on this Mac is not the one the broker has under that name. Run: secondkey key list", key.Name)
	case key.Status == "unconfirmed":
		return fmt.Errorf("key %s waits for you to confirm it with your passkey on the approval site's first page", key.Name)
	}
	asked := false
	if !key.Covers(server) {
		if k.namespace != wire.GitNamespace {
			// Only git is asked for by the Mac itself. Anything else says why first.
			return fmt.Errorf("key %s is locked. Sign with: secondkey sign file %s --as %s FILE   (it asks you to unlock the key, with a reason)", key.Name, key.Name, k.namespace)
		}
		asked = true
		// git keeps what this program says for itself unless it fails, so a person at a
		// terminal is told there why git waits. With no terminal, the Touch ID window or the
		// phone is what they see, and git shows this if the signing fails.
		note := os.Stderr
		if tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0); err == nil {
			defer tty.Close()
			note = tty
		}
		fmt.Fprintf(note, "secondkey: the key %s is locked. SecondKey asks you to unlock it for this app, to sign as git: "+
			"approve with Touch ID on this Mac or on your phone. git waits up to two minutes.\n", key.Name)
	}
	sign := func(in io.Reader, out func([]byte) error) error {
		sig, err := client.SignFile(f.Sock, pub, k.namespace, in)
		if err != nil {
			if asked {
				return fmt.Errorf("key %s stayed locked: the unlock was not approved in time, or was denied. Approve it and run git again, or unlock first: secondkey unlock %s", key.Name, key.Name)
			}
			return err
		}
		return out(sig)
	}
	if len(k.files) == 0 {
		// As ssh-keygen: what comes on standard input, and the signature on standard output.
		return sign(os.Stdin, func(sig []byte) error { _, err := os.Stdout.Write(sig); return err })
	}
	for _, path := range k.files {
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		err = sign(in, func(sig []byte) error { return os.WriteFile(path+".sig", sig, 0o644) })
		in.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	return nil
}

// realSSHKeygen becomes the system's ssh-keygen with the same arguments, files and exit code.
func realSSHKeygen(args []string) error {
	prog := "/usr/bin/ssh-keygen"
	if _, err := os.Stat(prog); err != nil {
		if prog, err = exec.LookPath("ssh-keygen"); err != nil {
			return errors.New("there is no ssh-keygen on this machine to hand this to")
		}
	}
	return syscall.Exec(prog, append([]string{"ssh-keygen"}, args...), os.Environ())
}

// gitProgram is what gpg.ssh.program is set to: the installed program, which root owns, when
// there is one, and otherwise this one.
func gitProgram() string {
	prog := "/Library/SecondKey/bin/secondkey"
	if _, err := os.Stat(prog); err != nil {
		if p, err := os.Executable(); err == nil {
			return p
		}
	}
	return prog
}

// gitSetup is what a person does to have git sign with key, and what that does not do.
func gitSetup(name string, pub string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "To have git sign with key %s, run these three:\n\n", name)
	fmt.Fprintf(&b, "  git config --global gpg.format ssh\n")
	fmt.Fprintf(&b, "  git config --global gpg.ssh.program %s\n", gitProgram())
	fmt.Fprintf(&b, "  git config --global user.signingkey 'key::%s'\n\n", pub)
	fmt.Fprintf(&b, "Then git commit -S and git tag -s sign. To sign every commit and tag without -S:\n\n")
	fmt.Fprintf(&b, "  git config --global commit.gpgsign true\n")
	fmt.Fprintf(&b, "  git config --global tag.gpgsign true\n\n")
	fmt.Fprintf(&b, "For GitHub or GitLab to show the commits as verified, add this in the site's settings as a signing key\n")
	fmt.Fprintf(&b, "(GitHub: Settings, SSH and GPG keys, New SSH key, Key type: Signing Key):\n\n")
	fmt.Fprintf(&b, "  %s\n\n", pub)
	fmt.Fprintf(&b, "For git on this Mac to check signatures (git log --show-signature), give it a file of signers:\n\n")
	fmt.Fprintf(&b, "  secondkey sign signers %s --principal \"$(git config user.email)\" >> ~/.ssh/allowed_signers\n", name)
	fmt.Fprintf(&b, "  git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers\n\n")
	fmt.Fprintf(&b, "When git signs and the key is locked, this Mac asks you to unlock it for the app git runs in, and git waits\n")
	fmt.Fprintf(&b, "up to two minutes. Without --global the settings are for the one repository you are in.\n\n")
	fmt.Fprintf(&b, "What this does not do:\n")
	fmt.Fprintf(&b, "  - It does not show you the commits. While the key is unlocked, any program in the app it is unlocked for\n")
	fmt.Fprintf(&b, "    can sign any commit or tag as you, an AI agent in that app too.\n")
	fmt.Fprintf(&b, "  - A signature cannot be taken back. If one was made that should not have been, take the key off the site.\n")
	fmt.Fprintf(&b, "  - A signed commit says this key signed it. It does not say anybody read the change.\n")
	fmt.Fprintf(&b, "  - The key cannot be copied or backed up. On another Mac you make another key and add it to the site too.\n")
	return b.String()
}
