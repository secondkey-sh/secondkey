package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Signing files: a key that logs in nowhere and signs files as ssh-keygen -Y sign does (see
// internal/wire/signing.go). What it signs checks anywhere with ssh-keygen -Y verify.

const signUsage = `usage: secondkey sign add NAME --as NAMESPACE
       secondkey sign file NAME [--for 5m] [--reason WHY] [--scope process] FILE...
       secondkey sign signers NAME [--principal WHO]
       secondkey sign git NAME

add makes a key in this Mac's chip that signs files and logs in nowhere. NAMESPACE is what the
signatures are for, as in ssh-keygen -Y sign -n NAMESPACE: a signature made for one namespace
does not check for another. The steps: the policy (with sudo, once), the key (confirmed on your
phone).

file signs each FILE and writes FILE.sig beside it, in ssh-keygen's format. A locked key asks
you to approve an unlock first, for this terminal tab or agent, and waits. It stays unlocked
for the time approved; lock it sooner with: secondkey lock NAME
With --scope process the unlock is for this one command, and ends with it.

signers prints the line for an allowed-signers file, which ssh-keygen -Y verify -f FILE reads.
WHO is the name the signer has in that file (ssh-keygen's -I); without it, the namespace.

git says how to have git sign commits and tags with a key made with --as git, which is the
namespace git signs in: three git config lines, and the key to paste into GitHub or GitLab.
git then runs this program as its ssh-keygen (secondkey -Y sign). When the key is locked, this
Mac asks you to unlock it for the app git runs in, and git waits up to two minutes.`

// signMaxTTL is the longest unlock of a key that signs, unless the policy says otherwise:
// signing takes seconds, and everything signed in that time is good for as long as the key is.
const signMaxTTL = 30 * time.Minute

// signGitMaxTTL is the same for a key that signs as git: as long as a key for a git host,
// which it is used beside. Commits come through a working day, not in one go.
const signGitMaxTTL = 8 * time.Hour

// signTTL is the longest unlock a new key that signs as namespace gets.
func signTTL(namespace string) time.Duration {
	if namespace == wire.GitNamespace {
		return signGitMaxTTL
	}
	return signMaxTTL
}

// signDefaultFor is how long an unlock asked for by `secondkey sign file` lasts, unless --for
// or the key's own usual time says otherwise.
const signDefaultFor = 5 * time.Minute

func cmdSign(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "-help" || args[0] == "help" {
		if len(args) == 0 {
			return errors.New(signUsage)
		}
		fmt.Println(signUsage)
		return nil
	}
	var as, dur, reason, scope, principal string
	var pos []string
	for i := 1; i < len(args); i++ {
		flag := func(n string, to *string) bool {
			a := args[i]
			switch {
			case (a == "--"+n || a == "-"+n) && i+1 < len(args):
				*to = args[i+1]
				i++
			case strings.HasPrefix(a, "--"+n+"="):
				*to = strings.TrimPrefix(a, "--"+n+"=")
			default:
				return false
			}
			return true
		}
		switch a := args[i]; {
		case flag("as", &as), flag("for", &dur), flag("reason", &reason), flag("scope", &scope), flag("principal", &principal):
		case a == "--":
			pos = append(pos, args[i+1:]...)
			i = len(args)
		case strings.HasPrefix(a, "-"):
			return errors.New(signUsage)
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) == 0 {
		return errors.New(signUsage)
	}
	f := client.NewFront(client.Home())
	switch args[0] {
	case "add":
		if len(pos) != 1 || as == "" {
			return errors.New(signUsage)
		}
		return signAdd(f, pos[0], as)
	case "file":
		if len(pos) < 2 {
			return errors.New(signUsage)
		}
		return signFiles(f, pos[0], as, dur, reason, scope, pos[1:])
	case "git":
		if len(pos) != 1 {
			return errors.New(signUsage)
		}
		k, err := signKey(f, pos[0])
		if err != nil {
			return err
		}
		if !slices.Contains(k.Signs(), wire.GitNamespace) {
			return fmt.Errorf("key %s signs as %s, and git signs as git. Make one for git: secondkey sign add NAME --as git", k.Name, strings.Join(k.Signs(), ", "))
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.PublicKey))
		if err != nil {
			return fmt.Errorf("key %s is not made yet. Run: secondkey key create %s", k.Name, k.Name)
		}
		fmt.Print(gitSetup(k.Name, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))))
		return nil
	case "signers":
		if len(pos) != 1 {
			return errors.New(signUsage)
		}
		k, err := signKey(f, pos[0])
		if err != nil {
			return err
		}
		line, err := signersLine(k, principal)
		if err != nil {
			return err
		}
		fmt.Println(line)
		return nil
	}
	return errors.New(signUsage)
}

// signKey finds the key called name and says so if it does not sign files.
func signKey(f *client.Front, name string) (*client.AgentKey, error) {
	keys, err := f.Sync()
	if err != nil {
		return nil, err
	}
	for i := range keys {
		if keys[i].Name != name {
			continue
		}
		if keys[i].Signs() == nil {
			return nil, fmt.Errorf("key %s does not sign files: it is for %s", name, wire.OpensText(keys[i].Hosts, keys[i].Users))
		}
		return &keys[i], nil
	}
	return nil, fmt.Errorf("there is no key %s on this Mac. To make one that signs files: secondkey sign add %s --as NAMESPACE", name, name)
}

// signersLine is the key's line for an allowed-signers file. The namespaces are in it, so the
// file takes the key for nothing else, whatever it signed.
func signersLine(k *client.AgentKey, principal string) (string, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.PublicKey))
	if err != nil {
		return "", fmt.Errorf("key %s is not made yet. Run: secondkey key create %s", k.Name, k.Name)
	}
	ns := k.Signs()
	if principal == "" {
		principal = ns[0]
	}
	if strings.ContainsAny(principal, " \t\"\n,") {
		return "", fmt.Errorf("%q is not a name for a signers file: no spaces, commas or quotes", principal)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	return fmt.Sprintf("%s namespaces=\"%s\" %s", principal, strings.Join(ns, ","), line), nil
}

func signAdd(f *client.Front, name, namespace string) error {
	if !wire.ValidName(name) {
		return fmt.Errorf("%q is not a key name: use letters, digits, dot, dash and underscore", name)
	}
	if !wire.ValidSignNamespace(namespace) {
		return fmt.Errorf("%q is not a namespace this takes: letters, digits, dots, dashes and underscores, at most 59", namespace)
	}
	server := wire.SignServer(namespace)
	keys, err := f.Sync()
	if err != nil {
		return err
	}
	exists := false
	for _, k := range keys {
		if k.Name != name {
			continue
		}
		exists = true
		if !slices.Equal(k.Signs(), []string{namespace}) {
			return fmt.Errorf("there is a key called %s already, and it does not sign as %s; give this one another name", name, namespace)
		}
	}
	plan := &wire.ImportPlan{Keys: []wire.ImportKey{{Name: name, Users: []string{wire.SignUser}, MaxTTL: signTTL(namespace).String(),
		Servers: []wire.ImportServer{{Name: server, Address: wire.SignAddress, Port: wire.SignPort}}}}}
	if err := plan.Check(); err != nil {
		return err
	}
	if !exists {
		for _, k := range keys {
			if slices.Contains(k.Signs(), namespace) {
				return fmt.Errorf("key %s signs as %s already; a namespace has one key on this Mac", k.Name, namespace)
			}
		}
		path := filepath.Join(f.Home, "sign-plan.json")
		b, _ := json.MarshalIndent(plan, "", "  ")
		if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
			return err
		}
		fmt.Printf("Key %s, to sign files as %s, unlocked for at most %s at a time.\n\n", name, namespace, shortDuration(signTTL(namespace)))
		if err := importPolicy(f, path); err != nil {
			return err
		}
	}
	if err := importKeys(f, plan); err != nil {
		return err
	}
	if err := waitConfirmed(f, plan, "secondkey sign add "+name+" --as "+namespace); err != nil {
		return err
	}
	k, err := signKey(f, name)
	if err != nil {
		return err
	}
	line, err := signersLine(k, "")
	if err != nil {
		return err
	}
	if namespace == wire.GitNamespace {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.PublicKey))
		if err != nil {
			return err
		}
		fmt.Printf("\nKey %s is ready.\n\n%s", name, gitSetup(name, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))))
		return nil
	}
	fmt.Printf("\nKey %s is ready. To sign: secondkey sign file %s FILE   (it writes FILE.sig, after you approve an unlock)\n", name, name)
	fmt.Printf("\nWhoever checks the signatures needs this line in a signers file:\n\n%s\n\n", line)
	fmt.Printf("and checks with: ssh-keygen -Y verify -f SIGNERS -I %s -n %s -s FILE.sig < FILE\n\n", namespace, namespace)
	fmt.Println("What this does not do:")
	fmt.Println("  - It does not choose what is signed. While the key is unlocked, the program it is unlocked for can sign")
	fmt.Println("    any file as " + namespace + ". Unlock it for minutes, and lock it when the signing is done.")
	fmt.Println("  - A signature cannot be taken back. Locking the key stops new ones; those made stay good for as long")
	fmt.Println("    as the line above is in a signers file.")
	fmt.Println("  - The key cannot be copied or backed up: it works only in this Mac's chip. If this Mac is lost, so is")
	fmt.Println("    the key. Keep a second signer for anything that must outlive this Mac.")
	return nil
}

func signFiles(f *client.Front, name, as, dur, reason, scope string, files []string) error {
	k, err := signKey(f, name)
	if err != nil {
		return err
	}
	ns := k.Signs()
	switch {
	case as == "" && len(ns) == 1:
		as = ns[0]
	case as == "":
		return fmt.Errorf("key %s signs as %s. Say which: secondkey sign file %s --as NAMESPACE FILE", name, strings.Join(ns, ", "), name)
	case !slices.Contains(ns, as):
		return fmt.Errorf("key %s does not sign as %s; it signs as %s", name, as, strings.Join(ns, ", "))
	}
	for _, path := range files {
		if st, err := os.Stat(path); err != nil || st.IsDir() {
			return fmt.Errorf("%s is not a file to sign", path)
		}
	}
	server := wire.SignServer(as)
	switch {
	case k.Status == "missing":
		return fmt.Errorf("key %s is declared but not made yet. Run: secondkey key create %s", k.Name, k.Name)
	case k.Status == "mismatch":
		return fmt.Errorf("key %s on this Mac is not the one the broker has under that name. Run: secondkey key list", k.Name)
	case k.Status == "unconfirmed":
		return fmt.Errorf("key %s waits for you to confirm it with your passkey on the approval site's first page", k.Name)
	case k.Covers(server):
	case k.WaitingHere() != "":
		return fmt.Errorf("request %s to unlock key %s is already waiting. Approve or deny it on your phone, then run this again", k.WaitingHere(), k.Name)
	default:
		if err := unlockToSign(f, k, as, dur, reason, scope, files); err != nil {
			return err
		}
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.PublicKey))
	if err != nil {
		return fmt.Errorf("key %s has no public key on this Mac: %v", name, err)
	}
	for _, path := range files {
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		sig, err := client.SignFile(f.Sock, pub, as, in)
		in.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if err := os.WriteFile(path+".sig", sig, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "secondkey: signed %s as %s: %s.sig\n", path, as, path)
	}
	return nil
}

// unlockToSign asks for an unlock of a key that signs and waits for the answer.
func unlockToSign(f *client.Front, k *client.AgentKey, namespace, dur, reason, scope string, files []string) error {
	if reason == "" {
		// As for ssh: a person at a terminal named the files; a script or an AI agent says why.
		if !isTerminal(os.Stdin) {
			return fmt.Errorf("key %s is locked, and with no terminal an unlock needs a reason. Add one: secondkey sign file %s --reason \"what is signed and why\" FILE", k.Name, k.Name)
		}
		names := make([]string, len(files))
		for i, p := range files {
			names[i] = filepath.Base(p)
		}
		reason = "sign " + strings.Join(names, ", ") + ", typed at the terminal"
		if len(reason) > 200 {
			reason = fmt.Sprintf("sign %d files, typed at the terminal", len(files))
		}
	}
	if dur == "" {
		d := signDefaultFor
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
	var only []string
	if len(k.Signs()) > 1 {
		only = []string{wire.SignServer(namespace)}
	}
	fmt.Fprintf(os.Stderr, "secondkey: key %s is locked. Asking to unlock it to sign as %s, for %s.\n", k.Name, namespace, shown)
	rep, err := f.Call(&client.AgentRequest{Op: "unlock", Key: k.Name, Duration: dur, Reason: reason, Hosts: only, Scope: scope}, true)
	if err != nil {
		return err
	}
	if rep, err = waitApproval(f, rep); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "secondkey: key %s is unlocked to sign as %s, for %s. To lock it sooner: secondkey lock %s\n",
		k.Name, namespace, shortDuration(time.Duration(rep.Left)*time.Second), k.Name)
	return nil
}
