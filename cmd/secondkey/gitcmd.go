package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Git hosts: GitHub, GitLab and the like. A key for one is an enclave key whose one user is git.
// What differs from a server: nobody logs in to put the key there; the person pastes it into
// the site's settings, and SecondKey only checks that the site accepts it.

const gitUsage = `usage: secondkey git add github|gitlab|ADDRESS[:PORT] [--key NAME]

Makes a key in this Mac's chip for pushing to and pulling from a git host, as git: GitHub,
GitLab, or a host of your own. The steps: the policy (with sudo, once), the key (confirmed on
your phone), then you paste its public key into the site's settings, and SecondKey checks the
site accepts it. From then on git to that host goes through SecondKey and needs an unlock.
Your own entry for the host in ~/.ssh/config, if there is one, is renamed NAME-old.`

func cmdGit(args []string) error {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "-help" || args[0] == "help") {
		fmt.Println(gitUsage)
		return nil
	}
	if len(args) == 0 || args[0] != "add" {
		return errors.New(gitUsage)
	}
	site, key := "", ""
	for i := 1; i < len(args); i++ {
		switch a := args[i]; {
		case (a == "--key" || a == "-key") && i+1 < len(args):
			key = args[i+1]
			i++
		case strings.HasPrefix(a, "--key="):
			key = strings.TrimPrefix(a, "--key=")
		case a == "-h" || a == "--help" || a == "-help":
			fmt.Println(gitUsage)
			return nil
		case site == "" && !strings.HasPrefix(a, "-"):
			site = a
		default:
			return errors.New(gitUsage)
		}
	}
	if site == "" {
		return errors.New(gitUsage)
	}
	server, err := gitServer(site)
	if err != nil {
		return err
	}
	if key == "" {
		key = strings.ToLower(server.Name)
		if i := strings.IndexByte(key, '.'); i > 0 {
			key = key[:i]
		}
	}
	home := client.Home()
	f := client.NewFront(home)
	keys, err := f.Sync()
	if err != nil {
		return err
	}
	for _, k := range keys {
		for _, h := range k.Hosts {
			if h.Name == server.Name || (strings.EqualFold(h.Address, server.Address) && h.Port == server.Port) {
				return fmt.Errorf("key %s is for %s already. To finish putting it there: secondkey key install %s", k.Name, h.Name, k.Name)
			}
		}
		if k.Name == key {
			return fmt.Errorf("there is a key called %s already; give this one another name with --key NAME", key)
		}
	}
	// The person's own entry of the same name, if any, becomes NAME-old: their way in as before.
	if cands, err := client.SSHCandidates(home, "", nil, client.EntryOptions{Fast: true}); err == nil {
		for _, c := range cands {
			if c.Alias == server.Name && c.File != "" {
				server.Rename, server.File = true, c.File
			}
		}
	}
	plan := &wire.ImportPlan{Keys: []wire.ImportKey{{Name: key, Users: []string{wire.GitUser}, MaxTTL: "8h", Servers: []wire.ImportServer{server}}}}
	if err := plan.Check(); err != nil {
		return err
	}
	path := filepath.Join(home, "git-plan.json")
	b, _ := json.MarshalIndent(plan, "", "  ")
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Printf("Key %s, for %s as git, unlocked for at most 8 hours at a time.\n", key, server.Name)
	fmt.Printf("Once the key is made, git to %s goes through SecondKey and needs an unlock, yours too.\n", server.Name)
	fmt.Printf("The plan is in %s; to finish it later: secondkey import --plan %s\n\n", path, path)
	if err := importAll(f, plan, path); err != nil {
		return err
	}
	where := wire.GitSiteName(server.Address, server.Port)
	fmt.Printf("\nTo use it: secondkey unlock %s (or an agent asks with request_access), then git as usual.\n", key)
	fmt.Printf("Your old key for %s still works until you take it off your account there. While it is there, a program\n"+
		"that can reach your old key (1Password's agent, a file in ~/.ssh) can push without SecondKey. Remove it once\n"+
		"this key works for you.\n", where)
	return nil
}

// gitServer reads github, gitlab or an address with an optional port into a server.
func gitServer(site string) (wire.ImportServer, error) {
	switch strings.ToLower(site) {
	case "github", "github.com":
		return wire.ImportServer{Name: "github.com", Address: "github.com", Port: 22}, nil
	case "gitlab", "gitlab.com":
		return wire.ImportServer{Name: "gitlab.com", Address: "gitlab.com", Port: 22}, nil
	}
	addr, port := site, 22
	if h, p, err := net.SplitHostPort(site); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil {
			return wire.ImportServer{}, fmt.Errorf("%q: the port is not a number", site)
		}
		addr, port = h, n
	}
	s := wire.ImportServer{Name: strings.ToLower(addr), Address: addr, Port: port}
	if port != 22 {
		s.Name += "-" + strconv.Itoa(port)
	}
	if err := wire.ValidHostAddr(wire.HostAddr{Name: s.Name, Address: s.Address, Port: s.Port}); err != nil {
		return wire.ImportServer{}, err
	}
	return s, nil
}

// gitHost says whether h is a git host for key k: its one user is git.
func gitHost(k client.AgentKey, h wire.HostAddr) bool { return wire.GitUsers(k.UsersOn(h)) }

// gitInstall has the person add the key to their account on a git host, and waits until the
// host accepts it. Nothing is written anywhere by SecondKey: it holds no token for the site.
func gitInstall(k client.AgentKey, h wire.HostAddr, pub ssh.PublicKey) error {
	site := wire.GitSiteAt(h.Address, h.Port)
	name := wire.GitSiteName(h.Address, h.Port)
	if client.HostAccepts(h, wire.GitUser, pub) == "installed" {
		fmt.Printf("%s: done; %s accepts the key\n", h.Name, name)
		return nil
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	fmt.Printf("%s: add this public key to your account on %s, as an authentication key. A title such as \"SecondKey %s on this Mac\" helps you know it later.\n\n  %s\n\n", h.Name, name, k.Name, line)
	if runtime.GOOS == "darwin" {
		cmd := exec.Command("pbcopy")
		cmd.Stdin = strings.NewReader(line)
		if cmd.Run() == nil {
			fmt.Println("It is on the clipboard.")
		}
	}
	if site != nil {
		fmt.Printf("Paste it at %s\n", site.AddKeyURL)
		if runtime.GOOS == "darwin" {
			_ = exec.Command("open", site.AddKeyURL).Run()
		}
	} else {
		fmt.Printf("Paste it where %s takes SSH keys, in your account's settings.\n", h.Address)
	}
	wait := 10 * time.Minute
	if !isTerminal(os.Stdin) {
		wait = 5 * time.Minute
	}
	fmt.Printf("Waiting until %s accepts it (up to %s; Ctrl-C to stop)...\n", name, wait)
	for end := time.Now().Add(wait); time.Now().Before(end); {
		time.Sleep(4 * time.Second)
		switch client.HostAccepts(h, wire.GitUser, pub) {
		case "installed":
			fmt.Printf("%s: done; %s accepts the key\n", h.Name, name)
			return nil
		}
	}
	fmt.Printf("%s: not on %s yet\n", h.Name, name)
	return fmt.Errorf("%s does not accept the key yet. Once you have added it: secondkey key install %s", name, k.Name)
}

// gitUninstall tells the person where to take the key off a git host, and whether the host
// still accepts it. SecondKey cannot do it for them.
func gitUninstall(k client.AgentKey, h wire.HostAddr) {
	name := wire.GitSiteName(h.Address, h.Port)
	where := "in your account's SSH key settings on " + h.Address
	if site := wire.GitSiteAt(h.Address, h.Port); site != nil {
		switch site.Name {
		case "GitHub":
			where = "at https://github.com/settings/keys"
		case "GitLab":
			where = "at " + site.AddKeyURL
		}
	}
	fmt.Printf("%s: take the key off your account %s, yourself: SecondKey cannot. It is the one with fingerprint %s.\n", h.Name, where, k.Fingerprint)
	if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.PublicKey)); err == nil && client.HostAccepts(h, wire.GitUser, pub) == "refused" {
		fmt.Printf("%s: %s does not accept it any more\n", h.Name, name)
	}
}
