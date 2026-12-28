package main

import (
	"bufio"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// DigitalOcean: a key that opens no server, but a DigitalOcean team (see internal/wire/cloud.go).
// An API token is kept under it, encrypted to the chip. A DigitalOcean token does not end by
// itself, so no program is handed one: doctl is pointed at an address on this Mac, and each
// call it makes goes to the local agent, which makes it to DigitalOcean with the token while
// the key is unlocked.

const doUsage = `usage: secondkey digitalocean add [NAME]
       secondkey digitalocean run [NAME] -- COMMAND...
       secondkey doctl ARGUMENTS...
       secondkey digitalocean remove NAME

add keeps a DigitalOcean API token under a key in this Mac's chip (NAME, or digitalocean). It
asks for the token, or reads it as one line from standard input. The steps: DigitalOcean is
asked which team the token is for, the policy (with sudo, once), the key (confirmed with your
passkey), and then the token is stored.

doctl runs the doctl command with its calls going through SecondKey: secondkey doctl compute
droplet list. run does the same for any command that calls DigitalOcean's API: secondkey
digitalocean run -- terraform plan. The token never reaches the command: the local agent makes
each call itself, only while the key is unlocked for the program that asks, and a lock ends it
at once. With several keys for DigitalOcean, name one, or set SECONDKEY_DIGITALOCEAN_KEY.

remove forgets the token and leaves the key. It cannot be read back, so remove, and add over
another token, take an administrator (sudo) where the local agent runs as a service.`

const doProgram = "doctl"

func cmdDigitalOcean(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "-help" || args[0] == "help" {
		if len(args) == 0 {
			return errors.New(doUsage)
		}
		fmt.Println(doUsage)
		return nil
	}
	f := client.NewFront(client.Home())
	if args[0] == "run" {
		name, rest := "", args[1:]
		if len(rest) > 0 && rest[0] != "--" {
			name, rest = rest[0], rest[1:]
		}
		if len(rest) < 2 || rest[0] != "--" {
			return errors.New(doUsage)
		}
		return doRun(f, name, rest[1:])
	}
	if len(args) > 2 || (len(args) == 2 && !wire.ValidName(args[1])) {
		return errors.New(doUsage)
	}
	name := ""
	if len(args) == 2 {
		name = args[1]
	}
	switch args[0] {
	case "add":
		if name == "" {
			name = "digitalocean"
		}
		return doAdd(f, name)
	case "remove":
		if name == "" {
			return errors.New(doUsage)
		}
		if _, err := lastStep(f, "forget-access-key", name); err != nil {
			return err
		}
		_, _ = f.Sync()
		fmt.Printf("Key %s keeps no API token any more. The key itself is still there; to remove it too: secondkey key delete %s\n", name, name)
		fmt.Println("The token still works at DigitalOcean. If it is not used anywhere else, delete it in the control panel, under API.")
		return nil
	}
	return errors.New(doUsage)
}

// cmdDoctl is `secondkey doctl ...`: the doctl command, with its calls made by SecondKey.
func cmdDoctl(args []string) error {
	return doRun(client.NewFront(client.Home()), "", append([]string{doProgram}, args...))
}

// readToken gets the API token from the person: asked for at a terminal, unseen, or one line on
// standard input. Never from the arguments, which other programs see.
func readToken() (string, error) {
	in := bufio.NewReader(os.Stdin)
	if isTerminal(os.Stdin) {
		return readHidden(in, "DigitalOcean API token (not shown): ")
	}
	line, err := in.ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("give the API token on standard input, on one line")
	}
	return strings.TrimSpace(line), nil
}

func doAdd(f *client.Front, name string) error {
	if !wire.ValidName(name) {
		return fmt.Errorf("%q is not a key name: use letters, digits, dot, dash and underscore", name)
	}
	token, err := readToken()
	if err != nil {
		return err
	}
	// Which team it is for comes from DigitalOcean, so nobody has to type an id. The local
	// agent asks, as it does for the app: one road for both.
	asked, err := f.Call(&client.AgentRequest{Op: "cloud.who", Cloud: wire.CloudDigitalOcean, Secret: []byte(token)}, false)
	if err := agentErr(asked, err); err != nil {
		return err
	}
	if asked.Cloud == nil || asked.Cloud.Cloud != wire.CloudDigitalOcean || !wire.ValidDigitalOceanTeam(asked.Cloud.Account) {
		return errors.New("the local agent is older than this command and keeps no DigitalOcean tokens; upgrade SecondKey")
	}
	team, who := asked.Cloud.Account, asked.Cloud.Identity
	fmt.Printf("This API token is %s (DigitalOcean team %s).\n", who, team)
	server := wire.DigitalOceanServer(team)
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
		if k.Cloud == nil || k.Cloud.Cloud != wire.CloudDigitalOcean || k.Cloud.Account != team {
			return fmt.Errorf("there is a key called %s already, and it is not for DigitalOcean team %s; give this one another name: secondkey digitalocean add NAME", name, team)
		}
	}
	plan := &wire.ImportPlan{Keys: []wire.ImportKey{{Name: name, Users: []string{wire.DigitalOceanUser}, MaxTTL: "1h",
		Servers: []wire.ImportServer{{Name: server, Address: wire.DigitalOceanAddress, Port: wire.DigitalOceanPort}}}}}
	if err := plan.Check(); err != nil {
		return err
	}
	if !exists {
		for _, k := range keys {
			for _, h := range k.Hosts {
				if h.Name == server {
					return fmt.Errorf("key %s is for DigitalOcean team %s already. To give it this token instead: secondkey digitalocean add %s", k.Name, team, k.Name)
				}
			}
		}
		path := filepath.Join(f.Home, "digitalocean-plan.json")
		sum, err := savePlan(path, plan)
		if err != nil {
			return err
		}
		fmt.Printf("Key %s, for DigitalOcean team %s, unlocked for at most 1 hour at a time.\n\n", name, team)
		if err := importPolicy(f, path, sum); err != nil {
			return err
		}
	}
	if err := importKeys(f, plan); err != nil {
		return err
	}
	if err := waitConfirmed(f, plan, "secondkey digitalocean add "+name); err != nil {
		return err
	}
	store := func() (*client.AgentReply, error) {
		return f.Call(&client.AgentRequest{Op: "cloud.add", Key: name, Secret: []byte(token)}, false)
	}
	rep, err := store()
	if err == nil && rep.NeedsAdmin {
		// It keeps another token, which goes only for an administrator.
		fmt.Printf("Key %s keeps another API token, which this one replaces.\n", name)
		if _, err := lastStep(f, "forget-access-key", name); err != nil {
			return fmt.Errorf("the new token was not stored, and the old one is still there: %w", err)
		}
		rep, err = store()
	}
	if err := agentErr(rep, err); err != nil {
		return err
	}
	fmt.Printf("\nStored. The token is now encrypted to this Mac's chip, under key %s, and opens only while that key is unlocked.\n", name)
	fmt.Printf("\nTo use it: secondkey doctl ... in place of doctl, for example: secondkey doctl account get\n"+
		"For other tools: secondkey digitalocean run -- terraform plan\n"+
		"Unlock first with secondkey unlock %s (or an agent asks with request_access). Without an unlock, the command\n"+
		"asks you to approve one and waits up to two minutes.\n\n", name)
	fmt.Println("What to do now, yourself:")
	fmt.Println("  - Take this token out of doctl (doctl auth remove --context default), out of your shell's files and anywhere\n" +
		"    else it is written. While it is there, any program can use DigitalOcean without SecondKey.")
	fmt.Println("  - Better still, make a new token in the control panel, with only the scopes the work needs, add that one\n" +
		"    here, and delete the old one: whatever copied the old one from a file keeps working until it is deleted.")
	fmt.Println("What this does not do: the command never gets the token, but it gets DigitalOcean's answers. Some hold\n" +
		"secrets of their own (a cluster's kubeconfig, a registry's login, a database's password), and those work\n" +
		"after you lock the key. One unlock covers everything the token may do in that team.")
	return nil
}

// doEndpoint passes a tool's calls to the local agent, which makes them to DigitalOcean with
// the token it keeps. Only a caller with the secret of this run is passed on: the command and
// what it starts were given it in place of a token.
func doEndpoint(f *client.Front, key, secret string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refuse := func(status int, why string) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "secondkey", "message": why})
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+secret)) != 1 {
			refuse(http.StatusUnauthorized, "not a call from the command SecondKey runs")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
		if err != nil {
			refuse(http.StatusRequestEntityTooLarge, "SecondKey: the call sends more than this carries")
			return
		}
		rep, err := f.Call(&client.AgentRequest{Op: "cloud.call", Key: key, Call: &wire.CloudCall{
			Method: r.Method, Path: r.URL.RequestURI(), ContentType: r.Header.Get("Content-Type"), Body: body}}, false)
		if err := agentErr(rep, err); err != nil {
			why := err.Error()
			if why == "unknown operation" {
				why = "the local agent is older than this command and makes no calls to DigitalOcean; upgrade SecondKey"
			}
			refuse(http.StatusBadGateway, "SecondKey: "+why)
			return
		}
		if rep.Answer == nil || rep.Answer.Status < 100 || rep.Answer.Status > 599 {
			refuse(http.StatusBadGateway, "SecondKey: the local agent answered without DigitalOcean's answer")
			return
		}
		for name, v := range rep.Answer.Headers {
			w.Header().Set(name, v)
		}
		if rep.Answer.ContentType != "" {
			w.Header().Set("Content-Type", rep.Answer.ContentType)
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(rep.Answer.Body)))
		w.WriteHeader(rep.Answer.Status)
		if r.Method != "HEAD" {
			_, _ = w.Write(rep.Answer.Body)
		}
	})
}

// doRun runs a command with DigitalOcean's API at an address on this Mac, and the secret of
// this run where the command looks for a token.
func doRun(f *client.Front, name string, command []string) error {
	key, err := cloudKeyOf(f, wire.CloudDigitalOcean, name)
	if err != nil {
		return err
	}
	prog, err := exec.LookPath(command[0])
	if err != nil {
		if command[0] == doProgram {
			return errors.New("the doctl command is not installed on this Mac. Install it first: brew install doctl")
		}
		return fmt.Errorf("%s: no such command", command[0])
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("no port on this Mac for the command to call: %w", err)
	}
	defer ln.Close()
	secret := runSecret()
	srv := serveOwn(ln, doEndpoint(f, key, secret))
	defer srv.Close()
	// doctl reads the first two, Terraform's provider the third as well.
	env := cloudEnv([]string{"DIGITALOCEAN_API_URL", "DIGITALOCEAN_ACCESS_TOKEN", "DIGITALOCEAN_TOKEN", "DIGITALOCEAN_CONTEXT"},
		"DIGITALOCEAN_API_URL=http://127.0.0.1:"+strconv.Itoa(ln.Addr().(*net.TCPAddr).Port),
		"DIGITALOCEAN_ACCESS_TOKEN="+secret, "DIGITALOCEAN_TOKEN="+secret)
	dropped := catchInterrupt()
	defer signal.Stop(dropped)
	return cloudExec(prog, command[1:], env, func() { _ = srv.Close() })
}
