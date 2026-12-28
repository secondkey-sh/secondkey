// Command secondkey is the one binary for the broker (signer, serve, admin) and for the agent
// machine (agent-init, request, ssh, status, release, scopes).
package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/audit"
	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/frontend"
	"github.com/secondkey-sh/secondkey/internal/hostsetup"
	"github.com/secondkey-sh/secondkey/internal/mcpserver"
	"github.com/secondkey-sh/secondkey/internal/notify"
	"github.com/secondkey-sh/secondkey/internal/policy"
	"github.com/secondkey-sh/secondkey/internal/signer"
	"github.com/secondkey-sh/secondkey/internal/signerd"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// version is set when a release is built (packaging/macos/build-pkg.sh).
var version = "dev"

const usage = `secondkey: keys for AI agents that work only while you approve (prototype)

On the agent machine:
  secondkey agent-init --broker URL --name NAME    create the enrolment key
  secondkey request --hosts H[,H|label:L] --user U [--for 2h] [--reason TEXT]
                    [--command CMD [--repeat]]     a command runs at most once per host unless --repeat
  secondkey ssh [--for 30m] [--reason TEXT] [ssh options] HOST [COMMAND...]
                                                   ssh; if HOST's key is locked, first asks for an
                                                   unlock of HOST only and waits for your approval
  secondkey status                                 live grants and pending requests
  secondkey name ["Office Mac" | --clear]          show or set what this Mac is called on your other
                                                   Macs and in its app; its name in the policy stays
  secondkey release ID                             give a grant back early
  secondkey scopes                                 what this agent may ask for
  secondkey mcp                                    the same operations as MCP tools, on stdio

Enclave keys (a long-lived SSH key in this Mac's Secure Enclave, usable only while unlocked):
  secondkey key create NAME                        make the key; an approver then confirms it
  secondkey key list
  secondkey key check NAME                         ask each of its servers whether it accepts the key
                                                   (no unlock needed)
  secondkey key times NAME [--max-ttl 8h] [--default-ttl 1h]
                                                   show or change how long it may be unlocked, and for
                                                   how long when nobody asks for a time (with sudo)
  secondkey key open-only NAME [on|off]           show or change whether only the approval pages may
                                                   unlock it, and not the Mac or its programs (with sudo)
  secondkey key until-locked NAME [on|off]        show or change whether an unlock a program asks for
                                                   stays until you lock it, at most 7 days (with sudo)
  secondkey key users NAME [root,deploy]          show or change who it logs in as on servers that name
                                                   nobody of their own (with sudo); then key install
  secondkey key remove-server NAME SERVER [--via H] [--force]
                                                   take its line off SERVER with your own ssh, then the
                                                   server out of the key (with sudo); refuses if that
                                                   ssh cannot log in
  secondkey key move-server FROM SERVER [--to KEY] [--via H] [--force]
                                                   give SERVER a new key of its own (or KEY): FROM's
                                                   line comes off it with your own ssh, the policy
                                                   changes (with sudo), you confirm the new key with
                                                   a passkey, its line goes on; run again to go on
  secondkey key install NAME [SERVER] [--via H]   put the key on its servers over your own ssh (no
                                                   sudo); --via: reach the server as ssh H, else
                                                   the name ~/.ssh/config gives its address
  secondkey key uninstall NAME [SERVER] [--via H] take this Mac's line for the key off its servers
  secondkey import [--config FILE] [--each]        bring servers from your ssh config into
                                                   SecondKey: keys, policy, passkey, servers
  secondkey git add github|gitlab|ADDRESS[:PORT]   a key for pushing to and pulling from a git host:
                                                   policy, passkey, then you paste it into the site
  secondkey aws add [NAME]                         a key for an AWS account: keeps an IAM user's access key
                                                   encrypted to the chip; the aws command gets credentials
                                                   only while the key is unlocked (secondkey aws help)
  secondkey azure add [NAME]                       a key for an Azure tenant: keeps your sign-in to Microsoft
                                                   encrypted to the chip (secondkey azure help)
  secondkey az ARGUMENTS...                        the az command, with tokens from SecondKey only while
                                                   that key is unlocked; azure run -- COMMAND for other tools
  secondkey digitalocean add [NAME]                a key for a DigitalOcean team: keeps an API token encrypted
                                                   to the chip (secondkey digitalocean help)
  secondkey doctl ARGUMENTS...                     the doctl command: the local agent makes its calls with the
                                                   token, only while that key is unlocked; the command never
                                                   gets the token; digitalocean run -- COMMAND for other tools
  secondkey sign add NAME --as NAMESPACE           a key that signs files and logs in nowhere
  secondkey sign file NAME FILE...                 sign files with it, as ssh-keygen -Y sign does: writes
                                                   FILE.sig, after you approve an unlock (secondkey sign help)
  secondkey servers [--json]                       each server, its keys, and where it is written
  secondkey servers use NAME                       let SecondKey take a name that means another place here now
                                                   down: the broker, SecondKey's and your ssh config
  secondkey key rotate NAME [--force]              a new key; first checks your own ssh reaches
                                                   its servers, which installing it will need (with
                                                   sudo, once the key is confirmed)
  secondkey key delete NAME [--force]              takes its line off the servers with your own ssh,
                                                   then deletes it; refuses if that ssh cannot
                                                   log in, which may mean SecondKey is your only
                                                   way in (with sudo, once the key is confirmed)
  secondkey unlock NAME [--hosts A,B] [--for 2h] [--scope session|app|any] [--reason TEXT]
                                                   ask for the key to be unlocked, for all of its
                                                   hosts or only some; waits for approval
  secondkey lock NAME | all                        forget the unlock secret now and give the grant back;
                                                   all: every key that is unlocked or waiting
  secondkey phone ready                            give an iPhone its copy of each key it cannot approve
                                                   yet (a key kept only with passkeys): a one-minute
                                                   unlock of each, approved with your passkey
  secondkey notify [test [phone|backup]]           how you are told a request waits, whether your
                                                   phone has been showing its notifications, and a
                                                   test of each way
  secondkey notify telegram-chat < TOKEN-FILE      the chat id of whoever wrote to a Telegram bot,
                                                   for admin notify set telegram
  secondkey activity [--key NAME] [--json]         what this Mac asked for and how each request ended,
                                                   newest first, as the approval service recorded it;
                                                   other Macs' requests are on the approval site
  secondkey approve-for list | add URL NAME | remove URL
                                                   let this Mac's Touch ID approve for a Mac that has
                                                   another broker
  secondkey trust list | add [APPROVER] | remove CODE
                                                   the passkeys this Mac accepts approvals from. The
                                                   local agent unlocks on no other; the broker cannot
                                                   change the list
  secondkey trust hosts | host NAME                the host keys this Mac knows its servers by; forget
                                                   one after the server was rebuilt
  secondkey agent                                  the local SSH agent (started by unlock if needed)
  secondkey agent-info                             the local agent's name and public key, for the policy file
The local agent may run from your own home, or as a service under its own account
(packaging/macos/setup.sh), which keeps the keys and the unlock secret from your other programs.

On the broker:
  secondkey admin init                             create the CA key
  secondkey signer                                 the signer process (holds the CA key)
  secondkey serve [--listen :8443] [--tls-cert F --tls-key F]
                                                   the front end: agent API and web pages (holds no key)
  secondkey admin approver add NAME                enrol a passkey: prints a one-time link, then
                                                   asks you to confirm the code the page shows. This
                                                   and the next stop when the site's tailnet address
                                                   does not lead to this Mac (--unchecked-site: skip)
  secondkey admin approver code NAME               a one-time code that lets the Passkeys page add a
                                                   passkey; the page also needs a passkey signature.
                                                   Then waits, and offers the new passkey to this Mac
  secondkey admin approver list | remove NAME
  secondkey admin approver export [NAME]           the passkeys, for a Mac whose broker is on another
                                                   machine: sudo secondkey trust add < FILE
  secondkey admin phone add NAME [--url ADDRESS]   pair an iPhone whose Face ID approves unlocks: shows
                                                   a code to scan, asks you to compare a code, waits
                                                   for your passkey, then lets this Mac accept it
  secondkey admin phone list | remove NAME
  secondkey admin phone reach on|off               whether the app reaches this Mac through the relay too,
                                                   where the phone cannot reach the Mac's own address
                                                   (no Tailscale on it). On unless turned off
  secondkey admin pending | grants
  secondkey admin deny ID | revoke ID              the console can take access away, never grant it
  secondkey admin host-setup HOST                  print the setup script for a host
  secondkey admin host-setup --key NAME HOST       print the script that installs an enclave key
  secondkey admin key list | line NAME | box-pub   enclave keys, a key's authorized_keys line, and the
                                                   key their unlock secrets are sent to
  secondkey admin key add NAME --servers "web1=203.0.113.10 ibvm" [--users root] [--max-ttl 2h]
                                                   declare a key in the policy file and reload;
                                                   ubuntu@web1=... for a server with another user
  secondkey admin key times NAME [--max-ttl 8h] [--default-ttl 1h]
                                                   a key's longest unlock and its usual one; 0 takes
                                                   the usual one out
  secondkey admin key open-only NAME [on|off]      only the approval pages may unlock it, or the Mac too
  secondkey admin key until-locked NAME [on|off]   an unlock for one app or session stays until locked
  secondkey admin key users NAME [root,deploy]     who it logs in as, where a server names nobody
  secondkey admin key remove-server NAME SERVER    take a server out of a key, and out of the policy
  secondkey admin key move-server FROM SERVER TO   move a server to another key, made new if need be
                                                   file if nothing else uses it; not its line on it
  secondkey admin key remove NAME                  take a key, and the servers only it used, out of
                                                   the policy file and reload
  secondkey admin agent add NAME PUBKEY            let another Mac talk to this broker, to approve with its
                                                   Touch ID; PUBKEY is what agent-info prints there
  secondkey admin agent allow-from ADDRESS         let the agent's certificates be used from this address
                                                   too (source_addresses), for a server that sees the
                                                   Mac through a router; then install the key again
  secondkey admin check-policy | reload | ca-pub | log verify
  secondkey admin notify set ntfy | telegram --chat ID | none
                                                   how you are told when no phone shows the home-screen
                                                   notification; the Telegram token is read from
                                                   standard input or --token-file, never an argument
  secondkey admin notify-test                      send a test notification

Broker paths come from --policy, --state-dir and --run-dir, or from SECONDKEY_POLICY,
SECONDKEY_STATE and SECONDKEY_RUN.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "signer":
		err = cmdSigner(args)
	case "serve":
		err = cmdServe(args)
	case "admin":
		err = cmdAdmin(args)
	case "agent-init":
		err = cmdAgentInit(args)
	case "request":
		err = cmdRequest(args)
	case "ssh":
		err = cmdSSH(args)
	case "status":
		err = cmdStatus()
	case "name":
		err = cmdName(args)
	case "release":
		err = cmdRelease(args)
	case "scopes":
		err = cmdScopes()
	case "key":
		err = cmdKey(args)
	case "git":
		err = cmdGit(args)
	case "aws":
		err = cmdAWS(args)
	case "azure":
		err = cmdAzure(args)
	case "az":
		err = cmdAz(args)
	case "digitalocean":
		err = cmdDigitalOcean(args)
	case "doctl":
		err = cmdDoctl(args)
	case "sign":
		err = cmdSign(args)
	case "notify":
		err = cmdNotify(args)
	case "activity":
		err = cmdActivity(args)
	case "import":
		err = cmdImport(args)
	case "servers":
		err = cmdServers(args)
	case "ssh-note":
		// Run by ssh_config before ssh uses an enclave key; see client.NoteLocked. It always
		// fails, so that the Match block it sits in never applies.
		if len(args) > 2 && args[0] == "--socket" {
			sock, host, keys := args[1], "", args[2:]
			if len(keys) > 2 && keys[0] == "--host" {
				host, keys = keys[1], keys[2:]
			}
			client.NoteLocked(sock, host, keys)
		}
		os.Exit(1)
	case "unlock":
		err = cmdUnlock(args)
	case "phone":
		err = cmdPhone(args)
	case "lock":
		err = cmdLock(args)
	case "trust":
		err = trustCmd(args)
	case "approve-for":
		err = approveForCmd(args)
	case "agent":
		err = cmdAgent()
	case "agent-info":
		err = cmdAgentInfo()
	case "agent-admin":
		err = cmdAgentAdmin(args)
	case "qr":
		// Draws a QR code for a link, for the set-up script.
		if len(args) != 1 {
			err = errors.New("usage: secondkey qr TEXT")
		} else {
			printQR(os.Stdout, args[0])
		}
	case "daemon":
		err = cmdDaemon()
	case "mcp":
		err = cmdMCP()
	case "version", "--version":
		fmt.Println("secondkey", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "secondkey:", showText(err.Error()))
		var api *client.APIError
		switch {
		case errors.Is(err, client.ErrDenied):
			os.Exit(3)
		case errors.As(err, &api):
			os.Exit(4)
		}
		os.Exit(1)
	}
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

type brokerPaths struct{ policy, state, run string }

// Where the broker keeps its files unless told otherwise. On a Mac these are the places
// packaging/macos/setup.sh installs to, so `sudo secondkey admin ...` needs no options there.
func brokerDefaults() (policy, state, run string) {
	if runtime.GOOS == "darwin" {
		return "/Library/SecondKey/etc/policy.toml", "/var/db/secondkey-signer", "/Library/SecondKey/run/signer"
	}
	return "/etc/secondkey/policy.toml", "/var/lib/secondkey", "/run/secondkey"
}

func (p *brokerPaths) flags(fs *flag.FlagSet) {
	policy, state, run := brokerDefaults()
	fs.StringVar(&p.policy, "policy", envOr("SECONDKEY_POLICY", policy), "policy file")
	fs.StringVar(&p.state, "state-dir", envOr("SECONDKEY_STATE", state), "signer state directory")
	fs.StringVar(&p.run, "run-dir", envOr("SECONDKEY_RUN", run), "directory for the signer sockets")
}

// parse accepts flags before, between and after positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// ---- broker ----

func cmdSigner(args []string) error {
	fs := flag.NewFlagSet("signer", flag.ContinueOnError)
	var p brokerPaths
	p.flags(fs)
	group := fs.String("frontend-group", "", "Unix group allowed to use the front-end socket")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	core, warn, err := signer.Open(p.policy, p.state)
	if err != nil {
		return err
	}
	defer core.Close()
	for _, w := range warn {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if _, err := core.Reload(); err != nil {
				fmt.Fprintln(os.Stderr, "policy rejected, keeping the old one:", err)
			} else {
				fmt.Fprintln(os.Stderr, "policy reloaded")
			}
		}
	}()
	fmt.Fprintln(os.Stderr, "signer ready; sockets in", p.run)
	return signerd.Serve(ctx, core, p.run, *group)
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := fs.String("listen", ":8443", "address for the agent API")
	_, _, runDir := brokerDefaults()
	sock := fs.String("socket", filepath.Join(envOr("SECONDKEY_RUN", runDir), signerd.FrontSocket), "signer socket")
	cert := fs.String("tls-cert", "", "TLS certificate file (PEM)")
	key := fs.String("tls-key", "", "TLS private key file (PEM)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if *cert != "" && *key != "" {
		fmt.Fprintln(os.Stderr, "front end listening on", *listen, "(HTTPS)")
	} else {
		fmt.Fprintln(os.Stderr, "front end listening on", *listen, "(plain HTTP: passkeys need HTTPS in front, for example tailscale serve, except on localhost)")
	}
	return frontend.Serve(ctx, frontend.Options{Listen: *listen, Socket: *sock, TLSCert: *cert, TLSKey: *key})
}

func cmdAdmin(args []string) error {
	if len(args) == 0 {
		return errors.New("admin needs a subcommand; see `secondkey help`")
	}
	fs := flag.NewFlagSet("admin", flag.ContinueOnError)
	var p brokerPaths
	p.flags(fs)
	asJSON := fs.Bool("json", false, "print JSON")
	noWait := fs.Bool("no-wait", false, "approver add: print the link and return without waiting")
	unchecked := fs.Bool("unchecked-site", false, "approver add, code, confirm: do not look whether the approval site's tailnet address leads to this Mac's front end")
	keyName := fs.String("key", "", "host-setup: install this enclave key instead of the CA")
	servers := fs.String("servers", "", `key add: "web1=203.0.113.10 nas=192.168.1.20:2222 ibvm" (a bare name for a server the policy has; ubuntu@web1=... for a server logged in to as another user than --users)`)
	users := fs.String("users", "root", "key add: the users the key logs in as on servers that name none, comma separated")
	maxTTL := fs.Duration("max-ttl", 2*time.Hour, "key add, key times: the longest one unlock may last")
	defaultTTL := fs.Duration("default-ttl", 0, "key add, key times: how long an unlock lasts when nobody asks for a time (key times: 0 takes it out)")
	awsAccount := fs.String("aws", "", "key add: the key is for this AWS account (its twelve-digit number), not for servers")
	azureTenant := fs.String("azure", "", "key add: the key is for this Azure tenant (its id), not for servers")
	doTeam := fs.String("digitalocean", "", "key add: the key is for this DigitalOcean team (its id), not for servers")
	signAs := fs.String("sign", "", "key add: the key signs files in this ssh-keygen namespace (secondkey-release), and logs in nowhere")
	agentName := fs.String("agent", "", "key add, agent allow-from: the agent (needed only if the policy has several)")
	planHash := fs.String("sha256", "", "key import: the plan's hash; a file with anything else in it is refused")
	newTopic := fs.Bool("new-topic", false, "notify set ntfy: make a new topic even if the policy has one")
	tokenFile := fs.String("token-file", "", "notify set telegram: a file with the bot's token (default: read it from standard input)")
	chat := fs.String("chat", "", "notify set telegram: the chat id")
	phoneURL := fs.String("url", "", "phone add: the address the phone reaches this broker at, if not the approval pages' own (a tunnel)")
	pos, err := parse(fs, args[1:])
	if err != nil {
		return err
	}
	arg := func() (string, error) {
		if len(pos) != 1 {
			return "", fmt.Errorf("admin %s needs exactly one argument", args[0])
		}
		return pos[0], nil
	}
	rpc := func(op string, a map[string]string, out any) error {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		resp, err := signerd.Call(ctx, filepath.Join(p.run, signerd.AdminSocket), &wire.RPCRequest{Op: op, Args: a})
		if err != nil {
			return fmt.Errorf("signer admin socket: %w", err)
		}
		if resp.Status >= 400 {
			var eb wire.ErrorBody
			_ = json.Unmarshal(resp.Body, &eb)
			return errors.New(eb.Error)
		}
		if out != nil {
			return json.Unmarshal(resp.Body, out)
		}
		return nil
	}
	by := "console"
	if u, err := user.Current(); err == nil {
		by = "console:" + envOr("SUDO_USER", u.Username)
	}

	switch args[0] {
	case "init":
		pub, err := signer.Init(p.state)
		if err != nil {
			return err
		}
		fmt.Printf("CA key created in %s. Public key:\n%s", p.state, pub)
	case "ca-pub":
		pub, err := signer.CAPublicKey(p.state)
		if err != nil {
			return err
		}
		fmt.Print(pub)
	case "notify":
		if len(pos) != 2 || pos[0] != "set" {
			return errors.New("usage: secondkey admin notify set ntfy [--new-topic] | telegram --chat ID [--token-file FILE] | none")
		}
		n := policy.NewNotify{Kind: pos[1], NewTopic: *newTopic, Chat: *chat}
		if n.Kind == "telegram" {
			// The token is a secret: from a file or standard input, never an argument.
			var raw []byte
			var err error
			if *tokenFile != "" {
				raw, err = os.ReadFile(*tokenFile)
			} else {
				raw, err = io.ReadAll(io.LimitReader(os.Stdin, 4096))
			}
			if err != nil {
				return fmt.Errorf("the bot token could not be read: %w", err)
			}
			n.Token = strings.TrimSpace(string(raw))
		}
		topic, err := policy.SetNotify(p.policy, n, randomLetters)
		if err != nil {
			return err
		}
		if err := rpc("reload", nil, nil); err != nil {
			return fmt.Errorf("the policy file is changed, but the signer did not reload it: %w", err)
		}
		switch n.Kind {
		case "ntfy":
			fmt.Println("notifications: ntfy, when no phone shows the home-screen notification")
			fmt.Println("topic: " + topic)
		case "telegram":
			fmt.Println("notifications: telegram, when no phone shows the home-screen notification")
		default:
			fmt.Println("notifications: none besides the home-screen app; an ntfy topic in the policy is kept")
		}
	case "notify-test":
		pol, _, err := policy.Load(p.policy)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		m := notify.Test(pol.Broker.PublicURL)
		sent := 0
		if n := pol.Notify.Ntfy; n != nil && contains(pol.Broker.Notify, "ntfy") {
			if err := notify.Ntfy(ctx, n.URL, n.Token, m); err != nil {
				return err
			}
			fmt.Println("test notification sent to ntfy:", n.URL)
			sent++
		}
		if t := pol.Notify.Telegram; t != nil && contains(pol.Broker.Notify, "telegram") {
			if err := notify.Telegram(ctx, t.APIURL, t.Token, string(t.ChatID), m); err != nil {
				return err
			}
			fmt.Println("test notification sent to Telegram chat", t.ChatID)
			sent++
		}
		var targets []wire.PushTarget
		if err := rpc("push.targets", nil, &targets); err == nil {
			for _, t := range targets {
				err := notify.WebPush(ctx, t, m, time.Minute)
				switch {
				case errors.Is(err, notify.ErrGone):
					fmt.Println("a device that had notifications on no longer takes them; it is forgotten at the next real notification")
				case err != nil:
					return fmt.Errorf("the home-screen app's notification: %w", err)
				default:
					fmt.Println("test notification sent to a device with SecondKey on its home screen")
					sent++
				}
			}
		}
		if sent == 0 {
			return errors.New("no notification channel is configured: see [broker] notify in docs/spec-v1.md, or turn on notifications on the Notifications page of SecondKey on your Home Screen")
		}
	case "check-policy":
		_, warn, err := policy.Load(p.policy)
		if err != nil {
			return err
		}
		for _, w := range warn {
			fmt.Println("warning:", w)
		}
		fmt.Println("policy is valid")
	case "host-setup":
		host, err := arg()
		if err != nil {
			return err
		}
		pol, _, err := policy.Load(p.policy)
		if err != nil {
			return err
		}
		if *keyName != "" {
			var out map[string]string
			if err := rpc("key.authorized", map[string]string{"name": *keyName}, &out); err != nil {
				return err
			}
			f := strings.Fields(out["line"])
			if len(f) < 2 || !strings.HasPrefix(f[len(f)-1], wire.LegacyKeyMark(*keyName)+"@") {
				return fmt.Errorf("the signer's line for key %s does not end with its mark", *keyName)
			}
			script, err := hostsetup.KeyScript(pol, *keyName, out["line"], f[len(f)-1], host)
			if err != nil {
				return err
			}
			fmt.Print(script)
			return nil
		}
		pub, err := signer.CAPublicKey(p.state)
		if err != nil {
			return err
		}
		script, err := hostsetup.Script(pol, pub, host)
		if err != nil {
			return err
		}
		fmt.Print(script)
	case "log":
		if len(pos) != 1 || pos[0] != "verify" {
			return errors.New("usage: secondkey admin log verify")
		}
		n, last, err := audit.Verify(signer.LogPath(p.state))
		if err != nil {
			return err
		}
		fmt.Printf("audit log is intact: %d entries, last hash %s\n", n, last)
	case "pending":
		var out []wire.RequestView
		if err := rpc("pending", nil, &out); err != nil {
			return err
		}
		if *asJSON {
			return printJSON(out)
		}
		if len(out) == 0 {
			fmt.Println("no pending requests")
		}
		for _, r := range out {
			printRequest(r)
		}
	case "grants":
		var out []wire.GrantView
		if err := rpc("grants", nil, &out); err != nil {
			return err
		}
		if *asJSON {
			return printJSON(out)
		}
		if len(out) == 0 {
			fmt.Println("no live grants")
		}
		for _, g := range out {
			extra := g.Agent + ", approved by " + g.Approver
			if g.Open {
				extra = g.Agent + ", opened in advance by " + g.Approver
			}
			printGrant(g.ID, g.Mode, g.User, len(g.Hosts), g.Ends, extra)
		}
	case "reload":
		// The signer re-reads the policy file. A file it rejects changes nothing.
		var out map[string][]string
		if err := rpc("reload", nil, &out); err != nil {
			return fmt.Errorf("the policy file was rejected and the old policy stays in force: %w", err)
		}
		for _, w := range out["warnings"] {
			fmt.Println("warning:", w)
		}
		fmt.Println("policy reloaded")
	case "box-pub":
		var out map[string]string
		if err := rpc("box", nil, &out); err != nil {
			return err
		}
		fmt.Println(out["box"])
	case "key":
		if len(pos) == 2 && pos[0] == "line" {
			// The bare authorized_keys line, for hosts set up by hand (an appliance's web page).
			var out map[string]string
			if err := rpc("key.authorized", map[string]string{"name": pos[1]}, &out); err != nil {
				return err
			}
			fmt.Println(out["line"])
			return nil
		}
		if len(pos) == 2 && pos[0] == "add" && *signAs != "" {
			// A key that signs files: its one "server" is the namespace, its one user is sign.
			if !wire.ValidSignNamespace(*signAs) {
				return fmt.Errorf("--sign: %q is not a namespace this takes: letters, digits, dots, dashes and underscores, at most 59", *signAs)
			}
			if *servers != "" || *awsAccount != "" || *azureTenant != "" || *doTeam != "" {
				return errors.New("a key is for servers, for a cloud account or for signing files, and only one of them: give --servers, --aws, --azure, --digitalocean or --sign")
			}
			ttl := *maxTTL
			if !flagSet(fs, "max-ttl") {
				ttl = signMaxTTL
			}
			nk := policy.NewKey{Name: pos[1], Agent: *agentName, Users: []string{wire.SignUser}, MaxTTL: ttl, DefaultTTL: *defaultTTL,
				Servers: []policy.NewServer{{Name: wire.SignServer(*signAs), Address: wire.SignAddress, Port: wire.SignPort}}}
			if err := policy.AddKey(p.policy, nk); err != nil {
				return err
			}
			if err := rpc("reload", nil, nil); err != nil {
				return fmt.Errorf("the key is in the policy file, but the signer did not reload it: %w", err)
			}
			fmt.Printf("key %s added to the policy, to sign files as %s. Next, as yourself (not root): secondkey sign add %s --as %s\n", pos[1], *signAs, pos[1], *signAs)
			return nil
		}
		if len(pos) == 2 && pos[0] == "add" && *doTeam != "" {
			// A key for a DigitalOcean team: its one "server" is the team, its one user is digitalocean.
			if !wire.ValidDigitalOceanTeam(*doTeam) {
				return fmt.Errorf("--digitalocean: %q is not a team's id; it is small letters and digits in five groups, as secondkey digitalocean add shows it", *doTeam)
			}
			if *servers != "" || *awsAccount != "" || *azureTenant != "" {
				return errors.New("a key is for servers or for one cloud account, and only one of them: give --servers, --aws, --azure or --digitalocean")
			}
			ttl := *maxTTL
			if !flagSet(fs, "max-ttl") {
				ttl = time.Hour
			}
			nk := policy.NewKey{Name: pos[1], Agent: *agentName, Users: []string{wire.DigitalOceanUser}, MaxTTL: ttl, DefaultTTL: *defaultTTL,
				Servers: []policy.NewServer{{Name: wire.DigitalOceanServer(*doTeam), Address: wire.DigitalOceanAddress, Port: wire.DigitalOceanPort}}}
			if err := policy.AddKey(p.policy, nk); err != nil {
				return err
			}
			if err := rpc("reload", nil, nil); err != nil {
				return fmt.Errorf("the key is in the policy file, but the signer did not reload it: %w", err)
			}
			fmt.Printf("key %s added to the policy, for DigitalOcean team %s. Next, as yourself (not root): secondkey digitalocean add %s\n", pos[1], *doTeam, pos[1])
			return nil
		}
		if len(pos) == 2 && pos[0] == "add" && *azureTenant != "" {
			// A key for an Azure tenant: its one "server" is the tenant, its one user is azure.
			if !wire.ValidAzureTenant(*azureTenant) {
				return fmt.Errorf("--azure: %q is not a tenant's id; it is small letters and digits in five groups, as secondkey azure add shows it", *azureTenant)
			}
			if *servers != "" || *awsAccount != "" {
				return errors.New("a key is for servers, for an AWS account or for an Azure tenant, and only one of them: give --servers, --aws or --azure")
			}
			ttl := *maxTTL
			if !flagSet(fs, "max-ttl") {
				ttl = time.Hour
			}
			nk := policy.NewKey{Name: pos[1], Agent: *agentName, Users: []string{wire.AzureUser}, MaxTTL: ttl, DefaultTTL: *defaultTTL,
				Servers: []policy.NewServer{{Name: wire.AzureServer(*azureTenant), Address: wire.AzureAddress, Port: wire.AzurePort}}}
			if err := policy.AddKey(p.policy, nk); err != nil {
				return err
			}
			if err := rpc("reload", nil, nil); err != nil {
				return fmt.Errorf("the key is in the policy file, but the signer did not reload it: %w", err)
			}
			fmt.Printf("key %s added to the policy, for Azure tenant %s. Next, as yourself (not root): secondkey azure add %s\n", pos[1], *azureTenant, pos[1])
			return nil
		}
		if len(pos) == 2 && pos[0] == "add" && *awsAccount != "" {
			// A key for an AWS account: its one "server" is the account, its one user is aws.
			if !wire.ValidAWSAccount(*awsAccount) {
				return fmt.Errorf("--aws: %q is not an AWS account number; it is twelve digits", *awsAccount)
			}
			if *servers != "" {
				return errors.New("a key is for servers or for an AWS account, not both: give --servers or --aws")
			}
			ttl := *maxTTL
			if !flagSet(fs, "max-ttl") {
				ttl = time.Hour
			}
			nk := policy.NewKey{Name: pos[1], Agent: *agentName, Users: []string{wire.AWSUser}, MaxTTL: ttl, DefaultTTL: *defaultTTL,
				Servers: []policy.NewServer{{Name: wire.AWSServer(*awsAccount), Address: wire.AWSAddress, Port: wire.AWSPort}}}
			if err := policy.AddKey(p.policy, nk); err != nil {
				return err
			}
			if err := rpc("reload", nil, nil); err != nil {
				return fmt.Errorf("the key is in the policy file, but the signer did not reload it: %w", err)
			}
			fmt.Printf("key %s added to the policy, for AWS account %s. Next, as yourself (not root): secondkey aws add %s\n", pos[1], *awsAccount, pos[1])
			return nil
		}
		if len(pos) == 2 && pos[0] == "add" {
			sv, err := policy.ParseServers(*servers)
			if err != nil {
				return fmt.Errorf("--servers: %w", err)
			}
			var us []string
			for _, u := range strings.Split(*users, ",") {
				if u = strings.TrimSpace(u); u != "" {
					us = append(us, u)
				}
			}
			if err := policy.AddKey(p.policy, policy.NewKey{Name: pos[1], Agent: *agentName, Servers: sv, Users: us, MaxTTL: *maxTTL, DefaultTTL: *defaultTTL}); err != nil {
				return err
			}
			if err := rpc("reload", nil, nil); err != nil {
				return fmt.Errorf("the key is in the policy file, but the signer did not reload it: %w", err)
			}
			fmt.Printf("key %s added to the policy. Next, as yourself (not root): secondkey key create %s\n", pos[1], pos[1])
			return nil
		}
		if len(pos) == 2 && pos[0] == "import" {
			// A plan from `secondkey import` or the Mac app: new keys and new servers for
			// existing ones, in one change of the policy file.
			plan, notes, err := rootPlan(pos[1], *planHash)
			if err != nil {
				return err
			}
			fmt.Print(notes)
			var keys []policy.NewKey
			for _, k := range plan.Keys {
				nk := policy.NewKey{Name: k.Name, Agent: *agentName, Users: k.Users}
				if k.MaxTTL != "" {
					nk.MaxTTL, _ = time.ParseDuration(k.MaxTTL)
				}
				for _, s := range k.Servers {
					sv := policy.NewServer{Name: s.Name, Address: s.Address, Port: s.Port}
					if s.User != "" {
						sv.Users = []string{s.User}
					}
					nk.Servers = append(nk.Servers, sv)
				}
				keys = append(keys, nk)
			}
			if err := policy.Import(p.policy, keys); err != nil {
				return err
			}
			if err := rpc("reload", nil, nil); err != nil {
				return fmt.Errorf("the keys are in the policy file, but the signer did not reload it: %w", err)
			}
			for _, k := range plan.Keys {
				fmt.Printf("key %s: %s\n", k.Name, k.Opens())
			}
			fmt.Println("In the policy. Next, as yourself (not root): secondkey import --plan " + pos[1] + " --keys")
			return nil
		}
		if len(pos) == 2 && pos[0] == "times" {
			// How long the key may be unlocked, and for how long when nobody asks for a time.
			// A flag left out keeps what the policy has.
			cur, _, err := policy.Load(p.policy)
			if err != nil {
				return err
			}
			k := cur.Key(pos[1])
			if k == nil {
				return fmt.Errorf("there is no key called %q in the policy", pos[1])
			}
			max, usual := k.MaxTTL.Duration, k.DefaultTTL.Duration
			if flagSet(fs, "max-ttl") {
				max = *maxTTL
			}
			if flagSet(fs, "default-ttl") {
				usual = *defaultTTL
			}
			if !flagSet(fs, "max-ttl") && !flagSet(fs, "default-ttl") {
				fmt.Println(timesText(pos[1], max, usual))
				return nil
			}
			if err := policy.SetTimes(p.policy, pos[1], max, usual); err != nil {
				return err
			}
			if err := rpc("reload", nil, nil); err != nil {
				return fmt.Errorf("the policy file is changed, but the signer did not reload it: %w", err)
			}
			fmt.Println(timesText(pos[1], max, usual) + ". Every unlock is still approved, with its time shown.")
			return nil
		}
		if (len(pos) == 2 || len(pos) == 3) && (pos[0] == "open-only" || pos[0] == "until-locked" || pos[0] == "users") {
			return adminKeySetting(p.policy, pos[0], pos[1:], rpc)
		}
		if len(pos) == 3 && pos[0] == "remove-server" {
			return adminRemoveServer(p.policy, pos[1], pos[2], rpc)
		}
		if len(pos) == 4 && pos[0] == "move-server" {
			return adminMoveServer(p.policy, pos[1], pos[2], pos[3], rpc)
		}
		if len(pos) == 2 && pos[0] == "remove" {
			gone, err := policy.RemoveKey(p.policy, pos[1])
			if err != nil {
				return err
			}
			if err := rpc("reload", nil, nil); err != nil {
				return fmt.Errorf("the key is out of the policy file, but the signer did not reload it: %w", err)
			}
			fmt.Printf("key %s removed from the policy", pos[1])
			if len(gone) > 0 {
				fmt.Printf(", with the servers only it used: %s", strings.Join(gone, ", "))
			}
			fmt.Println(".")
			return nil
		}
		if len(pos) != 1 || pos[0] != "list" {
			return errors.New("usage: secondkey admin key list | line NAME | add NAME --servers ... [--users root] | import PLAN.json | times NAME [--max-ttl 8h] [--default-ttl 1h] | open-only NAME [on|off] | until-locked NAME [on|off] | users NAME [root,deploy] | remove-server NAME SERVER | move-server FROM SERVER TO | remove NAME")
		}
		var out []wire.KeyView
		if err := rpc("keys", nil, &out); err != nil {
			return err
		}
		if *asJSON {
			return printJSON(out)
		}
		for _, k := range out {
			printKey(k)
		}
	case "approve":
		return errors.New("requests are approved with a passkey on the approval page, not on the console")
	case "deny":
		id, err := arg()
		if err != nil {
			return err
		}
		var out wire.RequestView
		if err := rpc("deny", map[string]string{"id": id, "by": by}, &out); err != nil {
			return err
		}
		fmt.Printf("%s: %s\n", out.ID, out.Status)
	case "approver":
		return adminApprover(pos, rpc, *noWait, *asJSON, *unchecked)
	case "phone":
		return adminPhone(pos, rpc, *noWait, *asJSON, *phoneURL, p.policy)
	case "agent":
		if len(pos) >= 3 && pos[0] == "add" {
			// Another Mac of this broker: one that approves with its Touch ID, or uses keys.
			changed, err := policy.AddAgent(p.policy, pos[1], strings.Join(pos[2:], " "))
			if err != nil {
				return err
			}
			if !changed {
				fmt.Printf("The agent %s is in the policy already; nothing to change.\n", pos[1])
				return nil
			}
			if err := rpc("reload", nil, nil); err != nil {
				return fmt.Errorf("%s is in the policy file, but the signer did not reload it: %w", pos[1], err)
			}
			fmt.Printf("The Mac %s may now talk to this broker. It can use nothing and approve nothing yet:\nturn on Touch ID in the SecondKey app there, allow it on the Passkeys page, and then run here: sudo secondkey trust add\n", pos[1])
			return nil
		}
		if len(pos) != 2 || pos[0] != "allow-from" {
			return errors.New("usage: secondkey admin agent add NAME PUBKEY | allow-from ADDRESS [--agent NAME]")
		}
		changed, err := policy.AllowFrom(p.policy, *agentName, pos[1])
		if err != nil {
			return err
		}
		if !changed {
			fmt.Printf("The agent's certificates already allow %s; nothing to change.\n", pos[1])
			return nil
		}
		if err := rpc("reload", nil, nil); err != nil {
			return fmt.Errorf("%s is in the policy file, but the signer did not reload it: %w", pos[1], err)
		}
		fmt.Printf("The agent's certificates now also allow %s. Keys' lines on servers name no addresses and need nothing.\n", pos[1])
	case "revoke":
		id, err := arg()
		if err != nil {
			return err
		}
		if err := rpc("revoke", map[string]string{"id": id, "by": by}, nil); err != nil {
			return err
		}
		fmt.Printf("%s: revoked; no certificate will be renewed\n", id)
	default:
		return fmt.Errorf("unknown admin subcommand %q", args[0])
	}
	return nil
}

// adminApprover manages passkeys. Enrolment ends on the console on purpose: a passkey counts
// only after the admin has compared the code shown by the page with the one shown here.
func adminApprover(pos []string, rpc func(string, map[string]string, any) error, noWait, asJSON, unchecked bool) error {
	if len(pos) == 0 {
		return errors.New("usage: secondkey admin approver add NAME | code NAME | confirm NAME CODE | list | remove NAME | export [NAME]")
	}
	// Where the pages are, for a look at what that address leads to (sitecheck.go).
	site := func() string {
		var out wire.TrustList
		_ = rpc("approver.export", map[string]string{"name": append(pos[1:], "")[0]}, &out)
		return out.Origin
	}
	switch pos[0] {
	case "code":
		if len(pos) != 2 {
			return errors.New("usage: secondkey admin approver code NAME")
		}
		at := site()
		if err := lookAtSite(at, unchecked); err != nil {
			return err
		}
		var out map[string]string
		if err := rpc("approver.code", map[string]string{"name": pos[1]}, &out); err != nil {
			return err
		}
		name := pos[1]
		before := map[string]bool{}
		for _, c := range approverCodes(rpc, name) {
			before[c] = true
		}
		fmt.Printf("To add a passkey for %s on the Passkeys page, type this code there within ten minutes:\n\n  %s\n\nIt works once. If you did not just ask for it, ignore it: it adds nothing by itself.\n", name, out["code"])
		if st, err := os.Stdin.Stat(); noWait || err != nil || st.Mode()&os.ModeCharDevice == 0 {
			// Nobody is here to compare the new passkey's code, so there is nothing to wait for.
			return nil
		}
		// The new passkey approves nothing on this Mac until the Mac accepts it too, and only a
		// person here can say so. They are here now, so wait for it and ask.
		fmt.Println("\nWaiting for the new passkey, to let this Mac accept it too (Ctrl-C if you only wanted the code)...")
		code := ""
		for deadline := time.Now().Add(10 * time.Minute); code == "" && time.Now().Before(deadline); {
			time.Sleep(2 * time.Second)
			if err := siteChanged(at, unchecked); err != nil {
				return fmt.Errorf("it changed while this waited: %w\nIf a passkey was added just now, remove it on the Passkeys page once that is put right", err)
			}
			for _, c := range approverCodes(rpc, name) {
				if !before[c] {
					code = c
				}
			}
		}
		if code == "" {
			fmt.Printf("No passkey was added in time. Once one is, let this Mac accept it: %s %s\n", client.TrustCommand(client.TrustHome()), name)
			return nil
		}
		if err := lookAtSite(at, unchecked); err != nil {
			return fmt.Errorf("this Mac does not accept the new passkey: %w\nRemove that passkey on the Passkeys page once this is put right", err)
		}
		fmt.Printf("A passkey was added. On the Passkeys page it has a code. Here it is:\n\n  %s\n\nDoes the page show the same code for the new passkey? [y/N] ", code)
		var answer string
		fmt.Scanln(&answer)
		if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
			return fmt.Errorf("this Mac does not accept the new passkey, so it cannot unlock a key here. If the codes differ, remove the passkey on the Passkeys page. To try again: %s %s", client.TrustCommand(client.TrustHome()), name)
		}
		acceptOnThisMac(rpc, name, code)
	case "export":
		if len(pos) > 2 {
			return errors.New("usage: secondkey admin approver export [NAME]")
		}
		var out wire.TrustList
		if err := rpc("approver.export", map[string]string{"name": append(pos[1:], "")[0]}, &out); err != nil {
			return err
		}
		return printJSON(out)
	case "list":
		var out []wire.ApproverInfo
		if err := rpc("approver.list", nil, &out); err != nil {
			return err
		}
		if asJSON {
			return printJSON(out)
		}
		for _, a := range out {
			if len(a.Passkeys) == 0 {
				fmt.Printf("%s  no passkey enrolled\n", a.Name)
			} else {
				fmt.Printf("%s  %s\n", a.Name, strings.Join(a.Passkeys, ", "))
			}
		}
	case "remove":
		if len(pos) != 2 {
			return errors.New("usage: secondkey admin approver remove NAME")
		}
		var gone wire.ApproverRemoved
		if err := rpc("approver.remove", map[string]string{"name": pos[1]}, &gone); err != nil {
			return err
		}
		fmt.Printf("%s: passkeys removed and signed out\n", pos[1])
		for _, p := range gone.Phones {
			say("Face ID on the phone %s no longer approves: one of those passkeys had allowed it. Another passkey can allow it again, on the Passkeys page.\n", p)
		}
		for _, m := range gone.Macs {
			say("Touch ID on the Mac %s no longer approves: one of those passkeys had allowed it. Another passkey can allow it again, on the Passkeys page.\n", m)
		}
	case "confirm":
		if len(pos) != 3 {
			return errors.New("usage: secondkey admin approver confirm NAME CODE")
		}
		if err := lookAtSite(site(), unchecked); err != nil {
			return err
		}
		if err := rpc("approver.confirm", map[string]string{"name": pos[1], "fingerprint": pos[2]}, nil); err != nil {
			return err
		}
		fmt.Printf("%s: passkey %s enrolled\n", pos[1], pos[2])
	case "add":
		if len(pos) != 2 {
			return errors.New("usage: secondkey admin approver add NAME")
		}
		name := pos[1]
		at := site()
		if err := lookAtSite(at, unchecked); err != nil {
			return err
		}
		var out map[string]string
		if err := rpc("approver.add", map[string]string{"name": name}, &out); err != nil {
			return err
		}
		fmt.Printf("Scan this with the phone's camera, or open the link on the approver's device, within ten minutes:\n\n")
		printQR(os.Stdout, out["link"])
		fmt.Printf("\n  %s\n\n", out["link"])
		if noWait {
			fmt.Printf("Then run: secondkey admin approver confirm %s <code shown by the page>\n", name)
			return nil
		}
		fmt.Println("Waiting for the passkey to be created...")
		code := ""
		for deadline := time.Now().Add(10 * time.Minute); code == "" && time.Now().Before(deadline); {
			time.Sleep(time.Second)
			if err := siteChanged(at, unchecked); err != nil {
				return fmt.Errorf("no passkey was enrolled. It changed while this waited: %w", err)
			}
			var p map[string]string
			if err := rpc("approver.pending", map[string]string{"name": name}, &p); err != nil {
				return err
			}
			code = p["fingerprint"]
		}
		if code == "" {
			return errors.New("no passkey was created in time")
		}
		if err := lookAtSite(at, unchecked); err != nil {
			return fmt.Errorf("the passkey was not enrolled: %w", err)
		}
		fmt.Printf("A passkey was created. Its code is:\n\n  %s\n\nIs that the code the page shows? [y/N] ", code)
		var answer string
		fmt.Scanln(&answer)
		if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
			return errors.New("not confirmed; the passkey was not enrolled")
		}
		if err := rpc("approver.confirm", map[string]string{"name": name, "fingerprint": code}, nil); err != nil {
			return err
		}
		fmt.Printf("%s: passkey enrolled. Sign in on the approval page.\n", name)
		// The code was compared a moment ago, so the Mac's own list takes the passkey without
		// asking again.
		acceptOnThisMac(rpc, name, code)
	default:
		return fmt.Errorf("unknown approver subcommand %q", pos[0])
	}
	return nil
}

// approverCodes lists the codes of an approver's passkeys as the signer has them.
func approverCodes(rpc func(string, map[string]string, any) error, name string) []string {
	var out []wire.ApproverInfo
	if rpc("approver.list", nil, &out) != nil {
		return nil
	}
	for _, a := range out {
		if a.Name == name {
			return a.Passkeys
		}
	}
	return nil
}

// acceptOnThisMac puts a passkey on the list of the local agent on this machine, after the
// person at the console has compared its code. It never fails the command it ends: the passkey
// is enrolled either way, and the message says what is left to do.
func acceptOnThisMac(rpc func(string, map[string]string, any) error, name, code string) {
	home := client.TrustHome()
	again := client.TrustCommand(home) + " " + name
	if st, err := os.Stat(home); err != nil || !st.IsDir() {
		fmt.Printf("No local agent is set up on this machine. A Mac that uses this broker must accept the passkey itself:\n  here:    secondkey admin approver export %s > passkeys.json\n  on it:   sudo secondkey trust add < passkeys.json\n", name)
		return
	}
	var offered wire.TrustList
	if err := rpc("approver.export", map[string]string{"name": name}, &offered); err != nil {
		fmt.Printf("This Mac does not accept the passkey yet (%v). Run: %s\n", err, again)
		return
	}
	switch err := trustAccept(home, &offered, code); {
	case errors.Is(err, os.ErrPermission):
		fmt.Printf("This Mac does not accept the passkey yet: its list belongs to the local agent's account. Run: %s\n", again)
	case err != nil:
		fmt.Printf("This Mac does not accept the passkey yet: %v\nRun: %s\n", err, again)
	default:
		fmt.Printf("This Mac now accepts approvals from passkey %s (%s).\n", code, client.TrustPath(home))
	}
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func printRequest(r wire.RequestView) {
	say("%s  %s as %s on %d host(s) for %s, from %s\n", r.ID, r.Mode, r.User, len(r.Hosts), r.Duration, r.Agent)
	say("    hosts:   %s\n", strings.Join(r.Hosts, ", "))
	if r.Command != "" {
		say("    command: %s\n", strings.ReplaceAll(r.Command, "\n", "\n             "))
		if r.Repeat {
			fmt.Println("    may run any number of times on each host")
		} else {
			fmt.Println("    runs at most once on each host")
		}
	}
	if r.Reason != "" {
		say("    the agent says: %q\n", r.Reason)
	}
}

func printGrant(id, mode, usr string, hosts int, ends time.Time, extra string) {
	say("%s  %s as %s on %d host(s), ends in %s (%s)\n", id, mode, usr, hosts, time.Until(ends).Round(time.Second), extra)
}

// ---- agent machine ----

func cmdAgentInit(args []string) error {
	fs := flag.NewFlagSet("agent-init", flag.ContinueOnError)
	broker := fs.String("broker", "", "broker URL, for example http://10.0.5.2:8443")
	name := fs.String("name", "", "this agent's name in the policy file")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *broker == "" || *name == "" {
		return errors.New("agent-init needs --broker and --name")
	}
	pub, err := client.Init(client.Home(), *broker, *name)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Enrolment key created. Add this to the broker's policy file:")
	fmt.Printf("[[agent]]\nname             = %q\npubkey           = %q\nsource_addresses = [\"<this machine's address as the hosts see it>\"]\n", *name, pub)
	return nil
}

func cmdRequest(args []string) error {
	fs := flag.NewFlagSet("request", flag.ContinueOnError)
	hosts := fs.String("hosts", "", "host names or label:<name>, comma separated")
	usr := fs.String("user", "", "user to log in as")
	dur := fs.String("for", "", "duration, for example 30m or 2h")
	reason := fs.String("reason", "", "why access is needed; shown to the approver as the agent's claim")
	command := fs.String("command", "", "one exact command; the certificate will run nothing else")
	repeat := fs.Bool("repeat", false, "with --command: let it run more than once on each host")
	mode := fs.String("mode", "", "auto, session or command (default: command if --command is given, else session)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *hosts == "" || *usr == "" {
		return errors.New("request needs --hosts and --user")
	}
	if *mode == "" {
		*mode = policy.ModeSession
		if *command != "" {
			*mode = policy.ModeCommand
		}
	}
	c, err := client.Open(client.Home())
	if err != nil {
		return err
	}
	l, err := c.Request(wire.RequestCreate{
		Hosts: strings.Split(*hosts, ","), User: *usr, Mode: *mode, Command: *command, Repeat: *repeat, Duration: *dur, Reason: *reason,
	}, func(id string) {
		fmt.Fprintf(os.Stderr, "request %s is waiting for approval\n", id)
	})
	if err != nil {
		return err
	}
	if err := c.StartDaemon(); err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not start the renewal loop:", err)
	}
	printGrant(l.ID, l.Mode, l.User, len(l.Hosts), l.Ends, "use: "+client.SSHHint(c.Home, l.User+"@<host>"))
	return nil
}

func cmdStatus() error {
	home := client.Home()
	c, err := client.Open(home)
	if err == nil {
		st, err := c.Status()
		if err != nil {
			return err
		}
		if len(st.Grants) == 0 && len(st.Pending) == 0 {
			fmt.Println("no live grants and no pending requests")
		}
		for _, g := range st.Grants {
			names := make([]string, len(g.Hosts))
			for i, h := range g.Hosts {
				names[i] = h.Name
			}
			switch {
			case g.Mode == policy.ModeKey && g.Open:
				printGrant(g.ID, g.Mode, g.User, len(g.Hosts), g.Ends, "key "+g.Key+", opened in advance by "+g.Approver+"; the local agent picks it up by itself")
			case g.Mode == policy.ModeKey:
				printGrant(g.ID, g.Mode, g.User, len(g.Hosts), g.Ends, "key "+g.Key+", approved by "+g.Approver)
			case g.Open:
				printGrant(g.ID, g.Mode, g.User, len(g.Hosts), g.Ends,
					"opened in advance by "+g.Approver+"; request session access to "+strings.Join(names, ",")+" and it is granted at once")
			case len(g.Hosts) > 0 && c.For(g.Hosts[0].Name, g.User) != nil:
				printGrant(g.ID, g.Mode, g.User, len(g.Hosts), g.Ends, "held")
			default:
				printGrant(g.ID, g.Mode, g.User, len(g.Hosts), g.Ends, "not held on this machine")
			}
		}
		for _, r := range st.Pending {
			say("%s  pending: %s as %s on %d host(s)\n", r.ID, r.Mode, r.User, len(r.Hosts))
		}
	}
	// Enclave keys: the local agent knows them, whether it runs from this home or as a service.
	keys, kerr := client.NewFront(home).Sync()
	if err != nil && kerr != nil {
		return fmt.Errorf("%v; and %v", err, kerr)
	}
	for _, k := range keys {
		printAgentKey(k)
	}
	noteHeld(home)
	if len(keys) > 0 {
		// Whose approvals the local agent unlocks on. It is the Mac's own list, so it is shown
		// as the agent has it, not as the broker describes it.
		if rep, err := client.NewFront(home).Call(&client.AgentRequest{Op: "status"}, false); err == nil && rep.Error == "" {
			if len(rep.Accepts) == 0 {
				say("This Mac accepts no passkey yet, so no key can be unlocked. Run: %s\n", client.TrustCommand(client.TrustHome()))
			} else {
				who := make([]string, len(rep.Accepts))
				for i, p := range rep.Accepts {
					who[i] = p.Approver + " " + p.Code
				}
				say("This Mac unlocks on approvals from %d passkey(s): %s\n", len(who), strings.Join(who, ", "))
			}
		}
	}
	return nil
}

func cmdRelease(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: secondkey release ID")
	}
	// The id becomes a folder name here and part of an address at the broker.
	if !wire.ValidID(args[0]) {
		return fmt.Errorf("%q is not a grant id. An id is twelve letters and digits, as `secondkey status` shows it", args[0])
	}
	// If the grant unlocked an enclave key, the local agent forgets the secret and gives the
	// grant back itself.
	rep, aerr := client.NewFront(client.Home()).Call(&client.AgentRequest{Op: "lock", ID: args[0]}, false)
	c, err := client.Open(client.Home())
	if err != nil {
		if aerr == nil && rep.Error == "" {
			fmt.Printf("%s: released\n", args[0])
			return nil
		}
		return err
	}
	if err := c.Release(args[0]); err != nil {
		return err
	}
	fmt.Printf("%s: released\n", args[0])
	return nil
}

func cmdScopes() error {
	c, err := client.Open(client.Home())
	if err != nil {
		return err
	}
	scopes, err := c.Scopes()
	if err != nil {
		return err
	}
	for _, s := range scopes {
		say("%s as %s for up to %s on: %s\n", strings.Join(s.Modes, " or "), s.User, s.MaxTTL, strings.Join(s.Hosts, ", "))
	}
	return nil
}

func printKey(k wire.KeyView) {
	switch k.Status {
	case "missing":
		say("%s  not created yet (agent %s); run `secondkey key create %s` on that agent's Mac\n", k.Name, k.Agent, k.Name)
	case "unconfirmed":
		say("%s  waiting for an approver to confirm it on the first page  code %s\n", k.Name, wire.KeyCode(k.Fingerprint))
	default:
		say("%s  ready  %s\n", k.Name, k.Fingerprint)
	}
	say("    opens %s, %s\n", wire.OpensText(k.Hosts, k.Users), perUnlock(k.MaxTTL, k.DefaultTTL))
}

// perUnlock says how long a key may be unlocked, from the broker's max_ttl and default_ttl.
func perUnlock(maxTTL, defaultTTL string) string {
	max, err := time.ParseDuration(maxTTL)
	if err != nil {
		return "for as long as the policy allows"
	}
	out := "for up to " + shortDuration(max) + " per unlock"
	if usual, err := time.ParseDuration(defaultTTL); err == nil && usual > 0 {
		out += ", " + shortDuration(usual) + " when nobody asks for a time"
	}
	return out
}

// leftText is how long an unlock has left, in days and hours once it is more than a day.
func leftText(d time.Duration) string {
	if d <= wire.AnyProgramLongest {
		return d.String()
	}
	days, hours := d/(24*time.Hour), d%(24*time.Hour)/time.Hour
	return fmt.Sprintf("%dd%dh", days, hours)
}

// timesText says a key's times, as `key times` shows them.
func timesText(name string, max, usual time.Duration) string {
	out := fmt.Sprintf("key %s: unlocks for up to %s", name, shortDuration(max))
	if usual > 0 {
		return out + ", and for " + shortDuration(usual) + " when nobody asks for a time"
	}
	return out + "; with no time asked for, the program that asks decides"
}

// printAgentKey shows one enclave key as the local agent reports it.
func printAgentKey(k client.AgentKey) {
	state := "locked"
	switch {
	case k.Status == "missing":
		state = "declared in the policy, not created yet; run `secondkey key create " + k.Name + "`"
	case k.Status == "mismatch":
		state = "this Mac's key is not the one the broker has"
		if k.BrokerFingerprint != "" {
			state += " (the broker's is " + k.BrokerFingerprint + ")"
		}
		state += "; `secondkey key rotate " + k.Name + "` makes a new one both agree on"
	case k.Status == "unconfirmed":
		state = "waiting for an approver to confirm it on the first page"
	case k.Unlocked:
		state = fmt.Sprintf("unlocked for another %s (grant %s)", leftText(time.Duration(k.Left)*time.Second), k.Grant)
		if k.UntilLocked && time.Duration(k.Left)*time.Second > wire.AnyProgramLongest {
			state = fmt.Sprintf("unlocked until you lock it, at most another %s (grant %s)", leftText(time.Duration(k.Left)*time.Second), k.Grant)
		}
		if len(k.Only) > 0 {
			state += ", only for " + strings.Join(k.Only, ", ")
		}
		if k.For != "" {
			state += ", for " + k.For
			if k.Elsewhere {
				state += " (not this program)"
			}
		}
		var others []string
		for _, u := range k.Unlocks[min(1, len(k.Unlocks)):] {
			others = append(others, u.For)
		}
		if len(others) > 0 {
			state += "; also unlocked for " + strings.Join(others, "; ")
		}
	case k.Pending != "":
		state = "locked; request " + k.Pending + " is waiting for approval"
	}
	if k.Cloud != nil {
		say("key %s  %s, for %s %s", k.Name, state, wire.CloudWord(k.Cloud.Cloud), k.Cloud.Account)
	} else if ns := k.Signs(); ns != nil {
		say("key %s  %s, signs files as %s", k.Name, state, strings.Join(ns, ", "))
	} else {
		say("key %s  %s, on %d host(s)", k.Name, state, len(k.Hosts))
	}
	if k.Fingerprint != "" {
		// The short code is what the pages show; the long form is what ssh-keygen prints.
		say("  code %s  %s", wire.KeyCode(k.Fingerprint), k.Fingerprint)
	}
	// Where the key's password is. Who keeps the other half is the broker's word.
	switch {
	case k.Kept == "signer" && k.Split:
		fmt.Print("  halves: here and with the broker")
	case k.Kept == "passkeys" && k.Split:
		fmt.Print("  halves: here and only with your passkeys")
	case k.Kept == "signer":
		fmt.Print("  password: whole at the broker until its next unlock")
	case k.Kept == "passkeys":
		fmt.Print("  password: whole with your passkeys until its next unlock")
	}
	fmt.Println()
	if len(k.PhonesNext) > 0 {
		say("  the iPhone %s cannot approve it yet: it gets its copy at the key's next unlock approved with a passkey, or now with: secondkey phone ready\n", showName(strings.Join(k.PhonesNext, ", ")))
	}
	// What this Mac keeps under a key for a cloud account, from its own record.
	switch {
	case k.Cloud != nil && k.Cloud.Cloud == wire.CloudDigitalOcean && k.Cloud.Stored:
		say("    keeps an API token of %s\n", k.Cloud.Identity)
	case k.Cloud != nil && k.Cloud.Cloud == wire.CloudDigitalOcean && k.Status != "missing":
		say("    keeps no API token yet; give it one: secondkey digitalocean add %s\n", k.Name)
	case k.Cloud != nil && k.Cloud.Cloud == wire.CloudAzure && k.Cloud.Stored:
		say("    keeps the sign-in of %s\n", k.Cloud.Identity)
	case k.Cloud != nil && k.Cloud.Cloud == wire.CloudAzure && k.Status != "missing":
		say("    keeps no sign-in yet; sign in: secondkey azure signin %s\n", k.Name)
	case k.Cloud != nil && k.Cloud.Stored && k.Cloud.Role != "":
		say("    keeps the access key %s of %s, and acts as the role %s\n", k.Cloud.KeyID, k.Cloud.Identity, k.Cloud.Role)
	case k.Cloud != nil && k.Cloud.Stored:
		say("    keeps the access key %s of %s\n", k.Cloud.KeyID, k.Cloud.Identity)
	case k.Cloud != nil && k.Status != "missing":
		say("    keeps no access key yet; give it one: secondkey aws add %s\n", k.Name)
	}
	// The git host's own word, from the agent's login after an unlock.
	for _, h := range k.Hosts {
		if acc := k.Accounts[h.Name]; acc != "" {
			say("    on %s it is the account %s\n", h.Name, acc)
		}
	}
}

func agentErr(rep *client.AgentReply, err error) error {
	if err != nil {
		return err
	}
	if rep.Error != "" {
		return errors.New(rep.Error)
	}
	return nil
}

func cmdKey(args []string) error {
	usage := errors.New("usage: secondkey key create NAME | rotate NAME [--force] | list | check NAME | install NAME [SERVER] [--via SSH-HOST] | uninstall NAME [SERVER] [--via SSH-HOST] | times NAME [--max-ttl 8h] [--default-ttl 1h] | open-only NAME [on|off] | until-locked NAME [on|off] | users NAME [root,deploy] | remove-server NAME SERVER [--via SSH-HOST] [--force] | move-server FROM SERVER [--to KEY] [--via SSH-HOST] [--force] | delete NAME [--force]")
	if len(args) == 0 {
		return usage
	}
	if slices.ContainsFunc(args, func(a string) bool { return a == "-h" || a == "-help" || a == "--help" }) {
		fmt.Println(strings.TrimPrefix(usage.Error(), "usage: "))
		fmt.Println("  install: --via SSH-HOST reaches the server as `ssh SSH-HOST`, a name from your ~/.ssh/config")
		fmt.Println("  delete, rotate: --prepare does all but the last step, which takes an administrator (for the menu bar app)")
		return nil
	}
	// --force is for delete, rotate, remove-server and move-server: go on although your own ssh
	// could not reach a server.
	force, prepare := false, false
	args = slices.DeleteFunc(slices.Clone(args), func(a string) bool {
		if a == "--prepare" {
			prepare = true
			return true
		}
		if a == "--force" || a == "-force" {
			force = true
			return true
		}
		return false
	})
	if len(args) == 0 || prepare && args[0] != "delete" && args[0] != "rotate" {
		return usage
	}
	if force && args[0] != "delete" && args[0] != "rotate" && args[0] != "remove-server" && args[0] != "move-server" {
		return usage
	}
	f := client.NewFront(client.Home())
	name := ""
	if len(args) > 1 {
		name = args[1]
	}
	switch {
	case args[0] == "list" && len(args) == 1:
		keys, err := f.Sync()
		if err != nil {
			return err
		}
		if len(keys) == 0 {
			fmt.Println("the policy declares no enclave key for this agent")
		}
		for _, k := range keys {
			printAgentKey(k)
			fmt.Printf("    opens %s, %s\n", wire.OpensText(k.Hosts, k.Users), perUnlock(k.MaxTTL, k.DefaultTTL))
		}
		noteHeld(f.Home)
	case (args[0] == "create" || args[0] == "rotate") && len(args) == 2:
		if args[0] == "rotate" {
			if err := rotateGuard(f, name, force, prepare); err != nil || prepare {
				return err
			}
		}
		rep, err := makeKey(f, args[0], name)
		if err != nil {
			return err
		}
		_, _ = f.Sync()
		fmt.Fprintf(os.Stderr, "Key %q was created in this Mac's Secure Enclave by the local agent. Its unlock secret went to the broker and is no longer on this machine.\n", name)
		fmt.Fprintf(os.Stderr, "An approver must now confirm it on the first page, with a passkey: on the phone, or in Safari on this Mac. The code to compare:\n\n  %s\n\n", wire.KeyCode(rep.Fingerprint))
		if keys, err := f.Sync(); err == nil {
			if i := slices.IndexFunc(keys, func(k client.AgentKey) bool { return k.Name == name && k.Cloud != nil }); i >= 0 {
				// Nothing of a key for a cloud account goes anywhere: its public key is of no use.
				if keys[i].Cloud.Cloud == wire.CloudDigitalOcean {
					if args[0] == "rotate" {
						fmt.Fprintf(os.Stderr, "The API token the old key kept opened only with the old key, and is gone from this Mac.\n")
					}
					fmt.Fprintf(os.Stderr, "Then give it an API token: secondkey digitalocean add %s\n", name)
					return nil
				}
				if keys[i].Cloud.Cloud == wire.CloudAzure {
					if args[0] == "rotate" {
						fmt.Fprintf(os.Stderr, "The sign-in the old key kept opened only with the old key, and is gone from this Mac.\n")
					}
					fmt.Fprintf(os.Stderr, "Then sign in to Microsoft: secondkey azure signin %s\n", name)
					return nil
				}
				if args[0] == "rotate" {
					fmt.Fprintf(os.Stderr, "The access key the old key kept opened only with the old key, and is gone from this Mac.\n")
				}
				fmt.Fprintf(os.Stderr, "Then give it an access key: secondkey aws add %s\n", name)
				return nil
			}
		}
		if keys, err := f.Sync(); err == nil {
			if i := slices.IndexFunc(keys, func(k client.AgentKey) bool { return k.Name == name && k.Signs() != nil }); i >= 0 {
				// A key that signs files goes on no server; whoever checks its signatures needs its line.
				if args[0] == "rotate" {
					fmt.Fprintf(os.Stderr, "The old key is gone: what it signed still checks only where its old line is kept, and nothing new can be signed with it.\n")
				}
				fmt.Fprintf(os.Stderr, "Then give its line to whoever checks the signatures: secondkey sign signers %s\n", name)
				return nil
			}
		}
		fmt.Fprintf(os.Stderr, "Then put it on its servers: secondkey key install %s\nPublic key:\n", name)
		fmt.Println(rep.Pubkey)
	case args[0] == "check" && len(args) == 2:
		// Asks each server whether it would accept the key, without unlocking it.
		keys, err := f.Sync()
		if err != nil {
			return err
		}
		i := slices.IndexFunc(keys, func(k client.AgentKey) bool { return k.Name == name })
		if i < 0 || keys[i].PublicKey == "" {
			return fmt.Errorf("this Mac has no key %q; see secondkey key list", name)
		}
		if c := keys[i].Cloud; c != nil && c.Cloud == wire.CloudDigitalOcean && c.Stored {
			fmt.Printf("key %s is for DigitalOcean team %s and keeps an API token of %s. Whether DigitalOcean still takes it shows at its next unlock: nothing is asked of DigitalOcean while the key is locked.\n", name, c.Account, c.Identity)
			return nil
		} else if c != nil && c.Cloud == wire.CloudDigitalOcean {
			return fmt.Errorf("key %s is for DigitalOcean team %s and keeps no API token yet; give it one: secondkey digitalocean add %s", name, c.Account, name)
		}
		if c := keys[i].Cloud; c != nil && c.Cloud == wire.CloudAzure && c.Stored {
			fmt.Printf("key %s is for Azure tenant %s and keeps the sign-in of %s. Whether Microsoft still takes it shows at its next unlock: nothing is asked of Microsoft while the key is locked.\n", name, c.Account, c.Identity)
			return nil
		} else if c != nil && c.Cloud == wire.CloudAzure {
			return fmt.Errorf("key %s is for Azure tenant %s and keeps no sign-in yet; sign in: secondkey azure signin %s", name, c.Account, name)
		}
		if c := keys[i].Cloud; c != nil && c.Stored {
			fmt.Printf("key %s is for AWS account %s and keeps the access key %s of %s. Whether AWS still takes it shows at its next unlock: nothing is asked of AWS while the key is locked.\n", name, c.Account, c.KeyID, c.Identity)
			return nil
		} else if c != nil {
			return fmt.Errorf("key %s is for AWS account %s and keeps no access key yet; give it one: secondkey aws add %s", name, c.Account, name)
		}
		if ns := keys[i].Signs(); ns != nil {
			fmt.Printf("key %s signs files as %s and is on no server: there is nothing to ask. Its line for a signers file: secondkey sign signers %s\n", name, strings.Join(ns, ", "), name)
			return nil
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(keys[i].PublicKey))
		if err != nil {
			return fmt.Errorf("key %s: %w", name, err)
		}
		missing := 0
		for _, h := range keys[i].Hosts {
			for _, u := range keys[i].UsersOn(h) {
				state := client.HostAccepts(h, u, pub)
				what := map[string]string{
					"installed":   "accepts the key",
					"refused":     "does not accept the key",
					"unreachable": "could not be reached",
				}[state]
				fmt.Printf("%s (%s@%s): %s\n", h.Name, u, h.Address, what)
				if state != "installed" {
					missing++
				}
			}
		}
		if missing > 0 && slices.ContainsFunc(keys[i].Hosts, func(h wire.HostAddr) bool { return gitHost(keys[i], h) }) {
			return fmt.Errorf("the key is not accepted everywhere yet. On a git host, add its public key to your account there; secondkey key install %s shows it and waits", name)
		}
		if missing > 0 {
			return fmt.Errorf("the key is not accepted everywhere yet. The line may be missing, or be an older one that accepts the key only from some addresses; to put the current line there: secondkey key install %s", name)
		}
	case args[0] == "times" && len(args) >= 2:
		return keyTimes(f, args[1:])
	case args[0] == "open-only" && len(args) >= 2:
		return keyOpenOnly(f, args[1:])
	case args[0] == "until-locked" && len(args) >= 2:
		return keyUntilLocked(f, args[1:])
	case args[0] == "users" && len(args) >= 2:
		return keyUsers(f, args[1:])
	case args[0] == "remove-server" && len(args) >= 2:
		return keyRemoveServer(f, args[1:], force)
	case args[0] == "move-server" && len(args) >= 2:
		return keyMoveServer(f, args[1:], force)
	case args[0] == "install" && len(args) >= 2:
		return keyInstall(f, args[1:])
	case args[0] == "uninstall" && len(args) >= 2:
		return keyUninstallCmd(f, args[1:])
	case args[0] == "delete" && len(args) == 2:
		return keyDelete(f, name, force, prepare)
	default:
		return usage
	}
	return nil
}

// keyTimes shows or changes how long a key may be unlocked. A change is the policy's, so root
// makes it, through sudo at this terminal, with the installed program.
func keyTimes(f *client.Front, args []string) error {
	fs := flag.NewFlagSet("key times", flag.ContinueOnError)
	max := fs.Duration("max-ttl", 0, "the longest one unlock may last, at most 24h")
	usual := fs.Duration("default-ttl", 0, "how long an unlock lasts when nobody asks for a time; 0 takes it out")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: secondkey key times NAME [--max-ttl 8h] [--default-ttl 1h]")
	}
	name := pos[0]
	if !flagSet(fs, "max-ttl") && !flagSet(fs, "default-ttl") {
		keys, err := f.Sync()
		if err != nil {
			return err
		}
		i := slices.IndexFunc(keys, func(k client.AgentKey) bool { return k.Name == name })
		if i < 0 {
			return fmt.Errorf("the policy declares no key %q for this Mac; see secondkey key list", name)
		}
		if keys[i].UntilLocked {
			fmt.Println(untilLockedText(name, true))
			fmt.Printf("Its own times count again once that is off: secondkey key until-locked %s off\n", name)
			return nil
		}
		fmt.Printf("key %s: %s\n", name, perUnlock(keys[i].MaxTTL, keys[i].DefaultTTL))
		fmt.Printf("To change: secondkey key times %s --max-ttl 8h --default-ttl 1h\n", name)
		return nil
	}
	if !wire.ValidName(name) {
		return fmt.Errorf("%q is not a key name", name)
	}
	sudoArgs := []string{"admin", "key", "times", name}
	if flagSet(fs, "max-ttl") {
		sudoArgs = append(sudoArgs, "--max-ttl", max.String())
	}
	if flagSet(fs, "default-ttl") {
		sudoArgs = append(sudoArgs, "--default-ttl", usual.String())
	}
	if err := asRoot(sudoArgs, "Changing the key's times in the policy"); err != nil {
		return err
	}
	_, _ = f.Sync()
	return nil
}

// keyInstall puts a confirmed key's line in authorized_keys on its servers. It runs ssh as the
// person, in their terminal, so their own key, agent (1Password and the like) and ~/.ssh/config
// aliases work as they always do; the set-up, run with sudo, has none of those.
func keyInstall(f *client.Front, args []string) error {
	usage := errors.New("usage: secondkey key install NAME [SERVER] [--via SSH-HOST]")
	// --via may come before or after SERVER.
	name, server, via := args[0], "", new(string)
	for i := 1; i < len(args); i++ {
		switch a := args[i]; {
		case (a == "--via" || a == "-via") && i+1 < len(args):
			*via = args[i+1]
			i++
		case strings.HasPrefix(a, "--via="):
			*via = strings.TrimPrefix(a, "--via=")
		case server == "" && !strings.HasPrefix(a, "-"):
			server = a
		default:
			return usage
		}
	}
	if strings.HasPrefix(*via, "-") {
		return usage
	}
	keys, err := f.Sync()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(keys, func(k client.AgentKey) bool { return k.Name == name })
	if i < 0 {
		return fmt.Errorf("this Mac has no key %q; see secondkey key list", name)
	}
	k := keys[i]
	if k.NoServers() {
		return notOnServers(&k)
	}
	if k.Authorized == "" && k.Status == "ready" {
		return fmt.Errorf("key %s is not put on any server: the broker's line for it lets in another key, or asks the servers for more than a login. If somebody changed this key's options in the broker's policy by hand, put them back to restrict,pty. If nobody did, treat the broker as taken over", name)
	}
	if k.Authorized == "" {
		return fmt.Errorf("key %s is not confirmed yet: confirm it on the first page with your passkey, then run this again", name)
	}
	hosts := k.Hosts
	if server != "" {
		hosts = slices.DeleteFunc(slices.Clone(hosts), func(h wire.HostAddr) bool { return h.Name != server })
		if len(hosts) == 0 {
			return fmt.Errorf("key %s is not for a server called %q", name, server)
		}
	}
	if *via != "" && len(hosts) > 1 {
		return fmt.Errorf("--via is for one server; name it: secondkey key install %s SERVER --via %s", name, *via)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.PublicKey))
	if err != nil {
		return fmt.Errorf("key %s: %w", name, err)
	}
	if hosts, err = settleHeld(f.Home, hosts); err != nil {
		return err
	}
	// The line must end with the mark this Mac works out itself, from its own name and key: the
	// script deletes the lines that carry it, and a broker must not choose which.
	mark, err := ownMark(f, name)
	if err != nil {
		return err
	}
	// unreached: ssh could not log in to put the line there. refused: the line is there and the
	// server still turns the key down. They need different advice.
	unreached, refused, gitMissing := 0, 0, 0
	for _, h := range hosts {
		if gitHost(k, h) {
			if err := gitInstall(k, h, pub); err != nil {
				gitMissing++
			}
			continue
		}
		// Who the key logs in as on this server; another server of the key may have others.
		users := k.UsersOn(h)
		if len(users) == 0 {
			return fmt.Errorf("key %s names no user for %s", name, h.Name)
		}
		login, only := loginFor(users)
		remote := fmt.Sprintf(`if [ "$(id -u)" = 0 ] || [ "$(id -un)" = "%s" ]; then sh; else sudo -n sh; fi`, only)
		script, err := hostsetup.UsersKeyScript(users, name, k.Authorized, mark, h.Name)
		if err != nil {
			return err
		}
		dest, pre, done, err := ownSSH(f, h, login, *via)
		if err != nil {
			return err
		}
		defer done()
		fmt.Printf("%s: ssh %s\n", h.Name, strings.Join(dest, " "))
		cmd := exec.Command("ssh", append(append(pre, dest...), remote)...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(script), os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Printf("%s: not done (%v)\n", h.Name, err)
			unreached++
			continue
		}
		for _, u := range users {
			switch client.HostAccepts(h, u, pub) {
			case "installed":
				fmt.Printf("%s: done; it accepts the key as %s\n", h.Name, u)
			case "unreachable":
				fmt.Printf("%s: done; this Mac cannot reach %s:%d directly to check it\n", h.Name, h.Address, h.Port)
			default:
				fmt.Printf("%s: the line was written, but the server does not accept the key as %s\n", h.Name, u)
				refused++
			}
		}
	}
	switch {
	case unreached > 0 && *via == "":
		return errors.New("the key is not on every server. If you reach a server under another name in ~/.ssh/config, add --via THAT-NAME")
	case unreached > 0:
		return errors.New("the key is not on every server: ssh could not log in to put it there. Check that `ssh " + *via + "` works on its own")
	case refused > 0:
		return errors.New("the key's line is on the server, but the server refuses the key. Check that its sshd reads ~/.ssh/authorized_keys and accepts ecdsa-sha2-nistp256 keys")
	case gitMissing > 0:
		return fmt.Errorf("the git host does not accept the key yet. Once you have added it to your account: secondkey key install %s", name)
	}
	return nil
}

// shadowed says whether ssh would take dest's settings from SecondKey's ssh_config: its agent.
func shadowed(dest []string, sock string) bool {
	out, err := exec.Command("ssh", append([]string{"-G"}, dest...)...).Output()
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(l, "identityagent "); ok && v == sock {
			return true
		}
	}
	return false
}

func cmdUnlock(args []string) error {
	fs := flag.NewFlagSet("unlock", flag.ContinueOnError)
	dur := fs.String("for", "", "duration, for example 30m or 2h")
	reason := fs.String("reason", "", "why the key is needed; shown to the approver as the agent's claim")
	only := fs.String("hosts", "", "ask for only these of the key's hosts, comma separated (default: all of them)")
	scope := fs.String("scope", "session", "which programs may use the key: session (this terminal tab, or the agent that runs this), app (every program of the app this runs in), or any")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: secondkey unlock NAME [--hosts A,B] [--for 2h] [--scope session|app|any] [--reason TEXT]")
	}
	var hosts []string
	if *only != "" {
		hosts = strings.Split(*only, ",")
	}
	f := client.NewFront(client.Home())
	rep, err := f.Call(&client.AgentRequest{Op: "unlock", Key: pos[0], Duration: *dur, Reason: *reason, Hosts: hosts, Scope: *scope}, true)
	if err != nil {
		return err
	}
	_, _ = f.Sync()
	if rep, err = waitApproval(f, rep); err != nil {
		return err
	}
	server := "<server>"
	if names := client.KeyServers(f.Home, pos[0]); len(names) == 1 {
		server = names[0]
	}
	fmt.Printf("key %s is unlocked for %s (grant %s); use: %s\n", pos[0], (time.Duration(rep.Left) * time.Second).String(), rep.ID, client.SSHHint(f.Home, server))
	return nil
}

func cmdLock(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: secondkey lock NAME | all")
	}
	f := client.NewFront(client.Home())
	if args[0] == "all" || args[0] == "--all" {
		return lockAll(f)
	}
	rep, err := f.Call(&client.AgentRequest{Op: "lock", Key: args[0]}, false)
	if err := agentErr(rep, err); err != nil {
		if keys, kerr := f.Sync(); kerr == nil && len(keys) > 0 {
			return fmt.Errorf("%w. `secondkey status` lists the keys; `secondkey lock all` locks every one that is unlocked", err)
		}
		return err
	}
	say("%s: locked; the unlock secret is forgotten and the grant given back\n", args[0])
	if rep.Warning != "" {
		say("note: %s\n", rep.Warning)
	}
	return nil
}

// lockAll locks every key that is unlocked, and withdraws every unlock still waiting for an
// approval, in one operation of the local agent, so a key unlocked a moment ago is not missed.
func lockAll(f *client.Front) error {
	rep, err := f.Call(&client.AgentRequest{Op: "lock.all"}, false)
	if err := agentErr(rep, err); err != nil {
		return err
	}
	for _, k := range rep.Keys {
		if k.Unlocked {
			say("%s: locked; the unlock secret is forgotten and the grant given back\n", k.Name)
		} else {
			say("%s: the request waiting for approval is withdrawn\n", k.Name)
		}
	}
	if len(rep.Keys) == 0 {
		fmt.Println("No key is unlocked, and none is waiting for an approval.")
	}
	if rep.Warning != "" {
		say("note: %s\n", rep.Warning)
	}
	_, _ = f.Sync()
	return nil
}

// cmdAgentInfo prints who the local agent is to the broker: what goes into the policy file.
func cmdAgentInfo() error {
	rep, err := client.NewFront(client.Home()).Call(&client.AgentRequest{Op: "info"}, false)
	if err := agentErr(rep, err); err != nil {
		return err
	}
	fmt.Printf("[[agent]]\nname             = %q\npubkey           = %q\nsource_addresses = [\"<this machine's address as the hosts see it>\"]\n", rep.Agent, rep.Pubkey)
	fmt.Fprintf(os.Stderr, "broker: %s\n", rep.Broker)
	return nil
}

func cmdAgent() error {
	c, err := client.Open(client.Home())
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return c.RunAgent(ctx)
}

func cmdMCP() error {
	// This account may have its own enrolment (certificates), a local agent to talk to (enclave
	// keys), or both. One of the two is enough.
	home := client.Home()
	f := client.NewFront(home)
	c, err := client.Open(home)
	if err != nil {
		c = nil
		if _, ferr := f.Call(&client.AgentRequest{Op: "info"}, false); ferr != nil {
			return fmt.Errorf("nothing to serve: %v; and %v", err, ferr)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return mcpserver.Run(ctx, c, f, "0.2-prototype")
}

func cmdDaemon() error {
	c, err := client.Open(client.Home())
	if err != nil {
		return err
	}
	return c.RunDaemon()
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// randomLetters is n random lowercase letters and digits, for a name nobody should guess.
func randomLetters(n int) (string, error) {
	const set = "abcdefghijklmnopqrstuvwxyz0123456789"
	out := make([]byte, 0, n)
	b := make([]byte, 1)
	for len(out) < n {
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		// 252 is the largest multiple of 36 a byte can pass: every letter is as likely.
		if b[0] < 252 {
			out = append(out, set[int(b[0])%len(set)])
		}
	}
	return string(out), nil
}

// flagSet says whether a flag was given on the command line.
func flagSet(fs *flag.FlagSet, name string) bool {
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == name })
	return given
}
