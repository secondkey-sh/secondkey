package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/ownfile"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

const importUsage = `usage: secondkey import [--config FILE] [--each]     choose servers from an ssh config, then all steps
       secondkey import --list [--config FILE] [--each]  the servers and the keys proposed, as JSON
       secondkey import --plan FILE [--keys | --install] apply a plan: all steps, or only one

Brings servers from your ssh config (~/.ssh/config unless --config) into SecondKey. Servers
are grouped into keys by name prefix and login user; --each gives every server a key of its own.
The steps: the policy (with sudo, once), the new keys in this Mac's chip (each confirmed with your
passkey), then each server: your entry renamed NAME-old, so that ssh NAME goes through SecondKey,
and the key put on the server through NAME-old, with your own ssh.`

func cmdImport(args []string) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	config := fs.String("config", "", "the ssh config to read (default: ~/.ssh/config)")
	list := fs.Bool("list", false, "print the servers and the proposed keys as JSON")
	each := fs.Bool("each", false, "one key per server, instead of one per name prefix and user")
	planPath := fs.String("plan", "", "a plan to apply, written by an earlier run or by the Mac app")
	keysOnly := fs.Bool("keys", false, "with --plan: only make the plan's new keys")
	installOnly := fs.Bool("install", false, "with --plan: only rename the entries and put the keys on the servers")
	progress := fs.Bool("progress", false, "with --list: report on stderr as entries are read (\"progress DONE TOTAL\")")
	fast := fs.Bool("fast", false, "with --list: read the files only, without asking ssh (no DNS lookups; Match blocks not followed)")
	only := fs.String("only", "", "with --list: only these entries, comma separated")
	fs.Usage = func() { fmt.Fprintln(os.Stderr, importUsage) }
	if pos, err := parse(fs, args); err != nil || len(pos) > 0 {
		return errors.New(importUsage)
	}
	if *config != "" {
		abs, err := filepath.Abs(*config)
		if err != nil {
			return err
		}
		*config = abs
	}
	home := client.Home()
	f := client.NewFront(home)

	if *planPath != "" {
		plan, sum, err := readPlan(*planPath)
		if err != nil {
			return err
		}
		switch {
		case *keysOnly:
			return importKeys(f, plan)
		case *installOnly:
			return importInstall(f, plan)
		}
		fmt.Print("What the plan adds to the policy:\n" + planText(plan) + "\n")
		return importAll(f, plan, *planPath, sum)
	}

	keys, err := f.Sync()
	if err != nil {
		return err
	}
	// ssh -G looks each host name up, which can take a while: say how far it is.
	var report func(done, total int)
	switch {
	case *progress:
		report = func(d, n int) { fmt.Fprintf(os.Stderr, "progress %d %d\n", d, n) }
	case !*list && isTerminal(os.Stdin):
		report = func(d, n int) {
			fmt.Fprintf(os.Stderr, "\rReading your ssh config: %d of %d entries (ssh looks each host name up)", d, n)
			if d == n {
				fmt.Fprint(os.Stderr, "\r\033[K")
			}
		}
	}
	note := ""
	opts := client.EntryOptions{Progress: report, Fast: *fast, Note: func(s string) { note = s }}
	if *only != "" {
		opts.Only = map[string]bool{}
		for _, n := range strings.Split(*only, ",") {
			opts.Only[strings.TrimSpace(n)] = true
		}
	}
	cands, err := client.SSHCandidates(home, *config, keys, opts)
	if err != nil {
		return err
	}
	if *each {
		for i := range cands {
			if cands[i].Importable() {
				cands[i].Suggest = strings.ToLower(cands[i].Alias)
			}
		}
	}
	if *list {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		out := map[string]any{"candidates": cands}
		if note != "" {
			out["note"] = note
		}
		return enc.Encode(out)
	}
	if note != "" {
		fmt.Printf("note: %s.\n\n", showText(note))
	}
	if !isTerminal(os.Stdin) {
		return errors.New("choosing servers needs a terminal; or write a plan and run: secondkey import --plan FILE")
	}
	plan, err := choose(cands, keys)
	if err != nil || plan == nil {
		return err
	}
	path := filepath.Join(home, "import-plan.json")
	sum, err := savePlan(path, plan)
	if err != nil {
		return err
	}
	fmt.Printf("The plan is in %s; to finish it later: secondkey import --plan %s\n\n", path, path)
	return importAll(f, plan, path, sum)
}

// A plan is a file of the person's that root reads a little later, once a password has been
// typed, and in between any program of theirs can write another in its place. So the command
// that runs as root names the plan by its hash, and root adds that one or none.

// savePlan writes a plan for root to read and returns its hash.
func savePlan(path string, plan *wire.ImportPlan) (sum string, err error) {
	b, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return "", err
	}
	b = append(b, '\n')
	return planSum(b), os.WriteFile(path, b, 0o600)
}

// readPlan reads a plan once, from a plain file and never through a link: what is checked, what
// is used and what the hash is of are the same bytes.
func readPlan(path string) (plan *wire.ImportPlan, sum string, err error) {
	b, _, err := ownfile.Read(path)
	if err != nil {
		return nil, "", err
	}
	if plan, err = wire.ParseImportPlan(b); err != nil {
		return nil, "", fmt.Errorf("%s: %w", path, err)
	}
	return plan, planSum(b), nil
}

func planSum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// rootPlan is the plan `secondkey admin key import` adds. want is its hash, as the program that
// wrote it gives it; with none, as when a person types the command, notes says what the plan holds.
func rootPlan(path, want string) (plan *wire.ImportPlan, notes string, err error) {
	plan, sum, err := readPlan(path)
	switch {
	case want != "" && (err != nil || !strings.EqualFold(sum, want)):
		// A plan that was swapped for something else may fail to read for that reason alone.
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", err
		}
		return nil, "", fmt.Errorf("%s is not the plan this command was given: it was changed since. Nothing was added. Look at who changed it, then start again", path)
	case err != nil:
		return nil, "", err
	case want == "":
		notes = "Adding what the plan holds:\n" + planText(plan)
	}
	return plan, notes, nil
}

// planText is what a plan adds, a line for each server, with its address.
func planText(plan *wire.ImportPlan) string {
	var b strings.Builder
	for _, k := range plan.Keys {
		fmt.Fprintf(&b, "  key %s\n", k.Name)
		for _, s := range k.Servers {
			fmt.Fprintf(&b, "    %s at %s%s as %s\n", s.Name, s.Address, portText(s.Port), strings.Join(k.UsersOn(s), ", "))
		}
	}
	return b.String()
}

// choose lists the servers and asks which to bring in, then shows the keys they would get.
func choose(cands []client.SSHCandidate, keys []client.AgentKey) (*wire.ImportPlan, error) {
	var can []client.SSHCandidate
	for _, c := range cands {
		if c.Importable() {
			can = append(can, c)
		}
	}
	for _, c := range cands {
		if c.Importable() {
			continue
		}
		why := c.Problem
		switch {
		case c.Key != "":
			why = "already in SecondKey, key " + c.Key
		case c.Jump != "":
			why = "behind a jump host (" + c.Jump + "): not imported yet"
		}
		say("     %-28s %s\n", c.Alias, why)
	}
	if len(can) == 0 {
		fmt.Println("No server in the ssh config can be brought in.")
		return nil, nil
	}
	fmt.Println()
	for i, c := range can {
		say("  %2d %-28s %s@%s%s  -> key %s\n", i+1, c.Alias, c.User, c.Address, portText(c.Port), c.Suggest)
	}
	in := bufio.NewReader(os.Stdin)
	fmt.Print("\nWhich servers? Numbers like 1,3-5, or all (Enter to stop): ")
	line, _ := in.ReadString('\n')
	picked, err := pick(strings.TrimSpace(line), len(can))
	if err != nil || len(picked) == 0 {
		return nil, err
	}
	plan := planFor(can, picked, keys)
	fmt.Println()
	for _, k := range plan.Keys {
		kind := "new key"
		if hasKey(keys, k.Name) {
			kind = "existing key, more servers"
		}
		say("  %s (%s): %s\n", k.Name, kind, k.Opens())
	}
	fmt.Print("\nYour entries for these servers are renamed NAME-old, so that ssh NAME goes through\nSecondKey. Go ahead? [Y/n] ")
	line, _ = in.ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(line)); a != "" && a != "y" && a != "yes" {
		fmt.Println("Nothing changed.")
		return nil, nil
	}
	return plan, nil
}

func portText(p int) string {
	if p == 22 {
		return ""
	}
	return ":" + strconv.Itoa(p)
}

func hasKey(keys []client.AgentKey, name string) bool {
	for _, k := range keys {
		if k.Name == name {
			return true
		}
	}
	return false
}

// pick reads "1,3-5" or "all" into indexes.
func pick(s string, n int) ([]int, error) {
	if s == "" {
		return nil, nil
	}
	if s == "all" {
		out := make([]int, n)
		for i := range out {
			out[i] = i
		}
		return out, nil
	}
	seen := map[int]bool{}
	var out []int
	for _, part := range strings.Split(s, ",") {
		a, b, isRange := strings.Cut(strings.TrimSpace(part), "-")
		lo, err1 := strconv.Atoi(a)
		hi := lo
		var err2 error
		if isRange {
			hi, err2 = strconv.Atoi(b)
		}
		if err1 != nil || err2 != nil || lo < 1 || hi > n || lo > hi {
			return nil, fmt.Errorf("%q is not a number or range from 1 to %d", part, n)
		}
		for i := lo; i <= hi; i++ {
			if !seen[i-1] {
				seen[i-1] = true
				out = append(out, i-1)
			}
		}
	}
	return out, nil
}

// planFor groups the chosen servers by the key proposed for each. The key's users are those of
// its first server; a server that is logged in to as someone else says so.
func planFor(can []client.SSHCandidate, picked []int, keys []client.AgentKey) *wire.ImportPlan {
	byKey := map[string]*wire.ImportKey{}
	var order []string
	for _, i := range picked {
		c := can[i]
		k := byKey[c.Suggest]
		if k == nil {
			k = &wire.ImportKey{Name: c.Suggest, Users: []string{c.User}}
			byKey[c.Suggest] = k
			order = append(order, c.Suggest)
		}
		s := wire.ImportServer{Name: c.Alias, Address: c.Address, Port: c.Port, Rename: true, File: c.File}
		if !slices.Equal(k.Users, []string{c.User}) {
			s.User = c.User
		}
		k.Servers = append(k.Servers, s)
	}
	sort.Strings(order)
	plan := &wire.ImportPlan{}
	for _, n := range order {
		plan.Keys = append(plan.Keys, *byKey[n])
	}
	return plan
}

// importAll runs every step: the policy with sudo, the keys, the confirmations, the servers.
// sum is the hash of the plan's file.
func importAll(f *client.Front, plan *wire.ImportPlan, path, sum string) error {
	if err := importPolicy(f, path, sum); err != nil {
		return err
	}
	if err := importKeys(f, plan); err != nil {
		return err
	}
	if err := waitConfirmed(f, plan, "secondkey import --plan FILE --install"); err != nil {
		return err
	}
	return importInstall(f, plan)
}

// importPolicy has root add the plan to the policy, through sudo at this terminal: the plan whose
// hash is sum, and no other that may be in the file by then.
func importPolicy(f *client.Front, path, sum string) error {
	args := []string{"admin", "key", "import", path, "--sha256", sum}
	// The keys are for this Mac's agent. A policy with one agent needs no name; one with
	// several refuses a key that names none, so the local agent says what it is called there.
	if info, err := f.Call(&client.AgentRequest{Op: "info"}, false); err == nil && info.Error == "" && wire.ValidName(info.Agent) {
		args = append(args, "--agent", info.Agent)
	}
	return asRoot(args, "Adding the keys to the policy")
}

// asRoot runs the installed program as root, through sudo at this terminal: the installed one,
// which root owns, not this one, which may be a build of the person's. what says what it does.
func asRoot(args []string, what string) error {
	prog := "/Library/SecondKey/bin/secondkey"
	if _, err := os.Stat(prog); err != nil {
		if prog, err = os.Executable(); err != nil {
			return err
		}
	}
	if !isTerminal(os.Stdin) {
		return fmt.Errorf("%s needs an administrator; run: sudo %s %s", strings.ToLower(what[:1])+what[1:], prog, strings.Join(args, " "))
	}
	fmt.Println(what + " (sudo asks for your password):")
	cmd := exec.Command("sudo", append([]string{prog}, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("the policy was not changed: %w", err)
	}
	return nil
}

// importKeys has the local agent make each key of the plan that the policy names and this Mac
// does not have yet.
func importKeys(f *client.Front, plan *wire.ImportPlan) error {
	keys, err := f.Sync()
	if err != nil {
		return err
	}
	for _, pk := range plan.Keys {
		var k *client.AgentKey
		for i := range keys {
			if keys[i].Name == pk.Name {
				k = &keys[i]
			}
		}
		switch {
		case k == nil:
			return fmt.Errorf("the broker does not list key %s yet: the policy step has not run, or the signer did not reload", pk.Name)
		case k.Status != "missing":
			continue
		}
		rep, err := f.Call(&client.AgentRequest{Op: "key.create", Key: pk.Name}, true)
		if err := agentErr(rep, err); err != nil {
			return fmt.Errorf("key %s: %w", pk.Name, err)
		}
		fmt.Printf("key %s: made in this Mac's chip; code to compare on the approval site: %s\n", pk.Name, wire.KeyCode(rep.Fingerprint))
	}
	_, _ = f.Sync()
	return nil
}

// waitConfirmed waits while the person confirms the plan's new keys with a passkey. later is the
// command that finishes the work if they stop waiting.
func waitConfirmed(f *client.Front, plan *wire.ImportPlan, later string) error {
	for first := true; ; first = false {
		rep, err := f.Call(&client.AgentRequest{Op: "status"}, false)
		if err := agentErr(rep, err); err != nil {
			return err
		}
		var waiting []client.AgentKey
		for _, pk := range plan.Keys {
			for _, k := range rep.Keys {
				if k.Name == pk.Name && k.Status == "unconfirmed" {
					waiting = append(waiting, k)
				}
			}
		}
		if len(waiting) == 0 {
			return nil
		}
		if first {
			fmt.Println("\nConfirm each new key with your passkey: open the approval site, check its code, and")
			fmt.Println("choose Confirm.")
			for _, k := range waiting {
				fmt.Printf("  %-24s %s\n", k.Name, wire.KeyCode(k.Fingerprint))
			}
			if rep.Site != "" {
				fmt.Println()
				printQR(os.Stdout, rep.Site+"/")
				fmt.Println(rep.Site + "/")
			}
			fmt.Printf("\nWaiting (Ctrl-C to stop; finish later with: %s)...\n", later)
		}
		time.Sleep(3 * time.Second)
	}
}

// importInstall renames the person's entries and puts each key on its servers through them.
func importInstall(f *client.Front, plan *wire.ImportPlan) error {
	keys, err := f.Sync()
	if err != nil {
		return err
	}
	if err := client.IncludeUs(f.Home); err != nil {
		say("note: %v\n", err)
	}
	var failed []string
	for _, pk := range plan.Keys {
		ready := false
		for _, k := range keys {
			ready = ready || (k.Name == pk.Name && k.Status == "ready" && k.Authorized != "")
		}
		if !ready {
			say("key %s is not confirmed yet; confirm it on the approval site, then run this again\n", pk.Name)
			failed = append(failed, pk.Name)
			continue
		}
		for _, s := range pk.Servers {
			args := []string{pk.Name, s.Name}
			if s.File != "" {
				via := viaName(s)
				say("\n%s (key %s), through ssh %s:\n", s.Name, pk.Name, via)
				args = append(args, "--via", via)
			} else {
				// Typed in by hand: no entry of the person's to go through; key install finds
				// one for the address if there is one, else logs in as the key's user.
				say("\n%s (key %s):\n", s.Name, pk.Name)
			}
			if err := keyInstall(f, args); err != nil {
				say("%s: %v\n", s.Name, err)
				failed = append(failed, s.Name)
			}
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("not done for %s; run this again once that is fixed: secondkey import --plan FILE --install", strings.Join(failed, ", "))
	}
	fmt.Println("\nDone. ssh NAME now goes through SecondKey for these servers; NAME-old is your old way in.")
	return nil
}

// viaName is the person's own name for the server: NAME-old once their entry is renamed, which
// happens here the first time.
func viaName(s wire.ImportServer) string {
	if !s.Rename || s.File == "" {
		return s.Name
	}
	for _, line := range strings.Split(readText(s.File), "\n") {
		if f := strings.Fields(line); len(f) > 1 && strings.EqualFold(f[0], "host") {
			for _, n := range f[1:] {
				if n == s.Name+"-old" {
					return n
				}
			}
		}
	}
	renamed, err := client.RenameSSHHost(s.File, s.Name)
	if err != nil {
		say("%s: your entry was not renamed (%v); ssh %s may mix it with SecondKey's\n", s.Name, err, s.Name)
		return s.Name
	}
	say("%s: your entry is now %s (a copy of the file as it was is beside it)\n", s.Name, renamed)
	return renamed
}

func readText(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

// cmdServers shows each server SecondKey knows, the keys that open it, and every place it is
// written down: the broker, SecondKey's ssh_config, and the person's ssh configs.
func cmdServers(args []string) error {
	if len(args) > 0 && args[0] == "use" {
		return serversUse(args[1:])
	}
	fs := flag.NewFlagSet("servers", flag.ContinueOnError)
	config := fs.String("config", "", "the ssh config to read (default: ~/.ssh/config)")
	asJSON := fs.Bool("json", false, "print JSON")
	if pos, err := parse(fs, args); err != nil || len(pos) > 0 {
		return errors.New("usage: secondkey servers [--config FILE] [--json] | use NAME [--at ADDRESS:PORT]")
	}
	home := client.Home()
	f := client.NewFront(home)
	keys, err := f.Sync()
	if err != nil {
		return err
	}
	servers, others, err := client.ServerRecords(home, *config, keys)
	if err != nil {
		return err
	}
	if *asJSON {
		// An empty list, not null, for a Mac with no servers yet: the app reads a list.
		if servers == nil {
			servers = []client.ServerRecord{}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"servers": servers, "others": others, "ssh_config": filepath.Join(home, "ssh_config")})
	}
	short := func(p string) string {
		if h, err := os.UserHomeDir(); err == nil {
			if rest, ok := strings.CutPrefix(p, h+"/"); ok {
				return "~/" + rest
			}
		}
		return p
	}
	for _, s := range servers {
		if s.Account != "" {
			// No server: nothing logs in to it, so no ssh config has it or should.
			word, command := "AWS account", "aws"
			if wire.AzureTenant(s.Name) != "" {
				word, command = "Azure tenant", "az"
			} else if wire.DigitalOceanTeam(s.Name) != "" {
				word, command = "DigitalOcean team", "doctl"
			}
			say("%s  %s %s  key %s, for the %s command\n", s.Name, word, s.Account, strings.Join(s.Keys, ", "), command)
			fmt.Println("    in the broker's policy")
			fmt.Println("    in no ssh config: nothing logs in there")
			continue
		}
		say("%s  %s%s  key %s as %s\n", s.Name, s.Address, portText(s.Port), strings.Join(s.Keys, ", "), strings.Join(s.Users, ", "))
		fmt.Println("    in the broker's policy")
		if s.Generated > 0 {
			say("    %s:%d (SecondKey's)\n", short(filepath.Join(home, "ssh_config")), s.Generated)
		} else if s.Held == "" {
			fmt.Println("    not in SecondKey's ssh_config yet")
		}
		if s.Held != "" {
			say("    left out of SecondKey's ssh_config: %s. If the server at %s is yours, run: secondkey servers use %s\n", s.Held, s.HeldAt, s.Name)
		}
		for _, e := range s.Entries {
			note := ""
			switch {
			case s.Held != "" && e.Alias == s.Name:
				note = ": where the name goes now"
			case e.Clash:
				note = ": the same name as SecondKey's entry, so the two mix; rename it " + e.Alias + "-old"
			case e.Alias != s.Name+"-old":
				note = ": another name for the same address, which goes around SecondKey"
			}
			say("    %s:%d as %s%s\n", short(e.File), e.Line, e.Alias, note)
		}
	}
	if len(others) > 0 {
		say("\n%d more servers in your ssh config are not in SecondKey; secondkey import brings them in.\n", len(others))
	}
	return nil
}

// serversUse lets SecondKey take a name that already means another place on this Mac. The person
// says yes to the address they are shown: at the terminal, or with --at, as the app does after
// its own question.
func serversUse(args []string) error {
	fs := flag.NewFlagSet("servers use", flag.ContinueOnError)
	at := fs.String("at", "", "the address you were shown, as ADDRESS:PORT; with it nothing is asked")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: secondkey servers use NAME [--at ADDRESS:PORT]")
	}
	home := client.Home()
	if _, err := client.NewFront(home).Sync(); err != nil {
		return err
	}
	held := client.Held(home, pos[0])
	if held == nil {
		return fmt.Errorf("%s is not held: ssh goes through SecondKey for it already, or no key here opens it. secondkey servers lists them", pos[0])
	}
	if *at != "" && *at != held.At() {
		return fmt.Errorf("the broker now says %s is at %s, not %s. Look again: secondkey servers", held.Name, held.At(), *at)
	}
	if *at == "" {
		if !isTerminal(os.Stdin) {
			return fmt.Errorf("%s. With no terminal to ask at, add the address you mean to say yes to: --at ADDRESS:PORT", held.Text())
		}
		if !askHeld(held, bufio.NewReader(os.Stdin)) {
			fmt.Println("Nothing was changed.")
			return nil
		}
	}
	if err := client.UseName(home, *held); err != nil {
		return err
	}
	fmt.Printf("ssh %s now goes to %s, through SecondKey.\n", held.Name, held.At())
	return nil
}

// askHeld asks a person whether a name that means another place now is to be SecondKey's.
func askHeld(h *client.HeldName, in *bufio.Reader) bool {
	say("\nThe broker says the server %s is at %s, but %s.\nWith a yes, ssh, git and other programs on this Mac go to %s when they are told %s. Say no if you did not add this server.\nUse the name for it? [y/N] ", h.Name, h.At(), h.Why, h.At(), h.Name)
	line, _ := in.ReadString('\n')
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes"
}

// settleHeld asks about each of hosts whose name is held, and returns those that may be used.
func settleHeld(home string, hosts []wire.HostAddr) ([]wire.HostAddr, error) {
	var out []wire.HostAddr
	var in *bufio.Reader
	for _, h := range hosts {
		held := client.Held(home, h.Name)
		if held == nil {
			out = append(out, h)
			continue
		}
		if !isTerminal(os.Stdin) {
			say("%s: left out. %s\n", h.Name, held.Text())
			continue
		}
		if in == nil {
			in = bufio.NewReader(os.Stdin)
		}
		if !askHeld(held, in) {
			fmt.Printf("%s: left out, and nothing was changed for it\n", h.Name)
			continue
		}
		if err := client.UseName(home, *held); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	if len(out) == 0 {
		return nil, errors.New("no server is left to put the key on")
	}
	return out, nil
}

// noteHeld says on standard error which names are held.
func noteHeld(home string) {
	for _, h := range client.HeldNames(home) {
		fmt.Fprintln(os.Stderr, "note: "+showText(h.Text()))
	}
}
