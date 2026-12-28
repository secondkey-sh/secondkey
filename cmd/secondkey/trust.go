package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/signerd"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// secondkey trust: the Mac's own list of the passkeys it accepts approvals from.
//
// The local agent unlocks a key only on a signature from a passkey on this list. The broker
// cannot change the list: a person at the Mac does, after comparing each passkey's code with
// the one the phone shows. That comparison is the whole point, so nothing here adds a passkey
// without asking.

const trustUsage = `usage: secondkey trust list                 the passkeys this Mac accepts approvals from, and the
                                            other Macs whose Touch ID it accepts
       secondkey trust add [APPROVER]       add passkeys from the broker on this Mac, one question each,
                                            and other Macs whose Touch ID a passkey allowed
       secondkey trust add < FILE           add passkeys from a broker on another machine
                                            (FILE is from: secondkey admin approver export)
       secondkey trust remove CODE          stop accepting a passkey, or another Mac's Touch ID
       secondkey trust hosts                the servers this Mac recognises, and by which host keys
       secondkey trust host NAME            forget a server's host keys, after it was rebuilt or
                                            renamed; the Mac remembers what it shows next`

func trustCmd(args []string) error {
	if len(args) == 0 {
		return errors.New(trustUsage)
	}
	home := client.TrustHome()
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return errors.New(trustUsage)
		}
		return trustList(home)
	case "add":
		fs := flag.NewFlagSet("trust add", flag.ContinueOnError)
		var p brokerPaths
		p.flags(fs)
		unchecked := fs.Bool("unchecked-site", false, "do not look whether the approval site's tailnet address leads to this Mac's front end")
		pos, err := parse(fs, args[1:])
		if err != nil {
			return err
		}
		if len(pos) > 1 {
			return errors.New(trustUsage)
		}
		return trustAdd(home, p.run, append(pos, "")[0], *unchecked)
	case "remove":
		if len(args) != 2 {
			return errors.New(trustUsage)
		}
		return trustRemove(home, args[1])
	case "hosts":
		if len(args) != 1 {
			return errors.New(trustUsage)
		}
		return trustHosts(home)
	case "host":
		if len(args) != 2 {
			return errors.New(trustUsage)
		}
		return trustHost(home, args[1])
	}
	return errors.New(trustUsage)
}

// sudoHint says how to run a trust command again when the list belongs to another account.
func sudoHint(home string, err error, command string) error {
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("the list of passkeys in %s belongs to the local agent's account. Run it with sudo: sudo secondkey trust %s", home, command)
	}
	return err
}

func trustList(home string) error {
	list, err := client.LoadTrust(home)
	if errors.Is(err, os.ErrPermission) {
		// The list is the service's and closed to this account. The agent says what is on it.
		rep, err := client.NewFront(client.Home()).Call(&client.AgentRequest{Op: "status"}, false)
		if err := agentErr(rep, err); err != nil {
			return fmt.Errorf("%w\nTo read the list itself, run: sudo secondkey trust list", err)
		}
		list = &wire.TrustList{Origin: rep.Site}
		for _, p := range rep.Accepts {
			list.Passkeys = append(list.Passkeys, wire.TrustedPasskey{Approver: p.Approver, Code: p.Code})
		}
	} else if err != nil {
		return err
	}
	printMacs := func() {
		if list == nil || len(list.Macs) == 0 {
			return
		}
		fmt.Println("It also accepts Touch ID on these Macs, while a passkey above allows it:")
		for _, m := range list.Macs {
			fmt.Printf("  %-16s %s\n", showName(m.Agent), m.Code)
		}
		fmt.Println("Each code should be the one the SecondKey app shows in Settings on that Mac.")
	}
	printPhones := func() {
		if list == nil || len(list.Phones) == 0 {
			return
		}
		fmt.Println("It also accepts Face ID on these iPhones, while a passkey above allows it:")
		for _, p := range list.Phones {
			fmt.Printf("  %-16s %s\n", showName(p.Name), p.Code)
		}
		fmt.Println("Each code should be the one the SecondKey app shows on that phone.")
	}
	if list == nil || len(list.Passkeys) == 0 {
		fmt.Printf("This Mac accepts no passkey yet, so the local agent unlocks nothing.\nTo add one, run: %s\n", client.TrustCommand(home))
		return nil
	}
	fmt.Printf("This Mac accepts approvals signed on %s by:\n", list.Origin)
	for _, p := range list.Passkeys {
		fmt.Printf("  %-16s %s\n", p.Approver, p.Code)
	}
	fmt.Println("Each code should be one the approval site's Passkeys page shows.")
	printMacs()
	printPhones()
	return nil
}

// offeredTrust is the passkeys that could be added: read from standard input when something is
// piped in, otherwise asked of the signer on this Mac.
func offeredTrust(runDir, approver string) (*wire.TrustList, error) {
	var offered wire.TrustList
	if st, err := os.Stdin.Stat(); err == nil && st.Mode()&os.ModeCharDevice == 0 {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &offered); err != nil {
			return nil, fmt.Errorf("standard input is not a list of passkeys (%v). Make one on the broker with: secondkey admin approver export", err)
		}
		return &offered, nil
	}
	sock := filepath.Join(runDir, signerd.AdminSocket)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resp, err := signerd.Call(ctx, sock, &wire.RPCRequest{Op: "approver.export", Args: map[string]string{"name": approver}})
	switch {
	case errors.Is(err, os.ErrPermission):
		return nil, fmt.Errorf("the signer's console (%s) is open to root only. Run it with sudo: sudo secondkey trust add", sock)
	case err != nil:
		return nil, fmt.Errorf("no signer answers on this Mac (%s: %v).\nIf the broker runs on another machine, run there: secondkey admin approver export > passkeys.json\nbring the file here, and run: sudo secondkey trust add < passkeys.json", sock, err)
	case resp.Status >= 400:
		var eb wire.ErrorBody
		_ = json.Unmarshal(resp.Body, &eb)
		return nil, fmt.Errorf("the signer would not list its passkeys: %s", eb.Error)
	}
	if err := json.Unmarshal(resp.Body, &offered); err != nil {
		return nil, fmt.Errorf("the signer's list of passkeys cannot be read: %v", err)
	}
	return &offered, nil
}

// showName prints a name or an address from outside without letting it draw on the terminal.
func showName(s string) string {
	for _, r := range s {
		if r < 0x21 || r > 0x7e {
			return fmt.Sprintf("%q", s)
		}
	}
	return s
}

func trustAdd(home, runDir, approver string, unchecked bool) error {
	list, err := client.LoadTrust(home)
	if err != nil {
		return sudoHint(home, err, "add")
	}
	if list == nil {
		list = &wire.TrustList{}
	}
	offered, err := offeredTrust(runDir, approver)
	if err != nil {
		return err
	}
	if offered.RPID == "" || offered.Origin == "" {
		return errors.New("the list of passkeys does not say which approval page they sign for; nothing was added")
	}
	if len(list.Passkeys) > 0 && (list.RPID != offered.RPID || list.Origin != offered.Origin) {
		return fmt.Errorf("this Mac's list is for the approval page at %s, and these passkeys sign for %s. One Mac accepts passkeys of one page. If the page moved, remove the old passkeys first (secondkey trust list, then trust remove CODE) and run this again",
			showName(list.Origin), showName(offered.Origin))
	}

	// The codes are compared with what that page shows, so see that it is this Mac's.
	if err := lookAtSite(offered.Origin, unchecked); err != nil {
		return err
	}

	// The answers come from the person, not from whatever was piped in.
	answers := os.Stdin
	if st, err := os.Stdin.Stat(); err == nil && st.Mode()&os.ModeCharDevice == 0 {
		if answers, err = os.Open("/dev/tty"); err != nil {
			return errors.New("adding a passkey needs a person at the terminal to compare its code with the Passkeys page; there is no terminal here")
		}
		defer answers.Close()
	}
	in := bufio.NewReader(answers)

	added, shown := 0, 0
	for _, p := range offered.Passkeys {
		if approver != "" && p.Approver != approver {
			continue
		}
		key, err := x509.ParsePKIXPublicKey(p.PublicKey)
		if pub, ok := key.(*ecdsa.PublicKey); err != nil || !ok || pub.Curve != elliptic.P256() || len(p.Credential) == 0 {
			fmt.Printf("Skipped a passkey of %s: it is not one this version can check.\n", showName(p.Approver))
			continue
		}
		// The code is worked out here from the key itself; the one in the list is not believed.
		p.Code = passkey.Fingerprint(&passkey.Credential{PublicKey: p.PublicKey})
		known := false
		for _, have := range list.Passkeys {
			switch {
			case bytes.Equal(have.Credential, p.Credential) && bytes.Equal(have.PublicKey, p.PublicKey):
				known = true
			case bytes.Equal(have.Credential, p.Credential):
				return fmt.Errorf("a passkey with the same id as %s is already on the list with another key (%s). That should not happen. If the new one is right, run: secondkey trust remove %s  and add again", p.Code, have.Code, have.Code)
			}
		}
		if known {
			continue
		}
		shown++
		if shown == 1 {
			fmt.Printf("Open the approval site (%s) and go to Passkeys, on the phone or in Safari on this Mac. Each passkey has a code there.\nCompare all five groups of it. A page that shows only three is of an older SecondKey: update that one first.\n\n", showName(offered.Origin))
		}
		fmt.Printf("Passkey of %s, code:\n\n  %s\n\nDoes the Passkeys page show the same code for this passkey? [y/N] ", showName(p.Approver), p.Code)
		line, _ := in.ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			fmt.Println("Not added.")
			continue
		}
		list.Passkeys = append(list.Passkeys, p)
		added++
	}
	if len(list.Passkeys) > 0 {
		list.RPID, list.Origin = offered.RPID, offered.Origin
	}
	macs := trustAddMacs(home, list, offered, in)
	phones := trustAddPhones(list, offered, in)
	if macs+phones > 0 && added == 0 {
		// Only another Mac or a phone was added; the passkeys are as they were.
		if err := client.SaveTrust(home, list); err != nil {
			return sudoHint(home, err, "add")
		}
		fmt.Printf("Added. This Mac now accepts Touch ID on %d other Mac(s) and Face ID on %d phone(s). A key kept only with your passkeys needs your passkey once more, at its next unlock, before they can approve it. For an iPhone, as yourself, this does every such key now: secondkey phone ready\n", len(list.Macs), len(list.Phones))
		return nil
	}
	switch {
	case shown == 0 && len(list.Passkeys) > 0:
		fmt.Println("Nothing to add: this Mac already accepts every passkey, every other Mac's Touch ID and every phone's Face ID that the broker has.")
		return nil
	case shown == 0:
		return errors.New("the broker has no passkey to add. Enrol one first: secondkey admin approver add NAME")
	case added == 0:
		return errors.New("no passkey was added. If a code did not match the Passkeys page, do not use this broker until you know why")
	}
	list.RPID, list.Origin = offered.RPID, offered.Origin
	if err := client.SaveTrust(home, list); err != nil {
		return sudoHint(home, err, "add")
	}
	if macs > 0 {
		fmt.Printf("This Mac now also accepts Touch ID on %d other Mac(s).\n", len(list.Macs))
	}
	if phones > 0 {
		fmt.Printf("This Mac now also accepts Face ID on %d phone(s).\n", len(list.Phones))
	}
	fmt.Printf("Added %d. This Mac now accepts %d passkey(s) (%s). The local agent uses the list from its next unlock; nothing needs restarting.\n",
		added, len(list.Passkeys), client.TrustPath(home))
	return nil
}

// trustAddMacs asks about each other Mac whose Touch ID a passkey on this Mac's list allowed,
// and puts those the person vouches for on the list. The broker's word counts for nothing here:
// the passkey's signature is checked against the list, and the person compares the code with
// the one that Mac's app shows.
func trustAddMacs(home string, list, offered *wire.TrustList, in *bufio.Reader) int {
	self := ""
	if c, err := client.Open(home); err == nil {
		self = c.Cfg.Agent
	}
	added := 0
	for _, m := range offered.Macs {
		if m.Agent == self || !wire.ValidName(m.Agent) {
			continue
		}
		if _, err := wire.TouchIDKey(m.PublicKey); err != nil || wire.TouchIDBoxKey(m.BoxKey) != nil {
			continue
		}
		// The code is worked out here from the keys themselves.
		m.Code = wire.TouchIDCode(m.PublicKey, m.BoxKey)
		at := -1
		for i, have := range list.Macs {
			if have.Agent == m.Agent {
				at = i
			}
		}
		if at >= 0 && bytes.Equal(list.Macs[at].PublicKey, m.PublicKey) && bytes.Equal(list.Macs[at].BoxKey, m.BoxKey) &&
			client.CheckTouchIDAllowed(list, m.Agent, m.PublicKey, m.BoxKey, list.Macs[at].Proof) == nil {
			continue
		}
		if err := client.CheckTouchIDAllowed(list, m.Agent, m.PublicKey, m.BoxKey, m.Proof); err != nil {
			fmt.Printf("Skipped Touch ID on the Mac %s: no passkey on this Mac's list has allowed it (%v).\n", showName(m.Agent), err)
			continue
		}
		fmt.Printf("\nTouch ID on the Mac %s asks to approve unlocks of this Mac's keys. Its code:\n\n  %s\n\nOn that Mac, open the SecondKey app, Settings. Does it show the same code, all five groups?\n%s\nWith a yes, anyone with a finger enrolled on that Mac can approve an unlock of any key here. [y/N] ", showName(m.Agent), m.Code, olderShowsThree("that Mac"))
		line, _ := in.ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			fmt.Println("Not added.")
			continue
		}
		if at >= 0 {
			list.Macs[at] = m
		} else {
			list.Macs = append(list.Macs, m)
		}
		added++
	}
	return added
}

// olderShowsThree is said wherever a person compares a code with an app that may be from before
// codes had five groups. Three can be made to match by somebody with other keys, so they are
// never enough to say yes to.
func olderShowsThree(where string) string {
	return fmt.Sprintf("An older app shows only the first three groups, which is too few to go by: then answer no, update SecondKey on %s, and do this again.", where)
}

// trustAccept puts the offered passkey with this code on the list without asking: the caller
// has just had the person compare that code with the phone. The code is worked out here from
// the key itself, so it is the key the person vouched for and no other.
func trustAccept(home string, offered *wire.TrustList, code string) error {
	list, err := client.LoadTrust(home)
	if err != nil {
		return err
	}
	if list == nil {
		list = &wire.TrustList{}
	}
	if offered.RPID == "" || offered.Origin == "" {
		return errors.New("the broker did not say which approval page its passkeys sign for")
	}
	if len(list.Passkeys) > 0 && (list.RPID != offered.RPID || list.Origin != offered.Origin) {
		return fmt.Errorf("this Mac's list is for the approval page at %s, and this passkey signs for %s", showName(list.Origin), showName(offered.Origin))
	}
	for _, p := range offered.Passkeys {
		key, err := x509.ParsePKIXPublicKey(p.PublicKey)
		if pub, ok := key.(*ecdsa.PublicKey); err != nil || !ok || pub.Curve != elliptic.P256() || len(p.Credential) == 0 {
			continue
		}
		if p.Code = passkey.Fingerprint(&passkey.Credential{PublicKey: p.PublicKey}); p.Code != code {
			continue
		}
		for _, have := range list.Passkeys {
			switch {
			case bytes.Equal(have.Credential, p.Credential) && bytes.Equal(have.PublicKey, p.PublicKey):
				return nil
			case bytes.Equal(have.Credential, p.Credential):
				return fmt.Errorf("a passkey with the same id is already on the list with another key (%s)", have.Code)
			}
		}
		list.Passkeys = append(list.Passkeys, p)
		list.RPID, list.Origin = offered.RPID, offered.Origin
		return client.SaveTrust(home, list)
	}
	return fmt.Errorf("the broker lists no passkey with code %s", code)
}

// trustHosts shows which host keys the local agent goes by for each server. It tells a login to
// one server from a login to another by these, not by the addresses the broker gives.
func trustHosts(home string) error {
	pins, err := client.HostPins(home)
	if err != nil {
		return sudoHint(home, err, "hosts")
	}
	if len(pins) == 0 {
		fmt.Println("This Mac has not seen any server yet. It remembers a server's host keys the first time it connects, at an unlock or a check.")
		return nil
	}
	fmt.Println("This Mac recognises these servers by the host keys it first saw:")
	for _, p := range pins {
		fmt.Printf("  %-20s %s\n", p.Server, strings.Join(p.Fingerprints, "  "))
	}
	fmt.Println("On a server, `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` prints its own.")
	return nil
}

func trustHost(home, name string) error {
	if err := client.ForgetHostPin(home, name); err != nil {
		return sudoHint(home, err, "host "+name)
	}
	fmt.Printf("Forgot the host keys of %s. This Mac remembers the ones it shows at the next login to it.\nDo this only for a server you know was rebuilt or renamed: until now the Mac refused that server because its host key was not the one it knew.\n", showName(name))
	return nil
}

// trustNamed is the whole code of what a person names on the list by its code, or by the first
// three groups of it, as codes were before and as an older app shows them. Naming something to
// take away needs no more than that, as long as it names one thing. With nothing by that name
// the code comes back as it was.
func trustNamed(list *wire.TrustList, code string) (string, error) {
	if list == nil {
		return code, nil
	}
	var all []string
	for _, p := range list.Passkeys {
		all = append(all, p.Code)
	}
	for _, m := range list.Macs {
		all = append(all, m.Code)
	}
	for _, p := range list.Phones {
		all = append(all, p.Code)
	}
	var short []string
	for _, c := range all {
		switch {
		case plainCode(c) == plainCode(code):
			return c, nil
		case plainCode(passkey.ShortCode(c)) == plainCode(code) && !slices.Contains(short, c):
			short = append(short, c)
		}
	}
	switch len(short) {
	case 0:
		return code, nil
	case 1:
		return short[0], nil
	}
	return "", fmt.Errorf("%s is the start of more than one code on this Mac's list: %s. Type all five groups of the one to remove", code, strings.Join(short, ", "))
}

// plainCode is a code as it is compared with one a person typed.
func plainCode(s string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "-", ""))
}

func trustRemove(home, code string) error {
	list, err := client.LoadTrust(home)
	if err != nil {
		return sudoHint(home, err, "remove "+code)
	}
	if code, err = trustNamed(list, code); err != nil {
		return err
	}
	plain := plainCode
	var keep []wire.TrustedPasskey
	removed := ""
	if list != nil {
		for _, p := range list.Passkeys {
			if plain(p.Code) == plain(code) {
				removed = p.Approver
				continue
			}
			keep = append(keep, p)
		}
	}
	if removed == "" && list != nil {
		// Another Mac's Touch ID, by its code.
		var macs []wire.TrustedMac
		gone := ""
		for _, m := range list.Macs {
			if plain(m.Code) == plain(code) {
				gone = m.Agent
				continue
			}
			macs = append(macs, m)
		}
		if gone != "" {
			list.Macs = macs
			if err := client.SaveTrust(home, list); err != nil {
				return sudoHint(home, err, "remove "+code)
			}
			fmt.Printf("Removed Touch ID on the Mac %s. This Mac no longer unlocks on its approvals. To take it away at the broker too, remove it on the Passkeys page.\n", showName(gone))
			return nil
		}
	}
	if removed == "" && list != nil {
		// A phone's Face ID, by its code.
		var phones []wire.TrustedPhone
		gone := ""
		for _, p := range list.Phones {
			if plain(p.Code) == plain(code) {
				gone = p.Name
				continue
			}
			phones = append(phones, p)
		}
		if gone != "" {
			list.Phones = phones
			if err := client.SaveTrust(home, list); err != nil {
				return sudoHint(home, err, "remove "+code)
			}
			fmt.Printf("Removed Face ID on the iPhone %s. This Mac no longer unlocks on its approvals. To take it away at the broker too: sudo secondkey admin phone remove %s\n", showName(gone), gone)
			return nil
		}
	}
	if removed == "" {
		return fmt.Errorf("no passkey and no other Mac with code %s is on this Mac's list. See them with: secondkey trust list", code)
	}
	list.Passkeys = keep
	if err := client.SaveTrust(home, list); err != nil {
		return sudoHint(home, err, "remove "+code)
	}
	fmt.Printf("Removed the passkey of %s. This Mac no longer unlocks on its approvals.\n", showName(removed))
	if len(keep) == 0 {
		fmt.Printf("The list is now empty, so the local agent unlocks nothing until you run: %s\n", client.TrustCommand(home))
	} else {
		fmt.Println("A key that is unlocked now stays unlocked until its time is up; to lock it now, run: secondkey lock NAME")
	}
	return nil
}
