package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

const activityUsage = `usage: secondkey activity [--key NAME] [--json]

Lists what this Mac asked for and how each request ended, newest first: the key, what it was
for, the program that asked, who approved it and with what, for how long, and the logins made
under it. --key shows one key's requests only.
This is this Mac's own history, as the approval service recorded it. It is shown, never acted
on. Requests of your other Macs are not in it: the Activity page of the approval site has them
all, and older ones than fit here.`

func cmdActivity(args []string) error {
	key, asJSON := "", false
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--json":
			asJSON = true
		case args[i] == "--key" && i+1 < len(args):
			i++
			key = args[i]
		case args[i] == "-h" || args[i] == "--help" || args[i] == "help":
			fmt.Println(activityUsage)
			return nil
		default:
			return errors.New(activityUsage)
		}
	}
	if key != "" && !wire.ValidName(key) {
		return fmt.Errorf("%q is not a key name. `secondkey key list` shows the keys", key)
	}
	rep, err := client.NewFront(client.Home()).Call(&client.AgentRequest{Op: "activity", Key: key}, false)
	if err := agentErr(rep, err); err != nil {
		return err
	}
	if rep.Activity == nil {
		return errors.New("the local agent is older than this command; upgrade it")
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep.Activity)
	}
	if len(rep.Activity.Stories) == 0 {
		if key != "" {
			fmt.Printf("No requests for %s yet.\n", key)
		} else {
			fmt.Println("No requests from this Mac yet.")
		}
		return nil
	}
	now := time.Now()
	for i := range rep.Activity.Stories {
		st := &rep.Activity.Stories[i]
		say("%s  %s\n    %s\n", time.Unix(st.Time, 0).Format("2006-01-02 15:04"), storyWhat(st), storyOutcome(st, now))
	}
	if rep.Activity.More {
		fmt.Println("\nOlder requests are not shown. The Activity page of the approval site has them all.")
	}
	return nil
}

// storyWhat is the first line of a story: the key and what it was asked for, or the certificate
// request, and the program that asked.
func storyWhat(st *wire.PhoneStory) string {
	var parts []string
	switch {
	case st.Key != "" && len(st.Hosts) == 0:
		// A request the settings refused may name no server that exists.
		parts = append(parts, st.Key)
	case st.Key != "":
		parts = append(parts, st.Key, storyFor(st))
	default:
		what := st.Mode
		if st.User != "" {
			what += " as " + st.User
		}
		parts = append(parts, strings.TrimSpace(what+" on "+hostWords(st.Hosts, nil, "server")))
	}
	switch {
	case st.Opened:
		parts = append(parts, "started on the approval site")
	case st.Scope == "any":
		parts = append(parts, "for any program")
	case st.Program != "":
		parts = append(parts, st.Program)
	}
	if st.Command != "" {
		parts = append(parts, "runs: "+strings.Join(strings.Fields(st.Command), " "))
	}
	return strings.Join(parts, " · ")
}

// storyFor says what a key's unlock was for: its servers and users, an AWS account, or the
// names it signs files as. Fewer servers than asked are named as the ones approved.
func storyFor(st *wire.PhoneStory) string {
	switch {
	case wire.SignOfText(st.User, st.Hosts):
		ns := wire.SignNamespaces(st.Hosts)
		if len(st.Limited) > 0 {
			ns = wire.SignNamespaces(st.Limited)
		}
		return "signing files as " + strings.Join(ns, ", ")
	case wire.CloudOfText(st.User, st.Hosts) != "":
		var accounts []string
		for _, h := range st.Hosts {
			accounts = append(accounts, wire.CloudAccount(h))
		}
		return wire.CloudWord(wire.CloudOfText(st.User, st.Hosts)) + " " + strings.Join(accounts, ", ")
	}
	out := hostWords(st.Hosts, st.Limited, "server")
	if u, err := wire.ParseKeyUsers(st.User); err == nil {
		out += " as " + u.Words()
	}
	return out
}

// hostWords names up to three servers, or counts them; with fewer approved than asked, the
// ones approved, of how many.
func hostWords(hosts, limited []string, noun string) string {
	names := func(list []string) string {
		if len(list) > 3 {
			return plural(len(list), noun, noun+"s")
		}
		return strings.Join(list, ", ")
	}
	switch {
	case len(hosts) == 0:
		return "no " + noun
	case len(limited) > 0:
		return names(limited) + " of " + plural(len(hosts), noun, noun+"s")
	}
	return names(hosts)
}

// approverWords says who approved and with what. A passkey is named by its person; Touch ID
// and Face ID by the device, as the audit log writes them.
func approverWords(st *wire.PhoneStory) string {
	switch a := st.Approver; {
	case a == "Touch ID":
		return "Touch ID on this Mac"
	case strings.HasPrefix(a, "Touch ID on ") || strings.HasPrefix(a, "Face ID on "):
		return a
	case st.Passkey:
		return a + " with a passkey"
	default:
		return a
	}
}

// storyOutcome is the second line: how the request was decided, for how long, how it ended and
// what was done under it.
func storyOutcome(st *wire.PhoneStory, now time.Time) string {
	var parts []string
	lasted := func() string {
		if st.Granted > 0 {
			return " for " + shortDuration(time.Duration(st.Granted)*time.Second)
		}
		return ""
	}
	by := func(word string) string {
		if st.Approver == "" {
			return word
		}
		return word + " by " + approverWords(st)
	}
	switch st.Status {
	case "pending":
		parts = append(parts, "Waiting for approval")
	case "denied":
		parts = append(parts, by("Denied"))
	case "expired":
		parts = append(parts, "Not answered in time")
	case "cancelled":
		parts = append(parts, "Withdrawn before it was answered")
	case "refused":
		parts = append(parts, strings.TrimSuffix("Refused: "+st.Why, ": "))
	case "live":
		end := ""
		if st.Ends > 0 {
			end = ", until " + time.Unix(st.Ends, 0).Format("15:04")
			if time.Unix(st.Ends, 0).Sub(now) > 20*time.Hour {
				end = ", until " + time.Unix(st.Ends, 0).Format("2006-01-02 15:04")
			}
		}
		parts = append(parts, by("Approved")+lasted()+end)
	case "ended":
		parts = append(parts, by("Approved")+lasted(), "ended on time")
	case "released":
		parts = append(parts, by("Approved")+lasted(), "locked at this Mac")
	case "revoked":
		parts = append(parts, by("Approved")+lasted(), lockedEarly(st))
	}
	if st.Refused != "" {
		parts = append(parts, "not unlocked: "+refusedWords(st.Refused))
	}
	switch n := st.Signatures; {
	case n == 0:
	case wire.SignOfText(st.User, st.Hosts):
		parts = append(parts, plural(n, "file signed", "files signed"))
	case wire.CloudOfText(st.User, st.Hosts) != "":
		parts = append(parts, "credentials handed out "+plural(n, "time", "times"))
	default:
		parts = append(parts, plural(n, "login", "logins"))
	}
	if st.Certificates > 0 {
		parts = append(parts, plural(st.Certificates, "certificate", "certificates"))
	}
	if st.Reason != "" {
		parts = append(parts, "reason given: "+st.Reason)
	}
	return strings.Join(parts, " · ")
}

// lockedEarly says who ended an unlock before its time. The log names a person, or says in a
// sentence of the signer's what happened; where this Mac would not unlock, the reason follows
// and says it better.
func lockedEarly(st *wire.PhoneStory) string {
	switch by := st.EndedBy; {
	case by == "" || st.Refused != "":
		return "locked early"
	case by == "agent":
		return "locked at this Mac"
	case !strings.Contains(by, " "):
		return "locked early by " + by
	default:
		return "locked early: " + strings.ReplaceAll(by, "the broker", "the approval service")
	}
}

// refusedWords turns the code for why this Mac did not unlock into words. Fixed words: the
// code is one of a few, and nothing else that was sent is printed for it.
func refusedWords(code string) string {
	switch code {
	case wire.RefusedNoList:
		return "this Mac has no list of approvers yet (sudo secondkey trust add)"
	case wire.RefusedNoProof:
		return "no signature came with the approval"
	case wire.RefusedUnknown:
		return "the approval was signed by a passkey this Mac does not accept"
	case wire.RefusedSignature:
		return "the signature on the approval did not check"
	case wire.RefusedOther:
		return "the signature was for a different request, key or Mac"
	case wire.RefusedMore:
		return "the approval was for longer, or for more servers, than was asked for"
	case wire.RefusedStale:
		return "the unlock was started too long before, or this Mac's clock is wrong"
	case wire.RefusedRecipient:
		return "the password was locked to an older one-time key"
	case wire.RefusedMemory:
		return "this Mac could not keep the password out of its swap file"
	case wire.RefusedPassword:
		return "the two halves did not make the key's password"
	}
	return "for a reason this version does not know"
}
