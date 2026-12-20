// Command testphone is a software iPhone for the end-to-end test. It talks to the front end as
// the SecondKey iPhone app does: sealed frames to /v1/phone, signed by keys of its own, or with
// --relay the same frames to the Mac's mailbox at the relay.
//
// It is a test tool. Its keys are in a file and need no face; never pair it with a real broker.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/phone/softphone"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

func main() {
	file := flag.String("phone", "testphone.json", "where the software phone is kept")
	dur := flag.Duration("for", 0, "approve: a shorter time than was asked")
	hosts := flag.String("hosts", "", "approve: on these of the servers asked only, by commas")
	at := flag.String("url", "", "reach the broker at this address in place of the pairing code's")
	relayed := flag.Bool("relay", false, "reach the Mac only through the relay, as a phone that cannot reach the Mac's own address does")
	ofKey := flag.String("key", "", "activity: of this key only")
	onAgent := flag.String("agent", "", "lock: the key on this Mac, without reading the keys first")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: testphone [flags] pair LINK | status | list | keys [KEY] | activity | lock KEY | approve ID | deny ID | forge ID | push ADDRESS | push off | remove")
		flag.PrintDefaults()
	}
	flag.Parse()
	args := flag.Args()
	if len(args) == 0 {
		flag.Usage()
		os.Exit(2)
	}
	arg := func() string {
		if len(args) != 2 {
			flag.Usage()
			os.Exit(2)
		}
		return args[1]
	}
	if args[0] == "pair" {
		pair, err := softphone.ParseLink(arg())
		check(err)
		p, err := softphone.New(pair)
		check(err)
		if *at != "" {
			p.URL = *at
		}
		if *relayed {
			p.Send = softphone.Relayed(p.Relay, p.Mailbox)
		}
		st, err := p.Enrol(pair.Token)
		check(err)
		check(p.Save(*file))
		fmt.Println(st.FullCode)
		return
	}
	p, err := softphone.Load(*file)
	check(err)
	paired := p.URL
	if *at != "" {
		p.URL = *at
	}
	if *relayed {
		p.Send = softphone.Relayed(p.Relay, p.Mailbox)
	}
	// find is the waiting request with this id, as the app would show it.
	find := func(id string) *wire.PhoneWaiting {
		list, err := p.List("", 0)
		check(err)
		for i := range list.Requests {
			if list.Requests[i].Request.ID == id {
				return &list.Requests[i]
			}
		}
		check(fmt.Errorf("no request %s waits for this phone", id))
		return nil
	}
	switch args[0] {
	case "status":
		st, err := p.Status()
		check(err)
		state := "waits for a passkey"
		if st.Allowed {
			state = "allowed"
		}
		// The app keeps what the signer says of the way through the relay; so does this. The
		// address it was paired at stays, whatever this run was told to use.
		used := p.URL
		p.URL = paired
		check(p.Save(*file))
		p.URL = used
		way := "no relay"
		if p.Relay != "" {
			way = "relay " + p.Relay + " mailbox " + p.Mailbox
		}
		fmt.Println(st.Name, st.FullCode, state, way)
	case "list":
		list, err := p.List("", 0)
		check(err)
		for _, w := range list.Requests {
			r := w.Request
			state := "ready"
			if !w.Ready {
				state = "not ready: " + w.Why
			}
			fmt.Printf("%s key %s on %s as %s for %s, asked by %s: %s (%s)\n", r.ID, r.Key, strings.Join(r.Hosts, ","), r.User,
				time.Duration(r.Seconds)*time.Second, r.Agent, r.Reason, state)
		}
		switch n := list.KeysWaiting; {
		case n == 1:
			fmt.Println("1 key waits to be confirmed")
		case n > 1:
			fmt.Printf("%d keys wait to be confirmed\n", n)
		}
		switch n := list.SiteRequests; {
		case n == 1:
			fmt.Println("1 request waits for the approval site")
		case n > 1:
			fmt.Printf("%d requests wait for the approval site\n", n)
		}
		switch n := list.Findings; {
		case n == 1:
			fmt.Println("1 login without an unlock")
		case n > 1:
			fmt.Printf("%d logins without an unlock\n", n)
		}
	case "keys":
		// One line a key, as the app would show it. Times are the phone's own clock.
		keys, err := p.Keys("", 0)
		check(err)
		for _, k := range keys.Keys {
			if len(args) > 1 && k.Name != args[1] {
				continue
			}
			line := fmt.Sprintf("%s on %s: %s, %s on %s as %s", k.Name, k.Agent, k.Status, map[bool]string{true: "this phone can approve it", false: "this phone cannot approve it"}[k.CanApprove],
				strings.Join(k.Hosts, ","), strings.Join(k.Users, ","))
			switch {
			case k.Unlocked:
				line += fmt.Sprintf("; unlocked by %s until %s for %s", k.By, time.Unix(k.Ends, 0).Format(time.TimeOnly), strings.Join(k.Programs, ", "))
				if len(k.Limited) > 0 {
					line += ", only " + strings.Join(k.Limited, ",")
				}
			case k.Opened:
				line += "; unlocked on the approval site, the Mac has not taken it up yet"
			default:
				line += "; locked"
			}
			fmt.Println(line)
		}
	case "activity":
		act, err := p.Activity(*ofKey, "")
		check(err)
		for _, st := range act.Stories {
			fmt.Printf("%s %s key %s on %s by %s: %s", time.Unix(st.Time, 0).Format(time.TimeOnly), st.ID, st.Key, strings.Join(st.Hosts, ","), st.Agent, st.Status)
			if st.Approver != "" {
				fmt.Printf(", decided by %s", st.Approver)
			}
			fmt.Printf(" (%s)\n", st.Reason)
		}
		if act.More {
			fmt.Println("older stories are on the approval site")
		}
	case "lock":
		// As the app does from a key's row: the Mac it is on, from the keys as told, and a tap.
		name := arg()
		var keys wire.PhoneKeys
		if *onAgent == "" {
			keys, err = p.Keys("", 0)
			check(err)
		}
		agent := *onAgent
		for _, k := range keys.Keys {
			if k.Name == name {
				agent = k.Agent
			}
		}
		if agent == "" {
			check(fmt.Errorf("this phone is told of no key %s", name))
		}
		n, err := p.Lock(agent, name)
		check(err)
		fmt.Printf("locked %s on %s: %d unlocks ended\n", name, agent, n)
	case "approve":
		w := find(arg())
		var only []string
		if *hosts != "" {
			only = strings.Split(*hosts, ",")
		}
		check(p.ApproveFor(&w.Request, int64(*dur/time.Second), only))
	case "deny":
		w := find(arg())
		check(p.Deny(&w.Request))
	case "forge":
		// What the app must never do, and what the signer must not take: Face ID's signature
		// for a denial, sent as an approval.
		w := find(arg())
		ch, err := p.Challenge(&w.Request, 0, true)
		check(err)
		d, err := p.Decision(&w.Request, ch)
		check(err)
		check(p.Call("approve", d, nil))
	case "push":
		// The address Apple would have given the app. "off": the person turned notifications off.
		if a := arg(); a == "off" {
			check(p.Push("", ""))
		} else {
			check(p.Push(a, wire.PushSandbox))
		}
	case "remove":
		check(p.Remove())
	default:
		flag.Usage()
		os.Exit(2)
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "testphone:", err)
		os.Exit(1)
	}
}
