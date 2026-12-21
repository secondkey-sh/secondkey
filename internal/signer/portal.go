package signer

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/policy"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// What the pages show beyond requests and grants: each key's state, the hosts, the approver's
// passkeys. Reading needs a view session. Changing anything needs a passkey signature over a
// challenge that names the change, as everywhere else.

// HostCheck is the agent machine's last answer about one host, key and user.
type HostCheck struct {
	State   string    `json:"state"`
	Checked time.Time `json:"checked"`
}

// LoginMark is the last login the agent machine reported for a host.
type LoginMark struct {
	Time time.Time `json:"time"`
	Key  string    `json:"key"`
	User string    `json:"user,omitempty"`
}

const (
	onlineWithin  = 20 * time.Second // the local agent asks every five seconds
	maxAddedHosts = 2000
)

func checkKey(key, host, user string) string { return key + "\x00" + host + "\x00" + user }

// programLocked names, for the pages, the programs on the Mac a key grant is for.
func (c *Core) programLocked(g *Grant) string {
	if r := c.st.Requests[g.ID]; r != nil && r.Program != "" {
		return r.Program
	}
	return "any program"
}

// homeLocked is the first page: what waits, each key's state, and other live access.
func (c *Core) homeLocked(s *session) wire.UIHome {
	now := c.now()
	out := wire.UIHome{Approver: s.Approver, Findings: c.findingsLocked(), Pending: c.pendingLocked(), Keys: []wire.UIKey{}, Grants: []wire.GrantView{}, Rules: []wire.UIRule{}}
	var state []string
	for _, f := range out.Findings {
		state = append(state, "f"+f.ID)
	}
	for _, p := range out.Pending {
		state = append(state, "p"+p.ID)
	}
	for i := range c.pol.Keys {
		pk := &c.pol.Keys[i]
		k := wire.UIKey{KeyView: c.keyViewLocked(pk), OpenTTL: pk.OpenLongest().String()}
		k.Code = wire.KeyCode(k.Fingerprint)
		if ek := c.st.Keys[pk.Name]; ek != nil && ek.Agent == pk.Agent {
			k.Sealed, k.Split = len(ek.Secret) == 0, ek.Split
			// Handing over needs the half split off first: the page must never hold a whole
			// password for a key that never had one outside the signer.
			k.CanSeal = !k.Sealed && ek.Split
			k.LonePasskey = len(c.st.Approvers[s.Approver]) < 2
			// A passkey with no copy can ask for one. So can one with only a copy of the first
			// version, in case its approval did not also give its key for this SSH key (a
			// browser that answers only one of the two inputs asked for): the key is split at
			// the next unlock either way.
			if p := c.passkeyByCodeLocked(s.Approver, s.Passkey); p != nil && k.Sealed {
				has, copied := len(p.BoxKeys[pk.Name]) > 0, len(ek.Wrapped[s.Passkey]) > 0
				k.Hold = !has && (!copied || !ek.Split)
				k.HoldSoon = has && !copied
			}
		}
		if seen, ok := c.seen[pk.Agent]; ok {
			k.Seen, k.Online = seen, now.Sub(seen) < onlineWithin
		}
		if ek := c.st.Keys[pk.Name]; ek != nil && ek.Agent == pk.Agent {
			k.LastUnlocked = ek.LastUnlocked
		}
		// One unlock is one thing to the approver, whether they opened it or the agent asked:
		// the grant that released the password, and above it the opened grant, if any.
		for _, g := range c.st.Grants {
			if g.Mode != policy.ModeKey || g.Key != pk.Name {
				continue
			}
			// A key unlocked before the signer wrote the time down: the grants it still has say.
			if !g.Open && len(g.Sealed) > 0 && g.Start.After(k.LastUnlocked) {
				k.LastUnlocked = g.Start
			}
			if !c.liveLocked(g) {
				continue
			}
			if !k.Unlocked && len(g.Hosts) < len(pk.HostNames) {
				k.Limited = g.Hosts
			}
			switch {
			case !g.Open:
				// A key may be unlocked for several programs at once. The card names them all,
				// and tells of the one that lasts longest; locking it locks every one.
				k.Programs = append(k.Programs, c.programLocked(g))
				if k.Unlocked && !g.End.After(k.Ends) {
					continue
				}
				k.Limited = nil
				if len(g.Hosts) < len(pk.HostNames) {
					k.Limited = g.Hosts
				}
				k.Unlocked, k.Waiting = true, false
				k.Grant, k.Ends, k.Since, k.By, k.Logins = g.ID, g.End, g.Start, g.Approver, g.Logins
				if p := c.st.Grants[g.Parent]; p != nil {
					k.Grant, k.ByYou, k.Note = p.ID, true, p.Note
				}
			case !k.Unlocked:
				k.Waiting, k.ByYou = true, true
				k.Grant, k.Ends, k.Since, k.By, k.Note = g.ID, g.End, g.Start, g.Approver, g.Note
			}
		}
		slices.Sort(k.Programs)
		out.Keys = append(out.Keys, k)
		state = append(state, fmt.Sprintf("k%s/%s/%s/%t/%t/%s/%t/%d/%t/%t/%t/%t/%t/%t", k.Name, k.Status, k.Code, k.Unlocked, k.Waiting, k.Grant, k.Online, k.Logins, k.Sealed, k.CanSeal, k.Split, k.Hold, k.HoldSoon, k.LonePasskey))
	}
	for _, g := range c.liveGrantsLocked() {
		if g.Mode != policy.ModeKey {
			out.Grants = append(out.Grants, g)
			state = append(state, "g"+g.ID)
		}
	}
	for _, r := range c.pol.Rules {
		if slices.Contains(r.Modes, policy.ModeSession) {
			out.Rules = append(out.Rules, wire.UIRule{Agent: r.Agent, User: r.User, Hosts: r.HostNames, Scope: r.Hosts, MaxTTL: r.MaxTTL.String()})
		}
	}
	out.State = strings.Join(state, " ")
	return out
}

func (c *Core) hostsLocked(s *session) wire.UIHosts {
	out := wire.UIHosts{Approver: s.Approver, Hosts: []wire.UIHost{}, Keys: c.keyViewsLocked(""), Pending: len(c.pendingLocked())}
	// A check that was asked for and not answered within a minute is taken as not coming.
	out.Checking = c.checkWanted > c.checkDone && c.now().Unix()-c.checkWanted < 60
	var state []string
	for _, h := range c.pol.Hosts {
		row := wire.UIHost{Name: h.Name, Address: h.Address, Port: h.Port, Keys: []string{}, Checks: []wire.UIHostCheck{}, Added: c.base.Host(h.Name) == nil}
		for i := range c.pol.Keys {
			pk := &c.pol.Keys[i]
			if !slices.Contains(pk.HostNames, h.Name) {
				continue
			}
			row.Keys = append(row.Keys, pk.Name)
			for _, u := range pk.UsersOn(h.Name) {
				row.As = append(row.As, wire.UIHostAs{Key: pk.Name, User: u})
				if hc := c.st.HostChecks[checkKey(pk.Name, h.Name, u)]; hc != nil {
					row.Checks = append(row.Checks, wire.UIHostCheck{Key: pk.Name, User: u, State: hc.State, Checked: hc.Checked})
					state = append(state, fmt.Sprintf("%s/%s/%s/%d", pk.Name, h.Name, hc.State, hc.Checked.Unix()))
				}
			}
		}
		if m := c.st.LastLogin[h.Name]; m != nil {
			row.LastLogin, row.LastUser = m.Time, m.User
			state = append(state, fmt.Sprintf("l%s/%d", h.Name, m.Time.Unix()))
		}
		if m := c.st.OtherLogins[h.Name]; m != nil {
			row.OtherLogins, row.LastOther = m.Count, m.Last
		}
		if at := c.st.LogRead[h.Name]; at != 0 {
			row.LogRead, row.LogUnreadable = time.Unix(max(at, -at), 0), at < 0
			state = append(state, fmt.Sprintf("r%s/%d", h.Name, at))
		}
		out.Hosts = append(out.Hosts, row)
	}
	sort.Slice(out.Hosts, func(i, j int) bool { return out.Hosts[i].Name < out.Hosts[j].Name })
	out.State = fmt.Sprintf("%d %t %s", len(out.Hosts), out.Checking, strings.Join(state, " "))
	return out
}

func (c *Core) passkeysLocked(s *session) wire.UIPasskeys {
	out := wire.UIPasskeys{Approver: s.Approver, Passkeys: []wire.UIPasskey{}, Pending: len(c.pendingLocked())}
	for _, k := range c.st.Approvers[s.Approver] {
		code := passkey.Fingerprint(&k.Credential)
		p := wire.UIPasskey{Code: code, Name: k.Name, Added: k.Added, Used: k.Used, Current: code == s.Passkey}
		for i := range c.pol.Keys {
			if ek := c.st.Keys[c.pol.Keys[i].Name]; ek != nil && len(ek.Wrapped[code]) > 0 {
				p.Holds = append(p.Holds, ek.Name)
			}
		}
		p.Phones, p.Macs = c.allowedByLocked([]*Passkey{k})
		out.Passkeys = append(out.Passkeys, p)
	}
	c.trustLocked(&out)
	out.TouchID = c.touchIDLocked()
	out.Phones = c.phonesLocked()
	c.pushViewLocked(s, &out)
	return out
}

// pageStateLocked is a short text that changes when a page would look different, so the page
// can reload itself without the approver touching it.
func (c *Core) pageStateLocked(s *session, page string) string {
	switch page {
	case "hosts":
		return c.hostsLocked(s).State
	case "home", "":
		return c.homeLocked(s).State
	}
	return ""
}

// parseHosts reads hosts as the approver typed or pasted them: one per line, as "name address",
// "name address:port", "name=address:port", or a bare address that then is its own name.
func parseHosts(text string) ([]policy.Host, error) {
	var out []policy.Host
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == '=' || r == ',' || r == '\r' })
		if len(f) == 0 {
			continue
		}
		if len(f) > 3 {
			return nil, fmt.Errorf("cannot read %q: write a name and an address", strings.TrimSpace(line))
		}
		h := policy.Host{Name: f[0], Address: f[len(f)-1], Port: 22}
		if len(f) == 3 {
			h.Address = f[1]
			p, err := strconv.Atoi(f[2])
			if err != nil {
				return nil, fmt.Errorf("%s: bad port %q", h.Name, f[2])
			}
			h.Port = p
		} else if i := strings.LastIndexByte(h.Address, ':'); i > 0 && strings.Count(h.Address, ":") == 1 {
			p, err := strconv.Atoi(h.Address[i+1:])
			if err != nil {
				return nil, fmt.Errorf("%s: bad port in %q", h.Name, h.Address)
			}
			h.Address, h.Port = h.Address[:i], p
		}
		if len(f) == 1 {
			h.Name = h.Address
		}
		if err := policy.ValidHost(h); err != nil {
			return nil, err
		}
		if seen[h.Name] {
			return nil, fmt.Errorf("%s is listed twice", h.Name)
		}
		seen[h.Name] = true
		out = append(out, h)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no hosts given")
	}
	if len(out) > 500 {
		return nil, fmt.Errorf("at most 500 hosts at a time")
	}
	return out, nil
}

func hostLines(hosts []policy.Host) string {
	var b strings.Builder
	for _, h := range hosts {
		fmt.Fprintf(&b, "%s %s %d\n", h.Name, h.Address, h.Port)
	}
	return b.String()
}

func (c *Core) passkeyByCodeLocked(approver, code string) *Passkey {
	for _, k := range c.st.Approvers[approver] {
		if passkey.Fingerprint(&k.Credential) == code {
			return k
		}
	}
	return nil
}

// portalBeginLocked validates one of the page actions and writes its intent into the challenge.
// It returns 0 to go on, or a status and body to refuse.
func (c *Core) portalBeginLocked(s *session, in *wire.UIRequest, ch *challenge) (int, any) {
	switch in.Action {
	case "add_hosts":
		if c.pol.Key(in.Key) == nil {
			return 400, errBody("unknown key")
		}
		hosts, err := parseHosts(in.Text)
		if err != nil {
			return 400, errBody("%v", err)
		}
		total := len(hosts)
		for _, list := range c.st.Extra {
			total += len(list)
		}
		if total > maxAddedHosts {
			return 400, errBody("too many hosts added on the pages (at most %d); put them in the policy file", maxAddedHosts)
		}
		for _, h := range hosts {
			// A name already in use must mean the same machine, or two keys would disagree.
			if old := c.pol.Host(h.Name); old != nil && (old.Address != h.Address || old.Port != h.Port) {
				return 409, errBody("%s already exists as %s port %d", h.Name, old.Address, old.Port)
			}
		}
		ch.key, ch.add = in.Key, hosts
		ch.intent = "secondkey-intent-v1\nadd-hosts\n" + in.Key + "\n" + hostLines(hosts)
	case "remove_key":
		// Only a key that was never made: nothing of it is in a chip or on a server, so taking
		// it out of the settings loses nothing. A key that exists is removed at the Mac, which
		// alone can delete it from the chip and take its line off the servers.
		if c.pol.Key(in.ID) == nil {
			return 409, errBody("there is no key %q", in.ID)
		}
		if c.st.Keys[in.ID] != nil {
			return 409, errBody("key %s exists on the Mac, so it is removed there: sudo /Library/SecondKey/setup.sh remove-key %s", in.ID, in.ID)
		}
		ch.key = in.ID
		ch.intent = "secondkey-intent-v1\nremove-key\n" + in.ID
	case "remove_host":
		if !slices.ContainsFunc(c.st.Extra[in.Key], func(h policy.Host) bool { return h.Name == in.ID }) {
			return 409, errBody("%s was not added to %s on the pages; a host from the policy file is removed there", in.ID, in.Key)
		}
		ch.key = in.Key
		ch.intent = "secondkey-intent-v1\nremove-host\n" + in.Key + "\n" + in.ID
	case "seal_key":
		// Hand the broker's half over to the passkeys: from then on the signer holds only
		// copies it cannot open. One way. The passkey that signs derives its key for this SSH
		// key in the same ceremony.
		ek := c.st.Keys[in.ID]
		switch {
		case ek == nil || c.pol.Key(in.ID) == nil:
			return 409, errBody("no such key")
		case len(ek.Secret) == 0:
			return 409, errBody("the password of this key is already kept only with passkeys")
		case !ek.Split:
			return 409, errBody("unlock this key once first: the Mac then splits its password, and only the broker's half is handed over")
		}
		ch.boxFor = in.ID
		ch.intent = "secondkey-intent-v1\nseal-key\n" + in.ID
	case "hold_key":
		// A passkey with no copy of a key's half yet asks for one. It derives its key for this
		// SSH key now; the local agent locks the half to it at the key's next unlock.
		ek := c.st.Keys[in.ID]
		if ek == nil || c.pol.Key(in.ID) == nil || len(ek.Secret) > 0 {
			return 409, errBody("this key's password is not kept with passkeys")
		}
		ch.boxFor = in.ID
		ch.intent = "secondkey-intent-v1\nhold-key\n" + in.ID
	case "dismiss_finding":
		if !slices.ContainsFunc(c.st.Findings, func(f *Found) bool { return f.ID == in.ID && f.Dismissed == "" }) {
			return 409, errBody("that is no longer listed; reload the page")
		}
		ch.intent = "secondkey-intent-v1\ndismiss-finding\n" + in.ID
	case "add_passkey":
		// A signature alone is not enough: one tap redirected by a bad page could add a passkey
		// that is not yours. It also takes a one-time code that only the console gives.
		h, err := c.checkCodeLocked(s.Approver, in.Code)
		if err != nil {
			return 403, errBody("%v", err)
		}
		ch.codeHash = h
		ch.intent = "secondkey-intent-v1\nadd-passkey\n" + s.Approver + "\nwith-console-code"
	case "rename_passkey":
		name := strings.TrimSpace(in.Name)
		if c.passkeyByCodeLocked(s.Approver, in.ID) == nil {
			return 409, errBody("no such passkey")
		}
		if len(name) > 40 || strings.ContainsAny(name, "\n\r\x00") {
			return 400, errBody("a name may be one line of at most 40 characters")
		}
		ch.name = name
		ch.intent = "secondkey-intent-v1\nrename-passkey\n" + in.ID + "\n" + name
	case "remove_passkey":
		if c.passkeyByCodeLocked(s.Approver, in.ID) == nil {
			return 409, errBody("no such passkey")
		}
		if len(c.st.Approvers[s.Approver]) < 2 {
			return 409, errBody("this is your only passkey; add another before removing it")
		}
		// A password kept only with passkeys is lost when the last passkey holding it goes.
		for _, ek := range c.st.Keys {
			if len(ek.Secret) == 0 && len(ek.Wrapped) == 1 && len(ek.Wrapped[in.ID]) > 0 {
				return 409, errBody("this is the only passkey that holds the password of key %q. Approve an unlock of that key with it once, so your other passkeys get a copy, or replace the key", ek.Name)
			}
		}
		ch.intent = "secondkey-intent-v1\nremove-passkey\n" + in.ID
	}
	return 0, nil
}

func (c *Core) portalFinishLocked(s *session, ch *challenge, who string, evidence map[string]any, canHold bool) (int, any) {
	done := func() (int, any) {
		c.broadcastLocked()
		if err := c.saveLocked(); err != nil {
			return 500, errBody("%v", err)
		}
		return 200, struct{}{}
	}
	switch ch.action {
	case "seal_key":
		ek := c.st.Keys[ch.id]
		if ek == nil || len(ek.Secret) == 0 || !ek.Split {
			return 409, errBody("the key changed; reload the page")
		}
		if !canHold {
			return 409, errBody("this passkey cannot hold a password: it did not derive a key. A passkey made before SecondKey asked for that cannot be given it; add a new one")
		}
		wrapped, err := c.wrapForPasskeysLocked(ek.Name, ek.Secret)
		if err != nil || len(wrapped) == 0 {
			return 409, errBody("no passkey can hold the password")
		}
		codes := make([]string, 0, len(wrapped))
		for code := range wrapped {
			codes = append(codes, code)
		}
		sort.Strings(codes)
		// The phones a passkey allowed get their copy in the same step, while the half is here.
		phoneCopies, phoneKeys, phones, err := c.handPhonesLocked(ek.Agent, ek.Name, ek.Secret)
		if err != nil {
			return 500, errBody("%v", err)
		}
		handed := map[string]any{"key": ek.Name, "passkeys": codes, "approver": who, "passkey": evidence}
		if len(phones) > 0 {
			handed["phones"] = phones
		}
		if err := c.log.Append("key_password_handed_to_passkeys", handed); err != nil {
			return 500, errBody("%v", err)
		}
		clear(ek.Secret)
		ek.Secret, ek.Wrapped = nil, wrapped
		ek.PhoneCopies, ek.PhoneKeys = phoneCopies, phoneKeys
		return done()
	case "hold_key":
		if !canHold {
			return 409, errBody("this passkey cannot hold a password: it did not derive a key. A passkey made before SecondKey asked for that cannot be given it; add a new one")
		}
		code, _ := evidence["fingerprint"].(string)
		if err := c.log.Append("passkey_asked_to_hold_key", map[string]any{"key": ch.id, "approver": who, "fingerprint": code, "passkey": evidence}); err != nil {
			return 500, errBody("%v", err)
		}
		return done()
	case "dismiss_finding":
		for _, f := range c.st.Findings {
			if f.ID == ch.id && f.Dismissed == "" {
				if err := c.log.Append("finding_dismissed", map[string]any{"finding": f.ID, "approver": who, "passkey": evidence}); err != nil {
					return 500, errBody("%v", err)
				}
				f.Dismissed = who
				return done()
			}
		}
		return 409, errBody("that is no longer listed; reload the page")
	case "add_hosts":
		if c.pol.Key(ch.key) == nil {
			return 409, errBody("the key is no longer in the policy")
		}
		names := make([]string, len(ch.add))
		for i, h := range ch.add {
			names[i] = h.Name
		}
		if err := c.log.Append("hosts_added", map[string]any{"key": ch.key, "hosts": names, "approver": who, "passkey": evidence}); err != nil {
			return 500, errBody("%v", err)
		}
		list := c.st.Extra[ch.key]
		for _, h := range ch.add {
			list = slices.DeleteFunc(list, func(o policy.Host) bool { return o.Name == h.Name })
			list = append(list, h)
		}
		c.st.Extra[ch.key] = list
		c.pol = c.base.WithExtra(c.st.Extra)
		return done()
	case "remove_key":
		if c.pol.Key(ch.key) == nil || c.st.Keys[ch.key] != nil {
			return 409, errBody("this key can no longer be removed here; reload the page")
		}
		if err := c.log.Append("key_removed", map[string]any{"key": ch.key, "approver": who, "never_made": true, "passkey": evidence}); err != nil {
			return 500, errBody("%v", err)
		}
		// The settings file is the signer's own. The edit keeps every other line and comment,
		// and is checked before it replaces the file.
		gone, err := policy.RemoveKey(c.polPath, ch.key)
		if err != nil {
			return 500, errBody("%v", err)
		}
		pol, _, err := policy.Load(c.polPath)
		if err != nil {
			return 500, errBody("%v", err)
		}
		delete(c.st.Extra, ch.key)
		c.base = pol
		c.pol = pol.WithExtra(c.st.Extra)
		if len(gone) > 0 {
			_ = c.log.Append("policy_reloaded", map[string]any{"hosts_removed": gone})
		}
		return done()
	case "remove_host":
		if err := c.log.Append("host_removed", map[string]any{"key": ch.key, "host": ch.id, "approver": who, "passkey": evidence}); err != nil {
			return 500, errBody("%v", err)
		}
		c.st.Extra[ch.key] = slices.DeleteFunc(c.st.Extra[ch.key], func(h policy.Host) bool { return h.Name == ch.id })
		for _, pk := range c.pol.Keys {
			for _, u := range pk.UsersOn(ch.id) {
				delete(c.st.HostChecks, checkKey(pk.Name, ch.id, u))
			}
		}
		c.pol = c.base.WithExtra(c.st.Extra)
		return done()
	case "add_passkey":
		// A one-time link, as the console makes, but already authorised by this signature and
		// the console's code, which is used up here.
		if !c.takeCodeLocked(who, ch.codeHash) {
			return 403, errBody("the code from the Mac has expired or was used; run the command again")
		}
		token := randomToken()
		uid := make([]byte, 16)
		rand.Read(uid)
		by, _ := evidence["fingerprint"].(string)
		if err := c.log.Append("passkey_add_authorised", map[string]any{"approver": who, "passkey": evidence}); err != nil {
			return 500, errBody("%v", err)
		}
		c.enrols[who] = &enrolment{name: who, tokenHash: hashToken(token), userID: uid, expires: c.now().Add(10 * time.Minute), trusted: true, by: by}
		return 200, map[string]string{"enrol_token": token}
	case "rename_passkey":
		k := c.passkeyByCodeLocked(who, ch.id)
		if k == nil {
			return 409, errBody("no such passkey")
		}
		if err := c.log.Append("passkey_renamed", map[string]any{"approver": who, "fingerprint": ch.id, "name": ch.name, "passkey": evidence}); err != nil {
			return 500, errBody("%v", err)
		}
		k.Name = ch.name
		return done()
	case "remove_passkey":
		list := c.st.Approvers[who]
		gone := c.passkeyByCodeLocked(who, ch.id)
		if gone == nil || len(list) < 2 {
			return 409, errBody("this passkey cannot be removed now; reload the page")
		}
		phones, macs := c.allowedByLocked([]*Passkey{gone})
		if err := c.log.Append("passkey_removed", map[string]any{"approver": who, "fingerprint": ch.id, "phones": phones, "macs": macs, "passkey": evidence}); err != nil {
			return 500, errBody("%v", err)
		}
		c.disallowLocked(phones, macs)
		if e := c.enrols[who]; e != nil && e.by == ch.id {
			delete(c.enrols, who)
		}
		c.st.Approvers[who] = slices.DeleteFunc(list, func(k *Passkey) bool { return passkey.Fingerprint(&k.Credential) == ch.id })
		for _, ek := range c.st.Keys {
			delete(ek.Wrapped, ch.id)
		}
		// Whoever was signed in with it is signed out.
		for h, sess := range c.sessions {
			if sess.Approver == who && sess.Passkey == ch.id {
				delete(c.sessions, h)
			}
		}
		return done()
	}
	return 400, errBody("unknown action")
}

// hostChecks records what the local agent found when it asked its key's hosts whether they
// would accept the key. It is that machine's own account, like the logins it reports.
func (c *Core) hostChecks(agent, name string, body []byte) (int, any) {
	var in wire.HostChecks
	if err := json.Unmarshal(body, &in); err != nil {
		return 400, errBody("bad request body")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	pk := c.pol.Key(name)
	if pk == nil || pk.Agent != agent {
		return 404, errBody("no such key")
	}
	now := c.now()
	for _, ck := range in.Checks {
		if !slices.Contains(pk.HostNames, ck.Host) || !slices.Contains(pk.UsersOn(ck.Host), ck.User) {
			continue
		}
		switch ck.State {
		case "installed", "refused", "unreachable":
			c.st.HostChecks[checkKey(name, ck.Host, ck.User)] = &HostCheck{State: ck.State, Checked: now}
		}
	}
	c.checkDone = max(c.checkDone, in.At)
	c.broadcastLocked()
	if err := c.saveLocked(); err != nil {
		return 500, errBody("%v", err)
	}
	return 200, struct{}{}
}
