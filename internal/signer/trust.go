package signer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"time"

	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// The local agent checks every approval against its own list of passkeys, on its own machine.
// The signer has no say in that list. Two things here touch it, and neither changes it:
//
//   - the agent tells the signer which passkeys its Mac accepts, so the Passkeys page can say
//     so beside each one;
//   - the console prints the passkeys the signer has, for the owner to carry to a Mac and
//     compare there.

// trustReport is what one agent's Mac last said about the passkeys it accepts.
type trustReport struct {
	codes []string
	at    time.Time
	// answerKey: see wire.TrustReport.
	answerKey bool
}

const maxTrustCodes = 64

// passkeyCodeRE is the shape of passkey.Fingerprint, or of its first three groups, as a Mac from
// before codes had five sends them.
var passkeyCodeRE = regexp.MustCompile(`^[0-9a-f]{4}(-[0-9a-f]{4}){2}((-[0-9a-f]{4}){2})?$`)

// trustReported remembers the codes of the passkeys an agent's Mac accepts. It is that
// machine's own account of itself, for display: nothing the signer decides rests on it.
func (c *Core) trustReported(agent string, body []byte) (int, any) {
	var in wire.TrustReport
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return 400, errBody("bad request body: %v", err)
	}
	if len(in.Codes) > maxTrustCodes {
		return 400, errBody("at most %d passkeys in one list", maxTrustCodes)
	}
	// The codes reach the approver's screen, so nothing but a code may pass.
	for _, code := range in.Codes {
		if !passkeyCodeRE.MatchString(code) {
			return 400, errBody("a passkey's code looks like ab12-cd34-ef56-ab78-cd90")
		}
	}
	codes := slices.Clone(in.Codes)
	slices.Sort(codes)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.trust[agent] = &trustReport{codes: slices.Compact(codes), at: c.now(), answerKey: in.AnswerKey}
	return 200, struct{}{}
}

// trustLocked fills in, for the Passkeys page, which of the approver's passkeys the agents'
// Macs said they accept.
func (c *Core) trustLocked(out *wire.UIPasskeys) {
	var agents []string
	for name := range c.trust {
		if c.pol.Agent(name) != nil {
			agents = append(agents, name)
		}
	}
	sort.Strings(agents)
	if len(agents) == 0 {
		return
	}
	out.Reported, out.ReportedBy = true, agents
	// A code a Mac accepts and the signer has no passkey for: one removed on the pages, which
	// stays on the Mac's list until it is removed there too.
	// What a Mac reports is shown and decides nothing, so three groups from an older one do.
	known := map[string]bool{}
	for _, a := range c.pol.Approvers {
		for _, k := range c.st.Approvers[a.Name] {
			code := passkey.Fingerprint(&k.Credential)
			known[code], known[passkey.ShortCode(code)] = true, true
		}
	}
	for _, agent := range agents {
		r := c.trust[agent]
		if r.at.After(out.ReportedAt) {
			out.ReportedAt = r.at
		}
		for i := range out.Passkeys {
			if p := &out.Passkeys[i]; slices.ContainsFunc(r.codes, func(code string) bool { return passkey.CodeNames(code, p.Code) }) {
				p.Accepted, p.AcceptedBy = true, append(p.AcceptedBy, agent)
			}
		}
		for _, code := range r.codes {
			if !known[code] && !slices.Contains(out.Unknown, code) {
				out.Unknown = append(out.Unknown, code)
			}
		}
	}
	sort.Strings(out.Unknown)
}

// ApproverExport lists the passkeys of one approver, or of every approver when name is empty,
// with the site they sign for: what a Mac needs to check approvals itself. Console only. For a
// broker on another machine, the owner carries this over and compares the codes there.
func (c *Core) ApproverExport(name string) (wire.TrustList, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rp, err := c.rpLocked()
	if err != nil {
		return wire.TrustList{}, err
	}
	if name != "" && !c.pol.HasApprover(name) {
		return wire.TrustList{}, fmt.Errorf("%q is not an [[approver]] in the policy file", name)
	}
	out := wire.TrustList{RPID: rp.ID, Origin: rp.Origin, Passkeys: []wire.TrustedPasskey{}}
	for _, a := range c.pol.Approvers {
		if name != "" && a.Name != name {
			continue
		}
		for _, k := range c.st.Approvers[a.Name] {
			out.Passkeys = append(out.Passkeys, wire.TrustedPasskey{
				Approver: a.Name, Credential: k.ID, PublicKey: k.PublicKey, Code: passkey.Fingerprint(&k.Credential),
			})
		}
	}
	sort.SliceStable(out.Passkeys, func(i, j int) bool { return out.Passkeys[i].Approver < out.Passkeys[j].Approver })
	if name == "" {
		out.Macs = c.macsLocked()
		out.Phones = c.trustedPhonesLocked()
	}
	return out, nil
}
