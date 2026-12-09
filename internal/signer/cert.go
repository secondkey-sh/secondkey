package signer

import (
	"crypto/rand"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/secondkey-sh/secondkey/internal/policy"
)

// issueLocked signs one short-lived certificate for a live grant. Every renewal re-checks the
// policy, so removing a rule, a host or an agent takes effect within cert_ttl.
func (c *Core) issueLocked(g *Grant) (string, error) {
	now := c.now()
	if g.Open || !c.liveLocked(g) {
		return "", errGrantEnded
	}
	ag := c.pol.Agent(g.Agent)
	if ag == nil {
		return "", fmt.Errorf("agent %q is no longer in the policy", g.Agent)
	}
	if _, err := c.pol.Cover(g.Agent, g.User, g.Mode, g.Hosts); err != nil {
		return "", fmt.Errorf("the policy no longer allows this grant: %v", err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(g.PublicKey))
	if err != nil {
		return "", err
	}
	before := now.Add(c.pol.Broker.CertTTL.Duration)
	if before.After(g.End) {
		before = g.End
	}
	if before.Unix() <= now.Unix() {
		return "", errGrantEnded
	}
	principals := make([]string, len(g.Hosts))
	for i, h := range g.Hosts {
		principals[i] = h + ":" + g.User
	}
	perms := ssh.Permissions{
		CriticalOptions: map[string]string{"source-address": strings.Join(ag.SourceAddresses, ",")},
		Extensions:      map[string]string{},
	}
	switch g.Mode {
	case policy.ModeSession:
		perms.Extensions["permit-pty"] = ""
	case policy.ModeCommand:
		perms.CriticalOptions["force-command"] = forcedCommand(g)
	}
	serial := c.st.Serial + 1
	cert := &ssh.Certificate{
		Key:             pub,
		Serial:          serial,
		CertType:        ssh.UserCert,
		KeyId:           fmt.Sprintf("%s/%s/%s", g.ID, g.Agent, g.Approver),
		ValidPrincipals: principals,
		ValidAfter:      uint64(now.Unix() - 30),
		ValidBefore:     uint64(before.Unix()),
		Permissions:     perms,
	}
	if err := cert.SignCert(rand.Reader, c.ca); err != nil {
		return "", err
	}
	// Record before releasing: a certificate that is not in the log must not leave the signer.
	if err := c.log.Append("certificate_issued", map[string]any{
		"serial": serial, "grant": g.ID, "key_id": cert.KeyId, "principals": principals,
		"valid_after": cert.ValidAfter, "valid_before": cert.ValidBefore,
	}); err != nil {
		return "", err
	}
	c.st.Serial = serial
	g.LastCert = string(ssh.MarshalAuthorizedKey(cert))
	if err := c.saveLocked(); err != nil {
		return "", err
	}
	return g.LastCert, nil
}

// forcedCommand is what sshd runs for a command grant, whatever the caller asks for.
//
// Standard input is closed, so the approved command cannot be fed anything. Unless the grant
// allows repeats, a guard runs first: it makes a marker directory named after the grant, and
// refuses if the marker is already there. mkdir is atomic, so of any number of connections one
// runs the command and the rest are refused. The guard is part of the signed certificate, the
// marker is named after the grant and not the certificate, so renewals share it.
//
// This bounds the command to at most one run on each host. It is not "exactly one": a
// connection lost between the marker and the command leaves zero runs and needs a new approval.
func forcedCommand(g *Grant) string {
	var b strings.Builder
	b.WriteString("exec </dev/null\n")
	if !g.Repeat {
		dir := policy.OnceDir + "/" + g.User
		fmt.Fprintf(&b, "[ -d %s ] || { echo 'secondkey: %s is missing on this host; run host-setup again' >&2; exit 78; }\n", dir, dir)
		fmt.Fprintf(&b, "mkdir %s/%s 2>/dev/null || { echo 'secondkey: this grant has already run its command on this host' >&2; exit 75; }\n", dir, g.ID)
	}
	b.WriteString(g.Command)
	return b.String()
}
