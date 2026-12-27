package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Who may destroy a key. A key in the chip has no backup, and neither has the access key kept
// under one: AWS shows a secret once. Every program of the person reaches this socket, so none
// of them may delete or replace such a key by asking. When the agent runs as a service under its
// own account, it does that only for root, which the kernel tells it of the caller: the person
// runs the command, and sudo or the app's administrator dialog does its last step.
//
// An agent the person runs from their own home asks for nobody: the key's files are theirs, and
// any program of theirs can delete them without it.
//
// A key that was just made is nobody's way in yet, and setting up and a cancelled add must be
// able to take it back. keys/<name>.unconfirmed marks one. The mark is made only with the key,
// and is gone for good once the broker has called the key confirmed, or the agent has unlocked
// it on an approval it checked itself. So a broker that later says "not confirmed" changes
// nothing, and a key without the mark, as every key from before it, counts as confirmed.
const newKeyMark = "unconfirmed"

// destroyOps is all root may ask of an agent whose allow_users does not name it.
var destroyOps = []string{"key.delete", "key.rotate", "cloud.remove"}

func (c *Client) markKeyNew(name string) {
	_ = writeAtomic(c.keyPath(name, newKeyMark), []byte("made, and not seen confirmed yet\n"))
}

func (c *Client) keyInUse(name string) { _ = os.Remove(c.keyPath(name, newKeyMark)) }

// keyIsNew says a key was never seen confirmed or unlocked, and keeps nothing.
func (c *Client) keyIsNew(name string) bool {
	_, err := os.Stat(c.keyPath(name, newKeyMark))
	return err == nil && c.cloudMeta(name) == nil
}

// isService says whether programs of another account than the agent's own use it.
func (a *KeyAgent) isService() bool {
	for uid := range a.allowed {
		if uid != uint32(os.Getuid()) {
			return true
		}
	}
	return false
}

// needsAdmin says whether deleting or replacing a key held here, or what it keeps, is for an
// administrator. It goes by this machine's own files alone.
func (a *KeyAgent) needsAdmin(name string) bool {
	if !a.isService() {
		return false
	}
	if _, err := os.Stat(a.c.keyPath(name, "blob")); errors.Is(err, os.ErrNotExist) {
		return false // no key here to lose
	}
	return !a.c.keyIsNew(name)
}

// refuseDestroy answers an operation that destroys something, when the caller may not ask for
// it; nil: it may.
func (a *KeyAgent) refuseDestroy(op, name string, ac *agentConn) *AgentReply {
	if !a.isService() || ac.root || !wire.ValidName(name) {
		return nil
	}
	admin := func(what, command string) *AgentReply {
		a.logf("refused %s of key %s: the caller is not an administrator", op, name)
		return &AgentReply{NeedsAdmin: true, Error: fmt.Sprintf("key %s has no backup, so only an administrator of this Mac may %s. A person runs this in Terminal, and gives their password: secondkey %s", name, what, command)}
	}
	if op == "cloud.remove" {
		cm := a.c.cloudMeta(name)
		if cm == nil {
			return nil // it keeps none, and the answer says so
		}
		if cm.Cloud == wire.CloudDigitalOcean {
			return &AgentReply{NeedsAdmin: true, Error: fmt.Sprintf("the API token that key %s keeps cannot be read back or made again, so only an administrator of this Mac may have it forgotten. A person runs this in Terminal, and gives their password: secondkey digitalocean remove %s", name, name)}
		}
		if cm.Cloud == wire.CloudAzure {
			return &AgentReply{NeedsAdmin: true, Error: fmt.Sprintf("only an administrator of this Mac may have the sign-in that key %s keeps forgotten. A person runs this in Terminal, and gives their password: secondkey azure remove %s", name, name)}
		}
		return &AgentReply{NeedsAdmin: true, Error: fmt.Sprintf("the access key that key %s keeps cannot be read back or made again, so only an administrator of this Mac may have it forgotten. A person runs this in Terminal, and gives their password: secondkey aws remove %s", name, name)}
	}
	what, command := "delete it", "key delete "+name
	if op == "key.rotate" {
		what, command = "replace it", "key rotate "+name
	}
	if a.needsAdmin(name) {
		return admin(what, command)
	}
	if !a.c.keyIsNew(name) {
		return nil // no key here to lose
	}
	// Not seen confirmed so far. It may have been a moment ago: ask, which also notes it.
	if _, err := a.c.BrokerKeys(); err != nil {
		return &AgentReply{Error: fmt.Sprintf("key %s stays as it is: the broker could not be asked whether it is confirmed by now: %v", name, err)}
	}
	if a.needsAdmin(name) {
		return admin(what, command)
	}
	return nil
}

// connFor is what a caller gets to talk to: the agent, for the accounts it is for; for root,
// when it is not one of them, only the operations above; nothing for anyone else.
func (a *KeyAgent) connFor(uid uint32, pid int, token peerToken) agent.ExtendedAgent {
	root := uid == 0
	if !a.allowed[uid] && !(root && a.isService()) {
		return nil
	}
	ac := &agentConn{a: a, peer: pid, root: root, token: token}
	// Read now, while the caller waits on the connection, so that its id cannot have passed to
	// another process yet.
	if p, err := readProc(pid); err == nil {
		ac.peerStart = p.start
	} else {
		ac.peer = 0
	}
	if a.allowed[uid] {
		return ac
	}
	return adminConn{ac}
}

// adminConn is root's side of the socket. It lists no key, signs nothing, unlocks nothing and
// hands out no credentials: an administrator's password must not stand in for an approval.
type adminConn struct{ ac *agentConn }

var errAdminConn = errors.New("secondkey: an administrator may only have this agent delete or replace a key, or forget an access key")

func (c adminConn) Extension(kind string, contents []byte) ([]byte, error) {
	if kind != controlExt {
		return nil, agent.ErrExtensionUnsupported
	}
	var in AgentRequest
	if err := json.Unmarshal(contents, &in); err != nil {
		return json.Marshal(&AgentReply{Error: "bad request"})
	}
	if !slices.Contains(destroyOps, in.Op) {
		return json.Marshal(&AgentReply{Error: "run this as yourself, without sudo: for an administrator the local agent does only the last step of deleting or replacing a key, and of forgetting an access key"})
	}
	return json.Marshal(c.ac.a.control(&in, c.ac))
}

func (adminConn) List() ([]*agent.Key, error)                        { return nil, errAdminConn }
func (adminConn) Sign(ssh.PublicKey, []byte) (*ssh.Signature, error) { return nil, errAdminConn }
func (adminConn) SignWithFlags(ssh.PublicKey, []byte, agent.SignatureFlags) (*ssh.Signature, error) {
	return nil, errAdminConn
}
func (adminConn) Add(agent.AddedKey) error       { return errAdminConn }
func (adminConn) Remove(ssh.PublicKey) error     { return errAdminConn }
func (adminConn) RemoveAll() error               { return errAdminConn }
func (adminConn) Lock([]byte) error              { return errAdminConn }
func (adminConn) Unlock([]byte) error            { return errAdminConn }
func (adminConn) Signers() ([]ssh.Signer, error) { return nil, errAdminConn }
