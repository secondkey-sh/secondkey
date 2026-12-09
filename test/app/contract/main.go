// Command contract is the Go side of the menu bar app's tests (test/app/run.sh). It listens
// on a Unix socket as the local agent does, speaks the ssh-agent protocol with the same library,
// and reads each request into client.AgentRequest, refusing a field it does not know. The app's
// tests send it two requests:
//
//   - contract.sample: it answers with a client.AgentReply in which every field, at every depth,
//     is set, so the app's types can be held against everything the agent can send.
//   - contract.every: the app's request with every field set. It answers with an error naming
//     each field the agent does not read back the same, or does not get at all.
//
// Every other request is only read, and answered {"status":"ok"}.
//
//	contract SOCKET
//
// It prints "ready" once it listens, and stops when its standard input closes.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/secondkey-sh/secondkey/internal/client"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: contract SOCKET")
		os.Exit(2)
	}
	sock := os.Args[1]
	_ = os.Remove(sock)
	l, err := net.Listen("unix", sock)
	if err != nil {
		fmt.Fprintln(os.Stderr, "contract:", err)
		os.Exit(1)
	}
	defer os.Remove(sock)
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		_ = l.Close()
		_ = os.Remove(sock)
		os.Exit(0)
	}()
	fmt.Println("ready")
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = agent.ServeAgent(fakeAgent{}, c)
		}()
	}
}

type fakeAgent struct{}

func (fakeAgent) Extension(kind string, contents []byte) ([]byte, error) {
	if kind != "secondkey" {
		return nil, agent.ErrExtensionUnsupported
	}
	return json.Marshal(answer(contents))
}

func answer(contents []byte) any {
	var in client.AgentRequest
	dec := json.NewDecoder(bytes.NewReader(contents))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return client.AgentReply{Error: "the local agent cannot read the app's request: " + err.Error()}
	}
	switch in.Op {
	case "contract.sample":
		var out client.AgentReply
		n := 0
		fill(reflect.ValueOf(&out).Elem(), "reply", &n)
		return out
	case "contract.every":
		if p := everyField(in, contents); len(p) > 0 {
			return client.AgentReply{Error: strings.Join(p, "; ")}
		}
	}
	return client.AgentReply{Status: "ok"}
}

// everyField lists what is wrong with a request that should set every field: a field the
// agent got empty (the app never sends it, or sends it under another name), and a value that
// does not come back the same when the agent writes the request again.
func everyField(in client.AgentRequest, raw []byte) []string {
	var problems []string
	v := reflect.ValueOf(in)
	for i := 0; i < v.NumField(); i++ {
		f := v.Type().Field(i)
		if v.Field(i).IsZero() {
			problems = append(problems, fmt.Sprintf("the agent got no %s (json %q) from the app", f.Name, jsonName(f)))
		}
	}
	again, _ := json.Marshal(in)
	var sent, read map[string]any
	_ = json.Unmarshal(raw, &sent)
	_ = json.Unmarshal(again, &read)
	keys := make([]string, 0, len(sent))
	for k := range sent {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !reflect.DeepEqual(sent[k], read[k]) {
			problems = append(problems, fmt.Sprintf("the app sent %s = %v, the agent read %v", k, sent[k], read[k]))
		}
	}
	return problems
}

func jsonName(f reflect.StructField) string {
	name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
	if name == "" {
		return f.Name
	}
	return name
}

// fill sets every field it can reach to a value that is not empty and differs from its
// neighbours', so a field the app reads under the wrong name shows up as missing or wrong.
func fill(v reflect.Value, name string, n *int) {
	*n++
	switch v.Kind() {
	case reflect.String:
		v.SetString(fmt.Sprintf("%s-%d", name, *n))
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(int64(*n))
	case reflect.Uint, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(uint64(*n))
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), name, n)
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			v.SetBytes([]byte(fmt.Sprintf("%s-%d", name, *n)))
			return
		}
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0), name, n)
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		k := reflect.New(v.Type().Key()).Elem()
		e := reflect.New(v.Type().Elem()).Elem()
		fill(k, name+"-key", n)
		fill(e, name, n)
		v.SetMapIndex(k, e)
	case reflect.Struct:
		if v.Type() == reflect.TypeOf(time.Time{}) {
			v.Set(reflect.ValueOf(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)))
			return
		}
		for i := 0; i < v.NumField(); i++ {
			f := v.Type().Field(i)
			if f.IsExported() {
				fill(v.Field(i), jsonName(f), n)
			}
		}
	default:
		panic(fmt.Sprintf("contract: cannot fill %s (%s)", name, v.Type()))
	}
}

// The rest of agent.ExtendedAgent: the app asks nothing of it.
func (fakeAgent) List() ([]*agent.Key, error) { return nil, nil }
func (fakeAgent) Sign(ssh.PublicKey, []byte) (*ssh.Signature, error) {
	return nil, fmt.Errorf("no keys")
}
func (fakeAgent) SignWithFlags(ssh.PublicKey, []byte, agent.SignatureFlags) (*ssh.Signature, error) {
	return nil, fmt.Errorf("no keys")
}
func (fakeAgent) Add(agent.AddedKey) error       { return fmt.Errorf("no") }
func (fakeAgent) Remove(ssh.PublicKey) error     { return fmt.Errorf("no") }
func (fakeAgent) RemoveAll() error               { return fmt.Errorf("no") }
func (fakeAgent) Lock([]byte) error              { return fmt.Errorf("no") }
func (fakeAgent) Unlock([]byte) error            { return fmt.Errorf("no") }
func (fakeAgent) Signers() ([]ssh.Signer, error) { return nil, nil }
