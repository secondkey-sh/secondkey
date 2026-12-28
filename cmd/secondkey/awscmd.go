package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/secondkey-sh/secondkey/internal/client"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// AWS: a key that opens no server, but an AWS account (see internal/wire/cloud.go). The access
// key of an IAM user is kept under it, encrypted to the chip, and the aws command gets
// credentials that end by themselves, only while the key is unlocked.

const awsUsage = `usage: secondkey aws add [NAME] [--region REGION] [--role ROLE-ARN]
       secondkey aws credentials NAME
       secondkey aws profile NAME
       secondkey aws remove NAME

add keeps an access key of an IAM user under a key in this Mac's chip (NAME, or aws). It asks
for the access key, or reads its two lines (the id, then the secret) from standard input. The
steps: AWS is asked which account the access key is for, the policy (with sudo, once), the key
(confirmed with your passkey), and then the access key is stored. With --role the aws command acts
as that role, not as the user.

credentials is what the aws command runs to get credentials (credential_process): they come
only while the key is unlocked for the program that asks, and end with the unlock; AWS makes
none for less than 15 minutes. profile prints the lines for ~/.aws/config. remove forgets the
access key and leaves the key. It cannot be read back, so remove, and add over another access
key, take an administrator (sudo) where the local agent runs as a service.`

func cmdAWS(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "-help" || args[0] == "help" {
		if len(args) == 0 {
			return errors.New(awsUsage)
		}
		fmt.Println(awsUsage)
		return nil
	}
	name, region, role := "", "", ""
	for i := 1; i < len(args); i++ {
		flag := func(n string, to *string) bool {
			a := args[i]
			switch {
			case (a == "--"+n || a == "-"+n) && i+1 < len(args):
				*to = args[i+1]
				i++
			case strings.HasPrefix(a, "--"+n+"="):
				*to = strings.TrimPrefix(a, "--"+n+"=")
			default:
				return false
			}
			return true
		}
		switch a := args[i]; {
		case flag("region", &region), flag("role", &role):
		case name == "" && !strings.HasPrefix(a, "-"):
			name = a
		default:
			return errors.New(awsUsage)
		}
	}
	f := client.NewFront(client.Home())
	switch args[0] {
	case "add":
		if name == "" {
			name = "aws"
		}
		return awsAdd(f, name, region, role)
	case "credentials":
		if name == "" || region != "" || role != "" {
			return errors.New(awsUsage)
		}
		rep, err := f.Call(&client.AgentRequest{Op: "cloud.creds", Key: name}, false)
		if err := agentErr(rep, err); err != nil {
			return err
		}
		if rep.Credentials == nil {
			return errors.New("the local agent is older than this command and gives no AWS credentials; upgrade SecondKey")
		}
		// The form the aws command reads from a credential_process.
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"Version": 1, "AccessKeyId": rep.Credentials.AccessKeyID, "SecretAccessKey": rep.Credentials.SecretAccessKey,
			"SessionToken": rep.Credentials.SessionToken, "Expiration": rep.Credentials.Expiration,
		})
	case "profile":
		if name == "" {
			return errors.New(awsUsage)
		}
		keys, err := f.Sync()
		if err != nil {
			return err
		}
		for _, k := range keys {
			if k.Name == name && k.Cloud != nil {
				fmt.Print(awsProfile(name, k.Cloud.Region))
				return nil
			}
		}
		return fmt.Errorf("there is no key %s for AWS on this Mac", name)
	case "remove":
		if name == "" {
			return errors.New(awsUsage)
		}
		if !wire.ValidName(name) {
			return fmt.Errorf("%q is not a key name", name)
		}
		if _, err := lastStep(f, "forget-access-key", name); err != nil {
			return err
		}
		_, _ = f.Sync()
		fmt.Printf("Key %s keeps no access key any more. The key itself is still there; to remove it too: secondkey key delete %s\n", name, name)
		fmt.Println("The access key still works at AWS. If it is not used anywhere else, delete it in the IAM console.")
		return nil
	}
	return errors.New(awsUsage)
}

// awsProfile is the lines for ~/.aws/config that make the aws command ask SecondKey.
func awsProfile(key, region string) string {
	prog := "/Library/SecondKey/bin/secondkey"
	if _, err := os.Stat(prog); err != nil {
		if self, err := os.Executable(); err == nil {
			prog = self
		}
	}
	out := fmt.Sprintf("[profile %s]\ncredential_process = %s aws credentials %s\n", key, prog, key)
	if region != "" {
		out += "region = " + region + "\n"
	}
	return out
}

// readHidden reads one line from the terminal without showing it.
func readHidden(in *bufio.Reader, prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	old, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		return "", err
	}
	quiet := *old
	quiet.Lflag &^= unix.ECHO
	fmt.Fprint(os.Stderr, prompt)
	if err := unix.IoctlSetTermios(fd, ioctlSetTermios, &quiet); err != nil {
		return "", err
	}
	defer func() {
		_ = unix.IoctlSetTermios(fd, ioctlSetTermios, old)
		fmt.Fprintln(os.Stderr)
	}()
	line, err := in.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// readAccessKey gets the access key from the person: asked for at a terminal, the secret
// unseen, or two lines on standard input. Never from the arguments, which other programs see.
func readAccessKey() (id, secret string, err error) {
	if isTerminal(os.Stdin) {
		in := bufio.NewReader(os.Stdin)
		fmt.Fprint(os.Stderr, "Access key id (AKIA...): ")
		line, err := in.ReadString('\n')
		if err != nil && line == "" {
			return "", "", err
		}
		id = strings.TrimSpace(line)
		secret, err = readHidden(in, "Secret access key (not shown): ")
		return id, secret, err
	}
	in := bufio.NewScanner(os.Stdin)
	var lines []string
	for in.Scan() && len(lines) < 2 {
		if l := strings.TrimSpace(in.Text()); l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) != 2 {
		return "", "", errors.New("give the access key on standard input: the id on one line, the secret on the next")
	}
	return lines[0], lines[1], nil
}

func awsAdd(f *client.Front, name, region, role string) error {
	if !wire.ValidName(name) {
		return fmt.Errorf("%q is not a key name: use letters, digits, dot, dash and underscore", name)
	}
	if region == "" {
		region = client.AWSDefaultRegion
	}
	id, secret, err := readAccessKey()
	if err != nil {
		return err
	}
	// Which account it is for comes from AWS, so nobody has to type the number. The local agent
	// asks, as it does for the app: one road for both.
	asked, err := f.Call(&client.AgentRequest{Op: "cloud.who", AccessKey: id, Secret: []byte(secret), Region: region}, false)
	if err := agentErr(asked, err); err != nil {
		if err.Error() == "unknown operation" {
			return errors.New("the local agent is older than this command and keeps no access keys; upgrade SecondKey")
		}
		return err
	}
	if asked.Cloud == nil || !wire.ValidAWSAccount(asked.Cloud.Account) {
		return errors.New("the local agent did not say which AWS account the access key is for")
	}
	account, who := asked.Cloud.Account, asked.Cloud.Identity
	fmt.Printf("This access key is %s, in AWS account %s.\n", who, account)
	server := wire.AWSServer(account)
	keys, err := f.Sync()
	if err != nil {
		return err
	}
	exists := false
	for _, k := range keys {
		if k.Name != name {
			continue
		}
		exists = true
		if k.Cloud == nil || k.Cloud.Account != account {
			return fmt.Errorf("there is a key called %s already, and it is not for AWS account %s; give this one another name: secondkey aws add NAME", name, account)
		}
	}
	plan := &wire.ImportPlan{Keys: []wire.ImportKey{{Name: name, Users: []string{wire.AWSUser}, MaxTTL: "1h",
		Servers: []wire.ImportServer{{Name: server, Address: wire.AWSAddress, Port: wire.AWSPort}}}}}
	if err := plan.Check(); err != nil {
		return err
	}
	if !exists {
		for _, k := range keys {
			for _, h := range k.Hosts {
				if h.Name == server {
					return fmt.Errorf("key %s is for AWS account %s already. To give it this access key instead: secondkey aws add %s", k.Name, account, k.Name)
				}
			}
		}
		path := filepath.Join(f.Home, "aws-plan.json")
		sum, err := savePlan(path, plan)
		if err != nil {
			return err
		}
		fmt.Printf("Key %s, for AWS account %s, unlocked for at most 1 hour at a time.\n\n", name, account)
		if err := importPolicy(f, path, sum); err != nil {
			return err
		}
	}
	if err := importKeys(f, plan); err != nil {
		return err
	}
	if err := waitConfirmed(f, plan, "secondkey import --plan FILE --install"); err != nil {
		return err
	}
	store := func() (*client.AgentReply, error) {
		return f.Call(&client.AgentRequest{Op: "cloud.add", Key: name, AccessKey: id, Secret: []byte(secret), Region: region, Role: role}, false)
	}
	rep, err := store()
	if err == nil && rep.NeedsAdmin {
		// It keeps another access key, which goes only for an administrator. This one is known
		// to work by now, so nothing but its storing is left once that one is gone.
		fmt.Printf("Key %s keeps another access key, which this one replaces.\n", name)
		if _, err := lastStep(f, "forget-access-key", name); err != nil {
			return fmt.Errorf("the new access key was not stored, and the old one is still there: %w", err)
		}
		rep, err = store()
	}
	if err := agentErr(rep, err); err != nil {
		return err
	}
	fmt.Printf("\nStored. The access key is now encrypted to this Mac's chip, under key %s, and opens only while that key is unlocked.\n", name)
	fmt.Printf("\nPut this in ~/.aws/config, then use: aws --profile %s ...\n\n%s\n", name, awsProfile(name, region))
	fmt.Printf("To use it: secondkey unlock %s (or an agent asks with request_access), then aws as usual. Without an unlock,\n"+
		"aws asks you to approve one and waits up to two minutes.\n\n", name)
	fmt.Println("What to do now, yourself:")
	fmt.Printf("  - Take this access key (%s) out of ~/.aws/credentials and anywhere else it is written. While it is there,\n"+
		"    any program can use AWS without SecondKey.\n", id)
	fmt.Println("  - Better still, make a new access key in the IAM console, add that one here, and delete the old one:\n" +
		"    whatever copied the old one from a file keeps working until it is deleted.")
	fmt.Println("What this does not do: the credentials aws gets can be copied by the program that gets them, and a copy\n" +
		"works until it ends by itself (with the unlock, and never sooner than 15 minutes), even after you lock the key.")
	return nil
}
