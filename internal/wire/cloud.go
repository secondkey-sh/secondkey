package wire

import (
	"regexp"
	"slices"
)

// Cloud keys: a key that opens no server, but an account at a cloud provider.
//
// A key whose one user is aws, and whose servers are all named aws-<account number>, is a key
// for those AWS accounts. Nothing else marks it, as nothing else marks a key for git hosts
// (githost.go): the users and the servers are part of what a passkey signs for an unlock, so the
// pages say "AWS account 123456789012" from the signed text alone, and the local agent, which
// knows from AWS itself which account its access key is for, hands out credentials only under an
// approval that names that account.
//
// Such a key signs no login. What the local agent keeps under it is an access key, encrypted to
// a second key in the chip that has the same password (internal/client/cloud.go). Unlocked, the
// agent trades the access key for credentials that end by themselves, and hands out only those.
//
// What this cannot do that a key for servers can: the credentials are handed to the program,
// which can copy them, and a copy works until it ends by itself, whether or not the key is
// locked first.

// AWSUser is the one user of a key for AWS accounts.
const AWSUser = "aws"

// CloudAWS is the one cloud there is so far.
const CloudAWS = "aws"

// AWSAddress is what an AWS account has for an address in the policy file. It is for the
// pages. The local agent builds the address it talks to itself, from the region in its own
// record (internal/client/aws.go), and never from this.
const (
	AWSAddress = "sts.amazonaws.com"
	AWSPort    = 443
)

var (
	awsServerRE  = regexp.MustCompile(`^aws-([0-9]{12})$`)
	awsAccountRE = regexp.MustCompile(`^[0-9]{12}$`)
)

// ValidAWSAccount says whether s is an AWS account number: twelve digits.
func ValidAWSAccount(s string) bool { return awsAccountRE.MatchString(s) }

// AWSServer is the name an AWS account has among a key's servers.
func AWSServer(account string) string { return "aws-" + account }

// AWSAccount is the account a server name stands for; "" for any other server.
func AWSAccount(server string) string {
	if m := awsServerRE.FindStringSubmatch(server); m != nil {
		return m[1]
	}
	return ""
}

// CloudOf says which cloud a key is for, from its users and the names of its servers: CloudAWS,
// or "" for a key that logs in to servers. A key with a user named aws on an ordinary server
// stays an ordinary key.
func CloudOf(users, servers []string) string {
	if len(users) != 1 || users[0] != AWSUser || len(servers) == 0 {
		return ""
	}
	if slices.ContainsFunc(servers, func(s string) bool { return AWSAccount(s) == "" }) {
		return ""
	}
	return CloudAWS
}

// CloudOfKey is CloudOf for a key as the broker describes it. A server that names users of its
// own is a server to log in to.
func CloudOfKey(users []string, hosts []HostAddr) string {
	names := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if len(h.Users) > 0 {
			return ""
		}
		names = append(names, h.Name)
	}
	return CloudOf(users, names)
}

// CloudOfText is CloudOf for an approval: its signed users, and the servers it names.
func CloudOfText(users string, servers []string) string {
	return CloudOf([]string{users}, servers)
}

// CloudCredentials is what the local agent hands a program for an unlocked cloud key: AWS's
// answer to the access key, good until Expiration (RFC 3339) and not a moment longer.
type CloudCredentials struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token"`
	Expiration      string `json:"expiration"`
}

// CloudSecretInfo is the purpose a cloud key's secret is encrypted for, on the agent machine.
func CloudSecretInfo(key string) string { return "secondkey cloud secret v1\n" + key }
