package wire

import (
	"regexp"
	"slices"
)

// Cloud keys: a key that opens no server, but an account at a cloud provider.
//
// A key whose one user is aws, and whose servers are all named aws-<account number>, is a key
// for those AWS accounts; one whose user is azure, with servers named azure-<tenant id>, is a
// key for those Azure tenants. Nothing else marks it, as nothing else marks a key for git hosts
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

// The clouds there are so far.
const (
	CloudAWS          = "aws"
	CloudAzure        = "azure"
	CloudDigitalOcean = "digitalocean"
)

// DigitalOceanUser is the one user of a key for a DigitalOcean team. Such a key keeps an API
// token, and its servers are all named digitalocean-<team id>: the team is what DigitalOcean
// itself said the token belongs to. Unlike the other two clouds, nothing is handed to a program:
// the local agent makes each call to DigitalOcean itself, with the token (internal/client/digitalocean.go).
const DigitalOceanUser = "digitalocean"

// DigitalOceanAddress is what a DigitalOcean team has for an address in the policy file, for
// the pages, and where the local agent sends its calls.
const (
	DigitalOceanAddress = "api.digitalocean.com"
	DigitalOceanPort    = 443
)

var digitalOceanServerRE = regexp.MustCompile(`^digitalocean-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)

// ValidDigitalOceanTeam says whether s is a team's id as DigitalOcean writes it.
func ValidDigitalOceanTeam(s string) bool { return guidRE.MatchString(s) }

// DigitalOceanServer is the name a DigitalOcean team has among a key's servers.
func DigitalOceanServer(team string) string { return "digitalocean-" + team }

// DigitalOceanTeam is the team a server name stands for; "" for any other server.
func DigitalOceanTeam(server string) string {
	if m := digitalOceanServerRE.FindStringSubmatch(server); m != nil {
		return m[1]
	}
	return ""
}

// AzureUser is the one user of a key for an Azure tenant. Such a key keeps a person's sign-in
// to Microsoft, and its servers are all named azure-<tenant id>: the tenant is what Microsoft
// itself said the sign-in belongs to, as the account is for AWS.
const AzureUser = "azure"

// AzureAddress is what an Azure tenant has for an address in the policy file, for the pages.
// The local agent asks Microsoft at an address of its own (internal/client/azure.go).
const (
	AzureAddress = "login.microsoftonline.com"
	AzurePort    = 443
)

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

var (
	azureServerRE = regexp.MustCompile(`^azure-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)
	guidRE        = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// ValidAzureTenant says whether s is a tenant's id as Microsoft writes it: small letters and
// digits in five groups.
func ValidAzureTenant(s string) bool { return guidRE.MatchString(s) }

// AzureServer is the name an Azure tenant has among a key's servers.
func AzureServer(tenant string) string { return "azure-" + tenant }

// AzureTenant is the tenant a server name stands for; "" for any other server.
func AzureTenant(server string) string {
	if m := azureServerRE.FindStringSubmatch(server); m != nil {
		return m[1]
	}
	return ""
}

// CloudUser is the one user of a key for cloud; "" for no cloud.
func CloudUser(cloud string) string {
	switch cloud {
	case CloudAWS:
		return AWSUser
	case CloudAzure:
		return AzureUser
	case CloudDigitalOcean:
		return DigitalOceanUser
	}
	return ""
}

// CloudServer is the name an account has among the servers of a key for cloud.
func CloudServer(cloud, account string) string {
	switch cloud {
	case CloudAzure:
		return AzureServer(account)
	case CloudDigitalOcean:
		return DigitalOceanServer(account)
	}
	return AWSServer(account)
}

// CloudAccount is the account a server name stands for at any cloud: an AWS account number or
// an Azure tenant's id; "" for any other server.
func CloudAccount(server string) string {
	if a := AWSAccount(server); a != "" {
		return a
	}
	if a := AzureTenant(server); a != "" {
		return a
	}
	return DigitalOceanTeam(server)
}

// CloudWord is what a cloud's account is called for a person: "AWS account", "Azure tenant" or
// "DigitalOcean team".
func CloudWord(cloud string) string {
	switch cloud {
	case CloudAzure:
		return "Azure tenant"
	case CloudDigitalOcean:
		return "DigitalOcean team"
	}
	return "AWS account"
}

// CloudTool is the command a person runs with a key for cloud: aws, az or doctl.
func CloudTool(cloud string) string {
	switch cloud {
	case CloudAzure:
		return "az"
	case CloudDigitalOcean:
		return "doctl"
	}
	return "aws"
}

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
// CloudAzure or CloudDigitalOcean, or "" for a key that logs in to servers. A key with a user
// named aws, azure or digitalocean on an ordinary server stays an ordinary key, and so does one
// that mixes clouds.
func CloudOf(users, servers []string) string {
	if len(users) != 1 || len(servers) == 0 {
		return ""
	}
	cloud, account := "", AWSAccount
	switch users[0] {
	case AWSUser:
		cloud = CloudAWS
	case AzureUser:
		cloud, account = CloudAzure, AzureTenant
	case DigitalOceanUser:
		cloud, account = CloudDigitalOcean, DigitalOceanTeam
	default:
		return ""
	}
	if slices.ContainsFunc(servers, func(s string) bool { return account(s) == "" }) {
		return ""
	}
	return cloud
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

// CloudToken is what the local agent hands a program for an unlocked key for an Azure tenant:
// Microsoft's token for one resource, good until ExpiresOn (seconds since 1970) and no longer.
// Microsoft decides how long that is, about an hour; it is not made shorter for a short unlock.
type CloudToken struct {
	AccessToken string `json:"access_token"`
	ExpiresOn   int64  `json:"expires_on"`
	Resource    string `json:"resource"`
}

// CloudCall is one call to a cloud's API that the local agent makes for a program, with the
// token it keeps: what a key for a DigitalOcean team is for. The program names the path and
// sends the body; the address and the token are the agent's.
type CloudCall struct {
	Method      string `json:"method"`
	Path        string `json:"path"` // with its query
	ContentType string `json:"content_type,omitempty"`
	Body        []byte `json:"body,omitempty"`
}

// CloudAnswer is the cloud's answer to it, as it came.
type CloudAnswer struct {
	Status      int               `json:"status"`
	ContentType string            `json:"content_type,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Body        []byte            `json:"body,omitempty"`
}

// CloudSecretInfo is the purpose a cloud key's secret is encrypted for, on the agent machine.
func CloudSecretInfo(key string) string { return "secondkey cloud secret v1\n" + key }
