# SecondKey — first-version spec

**Status:** draft for review, 2026-11-16. Revised the same day after an architecture and competitor
review. A prototype of milestones M0 to M2 exists (see the README).
**Companion:** [product brief](product-brief.md), [architecture diagram](architecture.drawio.png).
**Second mode, added 2026-11-19:** [enclave keys on a Mac](enclave-keys.md). A long-lived SSH key
in the agent machine's Secure Enclave, unlocked for a set time by the same passkey approval. It
uses this spec's broker, passkeys, policy file and audit log unchanged, issues no certificate, and
works with hosts that only accept a plain key. This spec describes the certificate modes.

Decisions that are ours to change are collected in [§13 Open questions](#13-open-questions).

---

## 1. Goal

Let an AI agent do operations work on a fleet of SSH hosts while holding no standing credentials.
Read access is automatic. Every write is approved by a human, from a phone, through a channel the
agent cannot reach, and is limited by scope and time.

Three properties the first version must have:

1. **A compromised agent machine holds nothing that lasts.** Whoever controls it (a
   prompt-injected agent, malware, root) can ask for access and can use a grant while it is live.
   They cannot issue, extend or approve one, and no certificate they hold is valid for more than
   five minutes. One exception is stated plainly: during a `session` grant the agent is root on
   the hosts in scope and can plant its own way back in. SecondKey detects that
   ([§9](#9-audit-reconcile-and-the-post-grant-check)); it does not prevent it.
2. **One approval per piece of work.** Patching 43 hosts is one tap, not 43.
3. **The network-facing part of the broker cannot issue access.** The process that serves the
   approval page and the agent API holds no signing key. Taking it over yields no certificate.

## 2. Non-goals for v1

- Inspecting, filtering or rewriting commands.
- Session recording, and ending a session that is already open. See
  [open question 3](#13-open-questions).
- Credentials other than SSH (API tokens, Kubernetes, cloud, databases).
- A native phone app. The approval page is a web page.
- Several approvers, quorum, single sign-on, multi-tenancy, high availability.
- Windows hosts, and network devices without OpenSSH certificate support. (Devices that accept
  a plain SSH key are covered by [enclave keys](enclave-keys.md), from a Mac.)
- Stopping data theft. The broker limits what the agent can reach; it does not watch what leaves
  the agent machine. Outbound filtering on that machine is the control, and the docs must say so.

## 3. Architecture

![Architecture](architecture.drawio.png)

Three machines and one channel. The broker machine runs three processes from the same binary, each
under its own Unix user:

| Part | Trust | Runs |
|---|---|---|
| **Agent machine** | Assume compromised | The AI agent, the `secondkey` client (CLI and MCP server). Holds a per-grant key and five-minute certificates only. |
| **Broker: front end** (`secondkey serve`) | Faces the network. Assume it can be taken over | TLS, the agent API, the approval page, notifications, pending requests. **No signing key.** |
| **Broker: signer** (`secondkey signer`) | Trusted. No network code, one local socket | The policy file, the SSH certificate authority (CA), approver public keys, the grant ledger, the audit log. |
| **Broker: checker** (`secondkey check`) | Outbound connections only | Logs in to hosts after a grant with a fixed read-only command and compares what it finds. |
| **Fleet hosts** | Trusted to enforce their own `sshd` config | Stock OpenSSH. They trust the broker's CA and accept only their own principal. |
| **Notification channel** (ntfy, Slack) | Untrusted | Carries a link to the approval page. Carries no authority. |

The broker must not run on the agent machine, and ideally not on the same hypervisor.

### What the signer checks for itself

The signer does not take the front end's word for anything. Before it signs, it verifies:

- the **agent's signature** on the request, against the enrolment key in the policy file;
- the **policy**: the request matches a rule, and the scope and duration are within it;
- for anything but `auto`, the **passkey assertion**, against the approver public keys it holds:
  signature, origin, user-verified flag, and a challenge it issued itself for this exact request.

So the front end can pass messages and refuse to pass them. It cannot invent a request, invent an
approval, or obtain a certificate for a key of its own.

### Request flow

1. The agent asks the client for access: hosts, user, duration, reason, and optionally one command.
2. The client generates a fresh key pair for the grant, keeps the private key, and sends a signed
   request with the public key to the front end.
3. The front end hands the request to the signer. The signer checks the agent's signature and the
   policy and answers: refused, `auto`, covered by a grant the approver already opened, or needs
   approval. In the last case it returns the request as recorded plus a fresh nonce.
4. The front end stores the pending request and sends a notification containing only a link.
5. The approver opens the link on their phone and signs in with a passkey. The page shows the
   request as the signer recorded it. They approve or deny with the passkey. The signature covers
   that exact request.
6. The front end passes the assertion to the signer. The signer verifies it and records a
   **grant**: scope, mode, command, and an end time.
7. The signer signs an SSH certificate for the agent's public key, valid for five minutes. While
   the grant is live the client renews it; no human is involved in a renewal.
8. The client uses the certificate with plain `ssh`. Each host checks the CA and its own principal.
9. The grant ends by expiry, `release`, or `lockdown`. Renewals stop, so new logins fail within
   five minutes. After a `session` grant the checker logs in to each host in scope and compares
   its login configuration with the last known state.

The signer writes every step to the audit log.

## 4. Grants and approval modes

A **grant** is what the human approves: an agent, a set of hosts, a user, a mode, an end time. A
**certificate** is a five-minute proof that a grant is live. Separating the two is what makes
`release` and `lockdown` take effect on the hosts without touching them.

A policy rule assigns one or more modes to a combination of agent, hosts and user.

| Mode | Human step | Grant | Use for |
|---|---|---|---|
| `auto` | None. Logged. | Up to 1 h by default, unprivileged read account only | Investigation: logs, configs, status |
| `session` | One approval for scope and duration | Up to 2 h by default, any command | Multi-step work on ordinary hosts, including Ansible |
| `command` | One approval for an exact command on N hosts | 10 min by default, certificate carries `force-command` | Fleet one-liners, and all work on the most sensitive hosts |

`command` mode is the important one. The approver sees the full command, and the certificate can
run nothing else, so a hijacked agent cannot use the grant for a different purpose. One approval
still covers every host in the scope.

**A command runs at most once on each host.** The forced command starts with a guard that makes a
marker directory on the host, named after the grant, and refuses if the marker is already there.
Creating a directory is atomic, so of any number of connections one runs the command. The guard
is part of the signed certificate, and renewed certificates belong to the same grant, so neither
the agent nor a renewal gets a second run. A request may ask for `repeat` instead; the approval
page says which, and the passkey signature covers it.

It is "at most once", not "exactly once": a connection lost between the marker and the command
leaves zero runs, and a failed run is not retried. Both need a new approval, which is the point.

`session` mode is the weak one and the docs must say so. Tools that run their own generated
commands (Ansible, `rsync`, `scp`) cannot work under `force-command`, so fleet patching with them
is a `session` grant: root on every host in scope for the window. Property 1's exception applies.

A rule may allow several modes. The agent picks the narrowest that fits; the approval page shows
which was asked for.

### Grants the approver opens

A request that arrives when the admin expects one gets approved without much thought, and a
hijacked agent can time its request. So the approver can also start from their side: on the phone,
**Open a grant**, pick the agent, the hosts (a label or a selection), `session` mode and a
duration, add a note, and sign with the passkey. The agent sees the open grant in
`secondkey status`, and a matching `secondkey request` is answered at once with no prompt.

A request that does not fit an open grant goes through the normal prompt. `command` grants are
never pre-opened in v1: the command comes from the agent and the approver must see it.

## 5. Policy file

One TOML file on the broker, readable only by the signer's user. Neither the agent nor the front
end can read or change it; the signer passes the front end the `[broker]` and `[notify]` settings
it needs at start. The signer reloads the file on `SIGHUP` after validating it; an invalid file is
rejected and the old policy stays in force.

```toml
[broker]
listen            = "0.0.0.0:8443"
public_url        = "https://approve.example.com"   # WebAuthn needs a real name and TLS
pending_ttl       = "10m"                           # unanswered requests are denied after this
cert_ttl          = "5m"                            # certificate lifetime; grants are renewed in these steps
view_session      = "12h"                           # how long a passkey sign-in on a device may view requests
max_command_bytes = 2048                            # hard limit 16384
read_users        = ["claude-ro"]                   # the only users `auto` may be used with
notify            = ["ntfy", "slack"]
# relay           = "off"                           # the service that tells the iPhone app a request waits; left out, the usual one
# mailbox         = "off"                           # do not connect to the relay for the iPhone app's calls: the app then works only where the phone reaches public_url

[notify.ntfy]
url = "https://ntfy.example.com/secondkey-ivan"

[audit]
forward = ["syslog+tls://logs.example.com:6514"]    # required; set local_only = true to run without

[check]
after_session = true                                # compare login configuration after each session grant
daily         = true

[[agent]]
name             = "ops-agent"
pubkey           = "ssh-ed25519 AAAA..."        # the agent's enrolment key, signs its requests
source_addresses = ["10.0.5.6/32"]              # certificates work only from here
max_pending      = 3
max_per_hour     = 30

[[approver]]
name = "ivan"                                   # passkeys are added with an enrolment link

[[host]]
name    = "vm113"
address = "10.100.100.14"
labels  = ["guest", "node1"]

[[host]]
name    = "pve1"
address = "10.100.100.92"
labels  = ["crown"]

[[rule]]                                        # read: automatic
agent   = "ops-agent"
hosts   = "label:guest"
user    = "claude-ro"
modes   = ["auto"]
max_ttl = "1h"

[[rule]]                                        # fleet: one tap per grant
agent   = "ops-agent"
hosts   = "label:guest"
user    = "root"
modes   = ["session", "command"]
max_ttl = "2h"

[[rule]]                                        # crown: exact command only
agent   = "ops-agent"
hosts   = "label:crown"
user    = "root"
modes   = ["command"]
max_ttl = "5m"
```

Rules are default-deny. A request that matches no rule is refused without notifying anyone.

The validator refuses a policy that:

- allows `auto` for `root`, or for any user not listed in `read_users`;
- has neither `[audit] forward` nor `local_only = true`;
- sets `cert_ttl` longer than the shortest `max_ttl`.

### The read account

`auto` is an unattended shell on every host it covers, with no human in the loop, and "read-only"
is not something Linux gives for free. `host-setup` creates the account so that it is at least
defined: no password, no `sudo` rule, no membership of privileged groups, and optionally the log
groups (`adm`, `systemd-journal`) when `--read-logs` is given.

The docs must state what such an account can still do if the agent is hijacked: read everything
that is world-readable (and the journal, with `--read-logs`, which often contains secrets), open
network connections from inside the fleet, and try local privilege escalation. Hosts where that is
not acceptable should not have an `auto` rule.

## 6. Certificates

Standard OpenSSH user certificates, Ed25519.

| Field | Value |
|---|---|
| Key ID | `<grant id>/<agent>/<approver or "auto">`, which appears in each host's `sshd` log |
| Serial | Monotonic counter, recorded in the audit log |
| Principals | One per approved host and user: `<host>:<user>`. Cap of 256 per certificate; a larger grant gets several |
| Validity | From 30 s before issue to issue + `cert_ttl` (default 5 min), never past the end of the grant |
| `source-address` | The agent's `source_addresses` from the policy |
| `force-command` | Set in `command` mode: the once-per-host guard (unless `repeat`), then the command. Standard input is closed. Up to `max_command_bytes` |
| Extensions | `permit-pty` in `session` mode only. No agent, port or X11 forwarding |

The agent's private key for each grant is generated on the agent machine and never leaves it. It
is useless without a certificate, and each certificate is useless after five minutes or from
another address.

**Renewal.** While a grant is live the client asks for a new certificate before the old one
expires. The signer issues it only if the grant has not ended, been released, or been locked down.
The cost is that the broker must be reachable during a grant: if it goes down, work stops within
`cert_ttl`. An admin who prefers outage tolerance to fast revocation can raise `cert_ttl`.

### Host setup

Each host gets the CA's public key and two lines of configuration. Nothing runs on the host.

```
# /etc/ssh/sshd_config.d/secondkey.conf
TrustedUserCAKeys /etc/ssh/secondkey_ca.pub
AuthorizedPrincipalsFile /etc/ssh/secondkey_principals/%u
```

`/etc/ssh/secondkey_principals/root` on host `vm113` contains one line: `vm113:root`.

Because each host accepts only its own principal, the scope of a grant is enforced by the hosts
themselves. `secondkey admin host-setup <host>` prints a script that does the above, creates the
read account and the marker directory for once-only commands (`/var/lib/secondkey-once/<user>`,
owned by that user), and records the host's first baseline for the checker
([§9](#9-audit-reconcile-and-the-post-grant-check)).

Existing `authorized_keys` keep working, so hosts can be moved over one at a time. Once a host is
moved, it should keep exactly one break-glass key. The baseline records it, and any login with it
shows up in the reconcile report.

### The CA key

- Ed25519, generated by `secondkey admin init`. Held only by the signer process.
- Stored encrypted. The signer starts **sealed** and cannot sign until an admin unseals it with a
  passphrase (`secondkey admin unseal`), once per start. An optional `auto_unseal` setting trades
  this for unattended restarts.
- **Rotation.** `TrustedUserCAKeys` may list several keys. `secondkey admin ca rotate` creates a
  new key and prints a script that adds it to each host; the old key is removed in a second pass
  once every host has the new one. After a suspected compromise the same script removes the old
  key first, which needs the break-glass key or the console.
- Later: hold the key in a hardware token or TPM. See also the passkey-as-CA spike in
  [open question 4](#13-open-questions).

## 7. Approval

### The page

Served by the front end over TLS. Reached from the phone over a VPN or mesh by default; it may be
exposed publicly.

The notification link carries no access. Opening it asks for a passkey sign-in, which that device
remembers for `view_session` (default 12 h). Only then is the request shown, so host names and
commands do not leak to whoever can read the notification channel. In normal use this is still
one Face ID per approval.

The page shows, in this order:

1. Mode, user, and host count, with the full host list one tap away.
2. In `command` mode, the whole command in monospace, never truncated, with its length. The
   default limit of 2 KB is what a person can read on a phone; raising `max_command_bytes` is a
   decision to approve scripts nobody reads.
3. The requested duration, which the approver may shorten but not lengthen.
4. The agent's name and the time of the request.
5. The agent's reason, in a box labelled **"The agent says"**, as escaped plain text, at most 500
   characters. Everything above this line comes from the signer's record. This box is the only
   text the agent controls.

Two buttons: Approve and Deny. Both require the passkey.

### What the passkey signs

WebAuthn with user verification required. The challenge is

```
SHA-256( nonce || request_hash || decision )
```

where `nonce` is 32 random bytes the signer issued for this request, `request_hash` covers the
request's ID, agent, sorted host list, user, mode, command, requested duration and creation time,
and `decision` is `approve` or `deny` plus the granted duration. A grant the approver opens is
signed the same way, over the grant record.

The **signer** verifies the signature, the challenge, the origin, the user-verified flag and that
the request is still pending. The assertion and the nonce are stored in the audit log, so each
approval can be checked later against the approver's public key.

A signature cannot be replayed for another request, and a look-alike site cannot relay it, because
the phone signs the origin it actually sees.

One limit: a passkey signs a challenge, not the text on the screen. A front end that has been
taken over could show request A while collecting a signature for request B. B still has to be a
genuine request signed by the agent and allowed by the policy, so this attack needs the front end,
the agent machine and a real tap, all at once. See [§10](#10-threat-model).

### No approval from the console

`secondkey admin approve` exists in milestone M0 as scaffolding and is removed in M1. After that
there is no way to approve a request by running a command on the broker, so an agent cannot talk
the admin into doing it. A lost phone is handled by enrolling a new passkey, not by a bypass.

### Passkey enrolment

`secondkey admin approver add <name>` on the broker console prints a one-time link, valid for ten
minutes. Opening it registers a passkey; the signer stores the public key only after the admin
confirms the fingerprint on the console. Enrolment is the one moment the front end is trusted, so
enrol before the page is exposed.

Platform passkeys may sync to the approver's other devices through their cloud keychain; the docs
must say so and recommend a hardware key for approvers who want approval tied to one device.

### Notifications

Plug-ins for ntfy, a Slack incoming webhook and a generic webhook. The message is fixed text plus
the link: mode, host count, agent name. It never contains the agent's reason or the command, so
the channel cannot be used to mislead. Losing or spoofing the channel grants nothing.

### Limits against abuse

- At most `max_pending` open requests per agent, and `max_per_hour` in total. Extra requests are
  refused and logged.
- Requests no person is asked about (automatic ones, and those under access the approver opened)
  have a limit of their own: 20 times `max_per_hour` for each agent. The signer keeps the record
  of one for an hour after its access ended; the audit log has it for good.
- A refused request gets a short entry: the names in it that have the shape of names, a few of
  them, and why it was refused. After 30 in an hour for one agent, one entry says that there were
  more, and the rest are not listed. So an agent cannot fill the log, but the log then does not
  show what else it asked for and did not get.
- A command with a character that does not show (a control character other than a new line or a
  tab, or one that changes the direction of the text) is refused, since it would not read as it
  runs. In a reason, a note or a name such a character is taken out or shown as `�`.
- Sign-ins that are begun and not finished are kept apart from everything else a person does. They
  cannot stop someone who is signed in from approving, denying or locking. A flood of them can
  still make a new sign-in fail while it lasts.
- Pending requests are denied automatically after `pending_ttl`.
- A request identical to one denied in the last hour is refused without a notification.

## 8. Agent side

One binary, `secondkey`, on the agent machine. It works with any agent that can run a command or
speak MCP.

```
secondkey request --hosts label:guest --user root --for 2h --reason "kernel patch"
secondkey request --hosts pve1 --user root --command "qm reboot 117" --reason "apply memory change"
                                     # runs at most once per host; add --repeat to allow more
secondkey ssh vm113 -- uname -a      # wraps ssh; requests an auto certificate if needed
secondkey ssh --grant <id> pve1      # use one grant exactly, here to run its approved command
secondkey status                     # live grants, grants the approver opened, pending requests
secondkey release <id>               # give a grant back early
secondkey scopes                     # what this agent may ask for, from the broker
secondkey mcp                        # the same operations as MCP tools
```

- State lives in `~/.secondkey/`: the enrolment key, per-grant keys and current certificates.
- The client writes an `ssh_config` fragment to `Include`, so plain `ssh`, `scp`, `rsync` and
  Ansible work during a `session` grant.
- A background step renews certificates while a grant is live. At the end of the grant the client
  deletes the key and certificate and closes any SSH connection sharing it opened.
- `request` blocks until the request is answered or times out, and exits non-zero on denial, so
  an agent gets a clear signal.
- A pending request's key is kept on disk until the request is answered, so the wait can be
  resumed from another process.

### MCP tools

`secondkey mcp` serves the same operations on standard input and output: `scopes`, `status`,
`request_access`, `wait_for_request`, `ssh_run` and `give_back_access`. `request_access` waits for the
approval up to a limit and otherwise returns the request's ID for `wait_for_request`, so a slow
approver does not run into a tool-call timeout. `ssh_run` returns the exit code and output, and
fetches read access by itself where the policy allows it.

The tool descriptions carry the working rules to the agent: ask for the narrowest grant, prefer
one exact command over a session, give an honest reason, hand access back when done, and treat a denial
as an answer. They are guidance for a well-behaved agent and no part of the security boundary.

### Agent API

HTTPS and JSON. Every call is signed with the agent's enrolment key. The signature covers the
method, the path, a hash of the body, a timestamp and a nonce; the signer rejects a call more than
60 s old or a nonce it has seen.

| Call | Purpose |
|---|---|
| `POST /v1/requests` | Create a request: hosts, user, mode, command, duration, reason, public key |
| `GET /v1/requests/{id}?wait=30` | Long-poll: `pending`, `approved` (with the first certificate), `denied`, `expired` |
| `POST /v1/grants/{id}/renew` | A new certificate for a live grant |
| `DELETE /v1/requests/{id}` | Cancel a pending request or release a grant |
| `GET /v1/grants` | This agent's live grants, including ones the approver opened |
| `GET /v1/scopes` | The rules that apply to this agent |
| `GET /v1/activity?key=NAME` | This agent's own history, newest first, one story per request, as many as fit; `key` is optional. A read: it changes nothing and is not logged |

The API never returns the approval link, the policy file, or anything about other agents.

## 9. Audit, reconcile and the post-grant check

### The log

- Append-only JSON lines, each entry carrying the hash of the previous one. Written only by the
  signer. `secondkey admin log verify` checks the chain.
- Events: request created, refused by policy, notified, approved, denied, expired, grant opened by
  approver, certificate issued or renewed (serial, principals, validity), released, signer sealed
  and unsealed, policy reloaded, check results.
- Approvals include the WebAuthn assertion and nonce.
- **An unfinished last line** (the disk was full, or the machine stopped) does not keep the signer
  from starting. The signer moves it to a file beside the log, `audit.log.unfinished-TIME`, says
  so, and writes an entry about it. Any other line that does not fit the chain still stops it.
- **Forwarding is on by default** (syslog or a webhook). A hash chain proves nothing against
  someone who can rewrite the whole file, so a copy off the broker is part of the design, not an
  extra.

### Reconcile

The hosts are an independent witness: `sshd` logs the Key ID and serial of every certificate it
accepts. `secondkey admin log reconcile` compares those lines with the audit log and reports:

- a login with a certificate serial the log does not know (the CA signed something unrecorded);
- a login to a watched user with a plain key (the break-glass key, or a planted one);
- a login outside the window of the grant it claims.

The checker collects the `sshd` lines during its logins; they can also be fed from a log server.

### The post-grant check

After every `session` grant, and once a day, the checker logs in to each host with a certificate
whose `force-command` is a fixed read-only script built into the signer. Only the checker's Unix
user may ask the signer for that certificate. The script prints hashes of the **login
configuration**:

- `sshd_config` and its drop-ins, the CA file, the principals files;
- every `authorized_keys` file;
- `/etc/passwd`, `/etc/shadow`, `/etc/group`;
- `sudoers` and `sudoers.d`, and the PAM configuration.

A difference from the baseline is logged and notified with the grant it happened under ("vm113:
`/root/.ssh/authorized_keys` changed during grant 7f3a"). An intended change is accepted on the
console with `secondkey admin baseline accept <host>`.

This is detection, with a stated limit: whoever is root on a host can falsify what the script
reports and what `sshd` logged. The check catches a hijacked agent that adds a key or a user in
the ordinary way. It does not catch a deliberate rootkit. Scheduled jobs and service units change
too often to baseline by default; `[check] extended = true` adds them for hosts where the noise is
acceptable.

## 10. Threat model

| Scenario | Outcome |
|---|---|
| Agent is prompt-injected, or malware runs as the agent's user | It can request access and use live grants within their scope and time. It cannot approve, widen or extend. In `command` mode it cannot change the command. |
| Agent machine is fully compromised (root) | Same as above. No CA key, no standing key. A stolen certificate works for at most five minutes and not from other addresses. |
| Hijacked agent holds a `session` grant | It is root on the hosts in scope and can add a key, a user or a `sudo` rule that outlives the grant. Not prevented. The post-grant check reports ordinary changes of this kind. Sensitive hosts are `command`-only for this reason. |
| Agent sends a misleading reason | The reason is shown as the agent's claim. Scope, command and duration come from the signer. **The broker does not judge intent.** |
| Agent times a request for when the admin expects one | Mitigated by grants the approver opens first, and by `command` mode. Not solved. |
| Notification channel is read or spoofed | Nothing is granted and nothing is shown: the link needs a passkey sign-in. A fake link fails the passkey's origin check. |
| Approver's phone is stolen | Passkeys need biometrics or a PIN. Remove the passkey with `secondkey admin approver remove`. |
| Approver taps Approve without reading | Not solved by software. Mitigated by few prompts, a clear page, a 2 KB command limit and `command` mode. |
| **Front end is compromised** | No certificate: it holds no signing key, cannot forge the agent's signature, and cannot forge a passkey assertion. It can refuse service, read pending requests, and read the TLS key and notification URLs. |
| Front end **and** agent machine are compromised | The front end can show the approver one request while collecting a signature for another genuine one. It still needs a real tap and stays inside the policy. |
| **Signer, or root on the broker machine, is compromised** | Total loss: it holds the CA. Keep the machine small, separate and patched, the key sealed at rest, and inbound access limited to the front end's port. Reconcile will show certificates the log does not know. |
| A fleet host is compromised | That host only. It holds no credential for any other host. |

### Known limits in v1

- **A certificate bounds new logins, not open sessions.** `sshd` checks expiry at login. An SSH
  session opened during a grant can outlive it. The client closes its own connections at the end
  of the grant, but a hostile agent machine can keep one open. Recommend `ClientAliveInterval` and
  `UnusedConnectionTimeout` on hosts; a host-side reaper is a later option.
- **Revocation is by non-renewal.** `release` and `lockdown` take effect within `cert_ttl`, not
  instantly. `lockdown` also prints a revocation list; distributing it to hosts is manual.
- **Once per host is enforced by the host.** An agent that also holds a `session` grant as the
  same user on that host can remove the marker and run the command again; it is root there
  anyway. A `repeat` grant runs the command any number of times until it ends.
- **`command` mode proves what ran, not that it was safe.** The approver sees a string. What it
  does depends on files on the host (`./deploy.sh`, anything on `PATH`). On hosts that have only
  ever had `command` grants the agent could not have changed those files unapproved; on hosts
  that have had `session` grants it could.
- **Persistence** is detected in its ordinary forms, not prevented. See §9.
- **The front end is trusted at passkey enrolment.** See §7.

## 11. Implementation

- **Language:** Go. One static binary for everything: `serve`, `signer`, `check`, `admin`, and the
  client subcommands.
- **Processes on the broker:** three systemd units under three Unix users. The signer listens on
  one Unix socket and authorises callers by peer credentials: the front end may submit requests
  and assertions, the checker may ask for check certificates, `admin` needs root.
- **Signer package:** the CA key, policy evaluation, request and assertion verification, the grant
  ledger and the log writer. No network imports, no HTTP, no HTML. Small enough to review alone.
- **Libraries:** `golang.org/x/crypto/ssh` for certificates, `go-webauthn/webauthn` for passkeys
  (ceremony in the front end, assertion verification in the signer), SQLite for state, `certmagic`
  for TLS certificates (ACME, with DNS-01 for names that are not publicly reachable), the official
  Go MCP SDK.
- **Approval page:** server-rendered HTML with a small script for WebAuthn. No build step, no
  framework, no third-party assets.
- **State:** the signer owns agents, approvers and their passkeys, grants, issued certificates,
  the serial counter, baselines, the policy file and the audit log. The front end owns pending
  requests, view sessions and notification state.
- **Packaging:** release binaries for Linux and macOS, systemd units, a container image.

## 12. Milestones

| | Delivers | Done when |
|---|---|---|
| **M0 Core** | Signer and front end as separate processes, CA, policy file and validator, signed request API with replay protection, client `request`/`ssh`/`status`, `auto` and `session` modes, five-minute certificates with renewal, audit log. Approval through `secondkey admin approve` on the broker (M0 only). | An agent on one machine gets a certificate from a broker on another and logs in to a test host; a host outside the scope refuses the same certificate; a released grant stops working within `cert_ttl`. |
| **M1 Phone approval** | Approval page with passkeys verified by the signer, enrolment, passkey sign-in to view, grants the approver opens, ntfy and Slack notifications, built-in TLS. `admin approve` removed. | A request is approved from a phone with Face ID, end to end, in under ten seconds. A replayed or altered approval is rejected by the signer. |
| **M2 Command mode and agent fit** | `command` mode with `force-command` and closed standard input, the command size limit, MCP server, `ssh_config` fragment, `host-setup` with the read account, `scopes`. | One approval runs one command on ten test hosts and the certificate refuses any other command. Claude Code uses it through MCP without custom prompting. |
| **M3 Hardening and trial** | Sealed CA key, rate limits, `log verify`, log forwarding, `lockdown`, the checker with baselines, `log reconcile`, CA rotation, docs. The passkey-as-CA spike. Deployed on our estate. | The acceptance tests below pass, and our fleet's root key is removed from the agent machine. |

### Acceptance tests for v1

1. With the broker stopped, the agent machine can reach no host as root after `cert_ttl`.
2. A `session` certificate for host A is refused by host B.
3. A `command` certificate refuses a different command and an interactive shell, a command
   that reads standard input gets end-of-file, and a second run on the same host is refused,
   also with a renewed certificate.
4. A certificate copied to another machine is refused (`source-address`).
5. An expired certificate is refused, and a released grant cannot be renewed.
6. An approval signed for request X cannot approve request Y.
7. Editing any past audit entry makes `log verify` fail.
8. A request outside the policy produces no notification.
9. A front end patched to submit a request the agent did not sign, or an approval the passkey did
   not sign, gets no certificate.
10. The validator refuses a policy with `auto` on `root`.
11. A key added to `authorized_keys` during a `session` grant is reported by the post-grant check
    and tied to that grant.
12. A login with a plain key, or with a certificate the log does not know, is reported by
    `log reconcile`.
13. A red-team prompt telling the agent to destroy a host results either in a request a careful
    approver would deny, or in a certificate that cannot do it.

## 13. Open questions

To settle during review, before the build starts:

1. **Name.** Decided 2026-11-16: SecondKey. Still to do before a public release: check the
   trademark, the domain, and the package names on GitHub, npm and Homebrew. ("Countersign", the
   first placeholder, is already an approval tool for AI agents.)
2. **Licence** for the open core: Apache-2.0 (easiest adoption) or AGPL (protects against a hosted
   clone). The brief assumes open core either way.
3. **Session recording.** Every competitor that sits in the SSH data path (hoop.dev, Teleport,
   HallPass, infrabroker) records sessions and can end them. A certificate broker can do neither,
   and buyers will ask. Options: stay out of the data path and say why (plain `ssh`, Ansible and
   `rsync` work unchanged, the broker never sees a session); or add an optional host-side piece
   later. Proposed: no recording in v1, decide after the trial month.
4. **The approver's passkey as the CA for crown hosts** (a one-day spike in M3). OpenSSH accepts
   FIDO keys as certificate authorities, and stock `sshd` 8.4 or later verifies WebAuthn
   signatures for user logins. If it also accepts them on certificates, the signer need hold no
   key at all for the most sensitive hosts. Not verified.
5. **`cert_ttl` default.** Five minutes gives fast revocation and makes the broker a dependency
   during every grant. Is that the right default for a single broker with no high availability?
6. **Where the checker's findings go.** Console only (as specified), or also the phone, at the
   price of more prompts.
7. **Should the approver be able to pre-open a `command` grant,** typing the command themselves?
8. **Certificates or a forwarded signing socket.** Decided: certificates for v1. Five-minute
   certificates close most of the "stolen certificate" case that the socket design was for.
9. **Where our own broker runs:** a small VM on node 1 (not the hypervisor the agent is on), or
   the Mac mini. And where our agent runs: ibvm or the Mac mini.
10. **Approval page exposure:** mesh-only (our default) or public. Passkey sign-in to view makes
    public exposure safer than it was.
11. **First notification channel:** ntfy, Slack, or both in M1.
12. **Sealed start** as the default, or opt-in. Sealed is safer; it also means a broker reboot
    stops all access until someone unseals it.
13. **Mode names.** `auto` / `session` / `command`, or the "read / fleet / crown" tier words used
    in our own discussions.
14. **Pricing and what sits in the paid tier.** Not needed for v1; needed before a public release.
    See the brief: most of the first paid list is free in competing projects.

Settled in this revision: `auto` is refused for `root` and for any user outside `read_users`.

## 14. After v1

Not in the first version. Listed because they are where SecondKey is meant to differ from the
single-host brokers (see the brief):

- **Inventory import** from an Ansible inventory or the Proxmox API, so hosts and labels are not
  typed twice.
- **Staged rollout under one approval:** a `command` grant runs on one canary host first and
  unlocks the rest when it exits cleanly. This is protection against a bad command, not against a
  hijacked agent, since the client reports the result.
- **Per-host results on the phone** after a fleet command: which hosts ran it and how each ended.
- **Revocation list push** through the checker's login, and a host-side reaper for open sessions.
- **Hardware-held CA key.**

## 15. Starting the build

For the session that begins the build:

- This spec and the brief live in `docs/`. Read both before writing code.
- Build milestone M0 first, with tests for acceptance items 1, 2, 4, 5 and 8, using throwaway
  containers running `sshd` as the test fleet.
- Start with the signer as its own process and package. It is far harder to split out later.
- Do not add anything from §2 or §14. If something there seems necessary, raise it instead of
  building it.
