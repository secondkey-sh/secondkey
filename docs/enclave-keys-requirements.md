# SecondKey — enclave keys: requirements

**Status:** requirements as written on 2026-11-19, before anything was built. Phase A now exists
as a working prototype: see [how it works today](enclave-keys.md) and the
[spike results and what is built](enclave-keys-prototype.md). Spike S1 passed, so the feature
stands. Three things turned out differently from what is written below:

- **E-A5** (other programs of the same user must not reach the secret) is met by running the
  local agent as a system service under its own account, not by a hardened signed build.
- **Keys are made by the local agent, not by the command the user runs** (E-K1), because the chip
  ties a key to where it was made.
- **E-R9** (change the secret after every grant) is not possible: S3 found no way to do it.

Added on 2026-11-20, after a review: section 5.6, what the agent machine checks for itself
(E-V1 to E-V7). E-R3 now also names the agent's reason.

**Companion:** [first-version spec](spec-v1.md) (referred to as "the spec"), [product brief](product-brief.md).

---

## 1. The idea

Today SecondKey gives the agent machine a five-minute SSH certificate after a passkey approval.
This adds a second kind of access, beside certificates:

- The agent machine holds a **long-lived SSH key inside its Secure Enclave**. The key can't be
  copied off the machine.
- The chip refuses to use the key without an **unlock secret**, and that secret is not kept on the
  agent machine.
- The unlock secret is released to the agent machine **only after a passkey approval on the
  phone**, for a set time. A local agent holds it in memory, signs SSH logins with it, and forgets
  it when the time is up.

It works like Touch ID on the Mac, except the finger is on a phone anywhere in the world: Face ID
on the phone approves the request, and the approval unlocks the key in the Mac's chip.

### Why add it

| | Certificates (today) | Enclave keys (this document) |
|---|---|---|
| Host setup | `sshd` trusts a CA: two config lines per host | One line in `authorized_keys`. No `sshd` change |
| Works with pfSense, appliances, GitHub, GitLab | No: they need OpenSSH certificate support | **Yes**: anything that accepts a public key |
| Signer or broker machine is taken over | **Total loss**: it holds the CA | The attacker gets unlock secrets, which do nothing without the agent machine's chip |
| Broker is down during a grant | Access stops within `cert_ttl` (5 min) | The grant keeps working until its end time |
| Scope of one approval | Any subset of hosts, or one exact command | **Every host the key is installed on.** No `command` mode |
| Revoking a live grant | The broker stops renewing: enforced | The broker tells the local agent to forget: **cooperative** |
| Root-level malware on the agent machine during a grant | Holds a certificate for at most 5 min | Can capture the unlock secret and keep using the key **on that machine** until the key is rotated |
| Agent machine | Any OS | macOS on Apple hardware in v1 |

Enclave keys are a second mode, not a replacement. Certificates stay the stronger tool wherever
hosts support them, and `command` mode stays the right tool for the most sensitive hosts.

### What "the agent machine holds nothing that lasts" becomes

The spec's property 1 changes for this mode, and the docs must say so: the agent machine holds a
key that lasts, and cannot use it. Whoever controls the machine can ask for an unlock and can use
the key while a grant is live. Without root they cannot use it after the grant ends. The key never
works from any other machine.

## 2. Terms

| Term | Meaning |
|---|---|
| **Enclave key** | A P-256 private key created in the agent machine's Secure Enclave with an access rule that requires an application password. Named in the policy, for example `fleet` |
| **Unlock secret** | The application password for one enclave key: 32 random bytes. The agent machine never stores it |
| **Key grant** | An approved time window during which the local agent holds one key's unlock secret. The counterpart of a `session` grant |
| **Local agent** | A process on the agent machine that speaks the `ssh-agent` protocol on a Unix socket and signs with enclave keys that are unlocked |

## 3. Scope

**Phase A** (the first release of this feature): the signer holds each unlock secret, sealed, and
releases it after verifying a passkey approval. The existing approval flow is unchanged apart from
what the approver sees and what the challenge covers.

**Phase B** (later, after its own spike): the unlock secret is derived on the phone by the passkey
itself (WebAuthn PRF extension), so the broker stores only ciphertext and never sees a secret.
Phase A's message format must not rule this out ([E-R4](#52-releasing-the-unlock-secret)).

Out of scope:

- Agent machines without a Secure Enclave. A TPM-backed equivalent for Linux is a later question.
- Limiting one key grant to fewer hosts than the key is installed on, in Phase A (see [§8](#8-later)).
- `command` mode for enclave keys. A plain key cannot carry `force-command` per approval.
- Replacing or removing the certificate modes.

## 4. Spikes before any build

Each spike is a throwaway program and a short written result. **S1 decides whether the feature
exists.** Do S1 to S3 before writing product code.

| | Question | Pass means |
|---|---|---|
| **S1** | Can a Secure Enclave P-256 key be created with an application-password access rule, and used for signing by a program that supplies the password itself, with no dialog? | Signing works with the right password and fails with a wrong one or none, with user interaction disabled |
| **S1a** | Does S1 hold in every situation the agent runs in: a process started from an SSH session, a background service (`launchd` agent), with the screen locked, and after a reboot once the user has logged in? | Works in all four, or we know exactly which data-protection setting each needs |
| **S1b** | What must the binary be for this to work: unsigned, ad-hoc signed, or Developer ID with specific entitlements? | A written answer, and a build that a second Mac can run |
| **S2** | What happens on repeated wrong passwords: nothing, a delay, or a lockout? | A measured answer. It decides whether a lockout can be used to deny service |
| **S3** | Can the password of an existing key be changed without changing its public key? | If yes, [E-R9](#52-releasing-the-unlock-secret) becomes a requirement and closes the biggest gap in the comparison table |
| **S4** | Can a hardened, signed local agent keep the secret from another process of the same user (no debugger attach, no memory read without root)? | A test program run as the same user fails to read it |
| **S5** (Phase B) | Do passkeys on iOS Safari, and in 1Password, return a PRF output we can use as a key? | A demo page that derives the same 32 bytes on each sign-in |

If S1 fails, stop and record why. The fallback worth evaluating is a passphrase-encrypted key file
whose passphrase is the unlock secret: same flow, but the key file can be copied.

## 5. Requirements

"Must" is required for Phase A. "Should" is wanted and may slip.

### 5.1 Key creation and enrolment

- **E-K1.** `secondkey key create <name>` on the agent machine must create the enclave key and a
  fresh random unlock secret, and print the SSH public key line (`ecdsa-sha2-nistp256`, the plain
  type, not `sk-`).
- **E-K2.** The unlock secret must reach the signer encrypted to a key the signer published for
  this purpose, and must then be erased on the agent machine. It must never be written to the
  agent machine's disk, a log, or the terminal.
- **E-K3.** A new key must not be usable for grants until an approver confirms it with a passkey,
  on a page that shows the key's name, the agent, and the public key fingerprint.
- **E-K4.** The signer must store unlock secrets under the same sealing as the CA key (spec M3).
  The front end must never see one in clear.
- **E-K5.** `secondkey key rotate <name>` must create a new key and secret, and report which hosts
  still list the old public key. `secondkey key delete <name>` must remove the key from the chip.
- **E-K6.** The key's access rule must make it usable only on this device, and usable while the
  screen is locked (set by the result of S1a).

### 5.2 Releasing the unlock secret

- **E-R1.** A key grant is requested like any other: `secondkey unlock <key> --for 2h --reason "…"`,
  and the MCP tool `request_access` with the key's name. The request is signed with the enrolment key.
- **E-R2.** Every request must carry a fresh one-time public key generated by the local agent for
  that request. The signer encrypts the unlock secret to it. The private half must exist only in
  the local agent's memory and be erased after use.
- **E-R3.** The passkey challenge must cover, in addition to the spec's fields: the mode, the key's
  name and fingerprint, and the one-time public key from E-R2. An approval for one request must not
  release a secret to a different recipient. It must cover everything the approval page shows of
  the request, the agent's reason included, written so that text in one field cannot pass for
  another.
- **E-R4.** The release message must be "ciphertext for the one-time key, plus the grant record",
  with no assumption about who produced the ciphertext, so that Phase B can produce it on the phone.
- **E-R5.** The signer must release a secret only after it has verified the agent's signature, the
  policy, and the passkey assertion itself, exactly as it does before signing a certificate.
- **E-R6.** Grants the approver opens from the phone (spec §4) must work for keys: "Open a grant",
  pick the agent and the key, a duration, and sign. The local agent picks the grant up without a
  prompt. This is the normal way to start a working day remotely.
- **E-R7.** The policy must set a maximum duration per key, and may forbid key grants for a key
  altogether outside approver-opened grants.
- **E-R8.** Key grants must never be issued in `auto` mode. The validator must refuse such a policy.
- **E-R9.** (Only if S3 passes.) The unlock secret must be changed at the end of every grant, so a
  secret captured during one grant is useless afterwards.

### 5.3 The local agent

- **E-A1.** `secondkey agent` must serve the `ssh-agent` protocol on a Unix socket readable only by
  its user, and list only keys that are unlocked now.
- **E-A2.** It must hold an unlock secret only in memory, locked against swapping, and erase it
  when the grant ends, on `secondkey release`, on `lockdown`, and when the process exits.
- **E-A3.** The end of a grant must be measured with a clock that does not jump when the wall clock
  is changed or the machine sleeps. Time asleep counts against the grant.
- **E-A4.** It must poll the broker while a grant is live and forget the secret within 60 s of a
  revoke or lockdown. If the broker has been unreachable for longer than `offline_grace` (policy,
  default: until the grant's end), it must forget the secret.
- **E-A5.** The binary must be built so that another process of the same user cannot read its
  memory or attach a debugger (result of S4), and it must refuse to start in a build that isn't.
- **E-A6.** It must never show a dialog, and must work with the screen locked and when started from
  an SSH session.
- **E-A7.** The generated `ssh_config` fragment must point the key's hosts at the local agent's
  socket with `IdentitiesOnly yes`, so plain `ssh`, `scp`, `rsync`, `git` and Ansible work during a
  grant and fail cleanly outside one.
- **E-A8.** It should report each signature to the broker's audit log (time, key, and the
  destination if the client supplied it). This is best effort: a hostile agent machine can
  suppress it, and the hosts' own logs are the witness that counts ([E-H3](#55-hosts-audit-and-checks)).
- **E-A9.** `secondkey status` must show each key: locked, or unlocked with the time left.

### 5.4 The approval page

- **E-P1.** A key request must be shown as its own kind, not as a `session` request: "Unlock key
  **fleet** on **mac-mini** for **2 h**".
- **E-P2.** The page must state what the key opens, from the policy: the number of hosts, the full
  list one tap away, and the login users. It must say in plain words that the approval covers all
  of them and cannot be narrowed.
- **E-P3.** The approver may shorten the duration, not lengthen it, as in the spec.
- **E-P4.** The Grants page must show live key grants with Revoke, and must say that revoking asks
  the agent machine to forget the secret and takes effect only if that machine obeys.

### 5.5 Hosts, audit and checks

- **E-H1.** `secondkey admin host-setup --key <name>` must print the `authorized_keys` line for a
  host, with `restrict,pty` by default, adjustable in the policy. The line names no addresses:
  the key cannot leave the chip, so only that Mac can use it, from wherever it is.
- **E-H2.** The policy must record which hosts and users each key is installed for, and may
  name other users for single hosts. The approval
  page (E-P2) and the checks below read it.
- **E-H3.** `log reconcile` must report any login with an enclave key's fingerprint that falls
  outside every live grant for that key. This is how a captured secret or an agent that ignored a
  revoke is found, so it is part of the feature, not an extra.
- **E-H4.** The post-grant check (spec §9) must run after every key grant, as it does after a
  `session` grant.
- **E-H5.** The audit log must record: key created, confirmed, rotated, deleted; secret released
  (grant, recipient key, approver, assertion); grant ended, released or revoked; and each
  signature the local agent reported.

### 5.6 What the agent machine checks for itself

The broker is not trusted to say that an approval happened, or to describe the servers.

- **E-V1.** The local agent must unlock a key only after it has verified a passkey signature
  itself, against a list of passkeys that it keeps and that the broker cannot change.
- **E-V2.** The signature must be for this unlock. For the agent's own request: the same request,
  key, fingerprint, reason, servers, users and one-time key. For an unlock the approver starts:
  this agent and key, and not older than the unlock is long. How long, which servers and which
  users must be taken from the signed text, never from what the broker says beside it.
- **E-V3.** A passkey may be put on the list only after a person at the Mac has compared its code
  with the one the approver's device shows. The broker may be told what is on the list, to show it.
- **E-V4.** An unlocked key must sign only SSH login requests, and only as a user the approval
  names. Where the approval names users by server, only as a user it names for the server the
  login is for, which the agent works out as for an unlock for some servers (E-V6).
- **E-V5.** Every key name, server name, address, port, user and id in a reply from the broker
  must be checked for shape before it is stored, written into `ssh`'s configuration or used in a
  path. An id must never name a folder outside the agent machine's own. The agent's copy of a
  key's public key must win over the broker's.
- **E-V6.** The local agent must remember the host keys it first saw for each server, and must
  not accept a host key it knows under one name as another server's.
- **E-V7.** An unlock the agent refuses must be reported to the broker with one of a fixed set of
  reasons, must end the grant, and must be in the audit log.

### 5.7 A key for a cloud account

A key may keep an access key for an AWS account instead of logging in to servers. Such a key is
marked only by what an approval already signs: the one user `aws`, and servers named
`aws-<account number>`.

- **E-C1.** The access key must be stored only encrypted to a second key in the chip, under the
  same unlock secret as the key, so that it opens only on this machine and only during an
  unlock. The broker must never receive it, encrypted or not.
- **E-C2.** The local agent must hand out credentials only under an approval whose signed text
  is for a cloud key and names the account that AWS itself said the access key belongs to.
  Such an approval must sign no SSH login, and an approval for servers must give no credentials.
- **E-C3.** A program must be handed only credentials that end by themselves, never the access
  key. They must end no later than the unlock, except where AWS's shortest time (15 minutes) is
  longer. The local agent must forget them when the key locks.
- **E-C4.** The address the local agent asks must be built from its own record, never from the
  broker, and a redirect must not be followed.
- **E-C5.** Only the programs that may use the unlocked key for a login, by the process tree,
  may be handed credentials.
- **E-C6.** Each time a program is handed credentials, the broker must be told, for the audit
  log.
- **E-C7.** The pages, the app and the docs must say that handed-out credentials can be copied
  and that a copy outlasts a lock.

A key may keep a person's sign-in to Microsoft for an Azure tenant in the same way. It is marked
by the one user `azure`, and servers named `azure-<tenant id>`. E-C1 to E-C7 hold for it, with
the sign-in in place of the access key, tokens in place of credentials and the tenant in place
of the account, and with these beside them:

- **E-C8.** The sign-in must be made in the person's browser at Microsoft, and traded for by
  the local agent alone: what the command or the app carries must be of no use without a secret
  the local agent keeps. A sign-in not yet stored must be kept only in the local agent's memory,
  and forgotten after half an hour.
- **E-C9.** A token must be handed out only when Microsoft's answer names the tenant and the
  person that this machine wrote down at the sign-in. A sign-in in another tenant than the key
  is declared for must not be stored.
- **E-C10.** Microsoft sets how long a token works, about an hour, and E-C3's "no later than
  the unlock" does not hold for it. The pages, the app and the docs must say so.
- **E-C11.** What `az` asks on this machine for its tokens must listen only on the loopback
  address, only while the command runs, and must answer only a request that carries a secret
  made for that run.

A key may keep an API token for a DigitalOcean team. It is marked by the one user
`digitalocean`, and servers named `digitalocean-<team id>`. DigitalOcean gives nothing that
ends by itself in trade for a token, so nothing is handed out at all. E-C1, E-C4 and E-C5 hold
for it, with the token in place of the access key, and these stand in place of the rest:

- **E-C12.** No program must be handed the token, or anything made from it. The local agent
  must make each call to DigitalOcean itself, only for a path of DigitalOcean's API that the
  program names, and hand back only the answer.
- **E-C13.** The local agent must make a call only under an approval whose signed text is for
  a cloud key and names the team that DigitalOcean itself said the token is for. Such an
  approval must sign no SSH login, and an approval for servers or another cloud must make no
  call. A token for another team than the key is declared for must not be stored.
- **E-C14.** The local agent must forget the token when the key locks, and no call must be
  made after that.
- **E-C15.** What a command calls on this machine in place of DigitalOcean must listen only on
  the loopback address, only while the command runs, and must pass on only a call that carries
  a secret made for that run.
- **E-C16.** The broker must be told that the key is in use at the first call under an unlock,
  and then no more often than once a minute, for the audit log.
- **E-C17.** The pages, the app and the docs must say that the program gets no token but gets
  the answers, that an answer may hold a secret of its own which outlasts a lock, that one
  unlock covers everything the token may do in the team, and that calls are not recorded one
  by one.

### 5.8 A key that signs files

A key may sign files instead of logging in to servers. Such a key is marked only by what an
approval already signs: the one user `sign`, and servers named `sign-<namespace>`.

- **E-S1.** Under an unlock of such a key the local agent must sign only what OpenSSH has a
  key sign for a file (the `SSHSIG` form), and only for a namespace the approval's signed text
  names. It must sign no SSH login.
- **E-S2.** Under an unlock for servers or for a cloud account the local agent must sign no
  file.
- **E-S3.** The key must not be offered to `ssh`, written into `ssh_config`, installed or
  checked on a server.
- **E-S4.** Only the programs that may use the unlocked key, by the process tree, may have a
  file signed.
- **E-S5.** Each signature must be reported to the broker for the audit log, with the
  namespace.
- **E-S6.** What is written must be a signature `ssh-keygen -Y verify` accepts, so that
  checking needs no SecondKey.
- **E-S7.** The pages, the app, the command and the docs must say that an unlock is for a time
  and not for a file, that the approver is not shown the files, that a signature cannot be
  taken back, and that the key cannot be backed up.

## 6. Threat model: what changes

| Scenario | Outcome with enclave keys |
|---|---|
| Agent is prompt-injected, or malware runs as the agent's user | It can ask for an unlock and use the key while a grant is live, on every host the key is installed on. It cannot read the secret (E-A5), so it has nothing after the grant ends |
| Agent machine is fully compromised (root) | During a grant it can capture the unlock secret, then use the key on that machine with no further approval until the key is rotated. Not prevented unless S3 passes. Detected by E-H3. It still cannot move the key to another machine |
| The agent machine's disk is copied, or the machine is stolen while locked | Nothing usable: no secret on disk, and the key is in the chip |
| Front end is compromised | It relays ciphertext it cannot read. It can refuse service |
| **Signer, or root on the broker, is compromised** | It holds unlock secrets (Phase A). They are useless without the agent machine's chip. **No longer a total loss for hosts reached only by enclave keys.** It can still deny service and forge audit entries |
| Broker **and** agent machine are compromised | Full use of every key, with no approval |
| Approver revokes a live grant | Works if the agent machine obeys (E-A4). A hostile one keeps the secret until the grant's original end, or longer if it has root |
| The phone is lost | Unchanged from the spec in Phase A: enrol a new passkey. In Phase B a key whose every passkey is lost is dead and must be rotated |
| Wrong passwords are sent to the chip on purpose | Depends on S2. If the chip locks out, a process on the agent machine can deny service |

Known limits to state in the docs:

- **One approval opens every host the key is on.** Narrower scope means more keys (for example
  `fleet` and `crown`), each with its own approval.
- **Open SSH sessions outlive the grant,** as with certificates.
- **Revocation is cooperative.** Hosts where that is not acceptable should use certificates, or
  `command` mode.

## 7. Acceptance tests

1. With no grant live, `ssh` to a host that lists the key fails, and the local agent lists no key.
2. After a passkey approval, `ssh`, `scp`, `git push` and an Ansible run work with no further
   prompt, from a process started over SSH and with the screen locked.
3. At the end of the grant the next login fails, and the secret is gone from the local agent.
4. Changing the wall clock forward or back does not extend a grant.
5. A second process of the same user cannot read the secret from the local agent (S4's test).
6. The enclave key's files and a full copy of `~/.secondkey/`, moved to another Mac, cannot sign.
7. A front end patched to replace the one-time public key in a request gets no secret: the passkey
   signature no longer matches (E-R3).
8. An approval for key `fleet` cannot release the secret for key `crown`.
9. Revoke from the phone makes the next login fail within 60 s on a cooperating agent machine.
10. A login with the key outside any grant is reported by `log reconcile`.
11. The validator refuses a policy that allows a key grant in `auto` mode.
12. A host that does not support SSH certificates (test: a stock pfSense) accepts a login during a
    grant and refuses one outside it.
13. With the signer's whole state copied to another machine, and no access to the agent machine,
    no host can be reached with any enclave key.

## 8. Later

- **Phase B: the secret comes from the phone.** The passkey derives a key with the WebAuthn PRF
  extension, the browser unwraps the unlock secret and encrypts it to the one-time key, and the
  broker stores only wrapped copies, one per passkey. The signer then holds neither a CA nor a
  usable secret for these hosts. Needs S5, a ceremony for adding a second passkey, and an answer
  for losing all of them.
- **Narrowing a key grant to some hosts.** OpenSSH tells an agent which host a signature is for
  (the `session-bind` extension behind `ssh-add -h`). A local agent that knows the hosts' keys
  could refuse the rest, so one approval could name hosts. It needs host keys in the policy, which
  also closes the spec's open gap on how the agent machine verifies hosts.
- **The enrolment key in the Secure Enclave,** with no password, so it cannot be copied either.
- **A TPM-backed equivalent** for Linux agent machines.

## 9. Open questions

1. **Names.** "Enclave key", "key grant" and `secondkey unlock` are placeholders.
2. **One local agent or two.** Should the same process also serve certificate grants, so the agent
   machine has a single socket for everything?
3. **Swift or Go.** The client is Go; the Secure Enclave calls need Apple's frameworks. A small
   signed helper, or cgo? S1b will inform this.
4. **Default `offline_grace`.** Until the end of the grant (work survives a broker outage), or
   short (revocation is firmer)?
5. **Does the brief change?** "No standing credentials" becomes "no usable standing credentials"
   for this mode, and "works with hosts that can't do certificates" becomes a selling point.
6. **Our own estate.** Which hosts get keys instead of certificates: both pfSenses, GitHub and
   GitLab pushes, and anything else we would rather not reconfigure?
