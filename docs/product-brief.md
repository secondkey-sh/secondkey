# SecondKey — product brief

**Status:** draft for review, 2026-11-16. Revised the same day after an architecture and competitor
review. A prototype of milestones M0 and M1 exists (see the README).
**Companion:** [first-version spec](spec-v1.md), [architecture diagram](architecture.drawio.png).
**Added 2026-11-19:** a second mode, [enclave keys on a Mac](enclave-keys.md), is now the focus of
the prototype. For that mode "no standing credentials" reads "no usable standing credentials": the
agent machine holds a key that lasts, in its chip, and cannot use it without an approval. It needs
no change on the hosts beyond one `authorized_keys` line, so it also covers hosts that cannot use
certificates. The rest of this brief was written for the certificate modes and has not been
revised for it.

---

## The problem

Sysadmins have started pointing AI agents (Claude Code, Codex) at their servers. To be useful the
agent needs root on the fleet, so today that means a root SSH key sitting on the machine the agent
runs on. Two things go wrong:

1. **The agent is the attack surface.** It reads web pages, logs, tickets and package READMEs. Text
   in any of them can steer it (prompt injection), and a package it installs can run code beside
   the key. No break-in is needed.
2. **The admin is not always at the keyboard.** The point of an agent is to hand it work and walk
   away. Approving access has to work from a phone, and it must not go through the agent, because
   the agent is the thing being restrained.

Two kinds of tool address this today, and neither fits an admin with a fleet:

- **Enterprise access platforms** (Teleport, hoop.dev, StrongDM, Apono, P0 Security) are sold by
  quote and sized for a platform team.
- **Small open-source brokers** for AI agents appeared during 2026 (see
  [Competition](#competition)). They prove the pattern works. They are built for one developer
  and one host at a time.

## Who it is for

Sysops and sysadmins at small and medium companies: 10 to 500 hosts, one to ten people with root,
no dedicated security team, already using an AI coding agent for operations work. We are the first
customer: one admin, about 50 hosts, several write grants a day.

## What it is

A small self-hosted broker that sits between an AI agent and a fleet of SSH hosts.

- The agent holds **no standing credentials**. It asks the broker for access: which hosts, which
  user, for how long, and why.
- The broker checks a policy file. Read-only access is issued automatically. Anything else waits
  for a human.
- The admin gets a notification, opens a page on their phone, sees exactly what is being asked,
  and approves with a passkey (Face ID or a hardware key). The admin can also open a grant from
  the phone before handing work to the agent, so approval starts with the human.
- The broker issues SSH certificates limited to the approved hosts, and optionally to one exact
  command. Each lasts five minutes and is renewed only while the grant is live, so giving a grant
  back or locking down takes effect without touching the hosts.
- The part of the broker that faces the network **holds no signing key**. A separate local process
  holds it and checks the agent's signature and the passkey approval itself before signing.
- Every request, decision and certificate is written to a tamper-evident log with a copy kept off
  the broker. After a grant, the broker checks each host's login configuration and `sshd` log
  against that record.

Hosts need two lines of `sshd` configuration. Nothing is installed on them.

## Competition

Facts below were read from each vendor's documentation or each project's README on 2026-11-16.
None of the open-source projects was installed or tested.

### Enterprise platforms

| | SecondKey | hoop.dev | Teleport |
|---|---|---|---|
| On each host | nothing (stock `sshd`) | nothing; one hoop agent per network segment | nothing in agentless mode, after a one-time join |
| In the SSH data path | no | yes, a gateway | yes, the proxy |
| Runs beside it | one binary | gateway, agents, PostgreSQL | a cluster |
| Approval unit | a grant (hosts + time) or one exact command, for N hosts | each command, or a time window | a role request |
| Approval in the free version | passkey on a phone | capped at one access-request rule | role requests from the CLI only |
| Free version licence | open source | MIT | commercial; under 100 employees and $10M revenue |
| Price | published, flat | by quote | by quote |

Things to keep in mind about each:

- **hoop.dev** is the closest in intent: MIT-licensed, funded, aimed at AI agents, with an MCP
  server and per-command approval. Its newer product line covers databases and HTTP, not SSH.
- **Teleport** has an AI-agent runtime (Beams), offered on its cloud Enterprise plan only.
- **1Password** bought Apono in June 2026 and has a credential broker in private beta. Many small
  teams already have 1Password, and its SSH agent already prompts before a key is used, though
  only on the desktop. This is the incumbent most likely to reach our users first.

### Open-source brokers for AI agents

| Project | Shape | Where it differs from SecondKey |
|---|---|---|
| [warden](https://github.com/pecheriere/warden) (Rust) | Passkey approval on a phone, SSH certificates, hash-chained log. Also GitHub tokens and API secrets | One target per grant. Approval page needs Tailscale. No exact-command mode |
| [lor](https://github.com/joshualent/lor) (Go) | Same shape, with per-host principals and `source-address` | One host per grant. Its command log is self-reported |
| [keybox](https://github.com/IT-Hjaelp-Nu/keybox) (Rust) | Policy levels including a no-approval level; the passkey signs the exact request. Also GitHub tokens | An internal tool. Needs Tailscale |
| [infrabroker](https://github.com/luisgf/infrabroker) (Go, GPL) | The broker runs the command, so the agent never holds a certificate. Separate signer, Slack approval, Kubernetes, recording, kill switch | In the data path. No passkey. Approval per command |
| [HallPass](https://github.com/aurimasniekis/go-hallpass) (Go) | A gateway that terminates SSH. Slack, Telegram and web approval, several approvers, recording, sessions ended within seconds | Sees every session in plaintext |
| [ShellWatch](https://shellwatch.ai/) | The passkey is the SSH key. One tap per connection. MCP | No grant for many hosts |

All are early and maintained by one person each. Together they mean that **"phone approval with a
passkey, free and self-hosted" is no longer a difference.** It is the entry ticket.

## Why it can win

What SecondKey does that the tools above do not, as of today:

1. **The fleet is the unit.** One approval covers N hosts chosen by label, and an approved command
   is enforced by every one of those hosts. The open-source brokers grant one host or one command
   at a time. After the first version this extends to inventory import, a canary host before the
   rest, and per-host results on the phone.
2. **Taking over the broker's web side yields nothing.** The network-facing process cannot sign.
   This answers the first question a careful admin asks ("so this box holds root on everything?")
   better than a product whose web server and signing key share a process.
3. **Evidence, not only a log.** The hosts' own `sshd` logs are reconciled with the broker's
   record, and each host's login configuration is compared before and after a grant. A planted key
   or an unrecorded certificate is reported, with the grant it happened under.
4. **Approval can start with the human.** The admin opens a grant and the agent works inside it.
   A hijacked agent cannot make that prompt appear at a convenient moment.
5. **Nothing else is required.** No mesh VPN, no password vault, no database server, nothing in
   the SSH data path. Plain `ssh`, `rsync` and Ansible keep working.

The position in one line: **approved root for AI agents across a fleet: one tap for N hosts,
enforced by the hosts, with a broker whose web side cannot sign.**

Points 1, 4 and 5 are features another project could add in weeks. Points 2 and 3 are harder to
bolt on and are where the design effort should go.

What we deliberately do not compete on: inspecting or filtering commands (hoop's ground, and
pattern matching does not stop a determined injection), and full privileged access management.
Session recording is an open decision (spec §13): every tool in the data path has it, we are not
in the data path, and buyers will ask.

## Business model (hypothesis)

Open core.

- **Free and open source:** the broker, the agent-side CLI and MCP server, passkey approval, one
  approver, the audit log, reconcile and the post-grant check.
- **Paid, later:** single sign-on, quorum rules, audit retention and compliance reports built on
  the reconcile evidence, a hosted push relay with a native phone app, high availability, support.

Two items from the first draft of this list are already free in competing projects: several
approvers (HallPass) and credentials beyond SSH (warden, keybox, HallPass). They can be in the
product; they cannot carry the paid tier.

Pricing is undecided. The intent is a flat published price per broker, not per seat by quote.

## Risks

- **The pattern is already open source.** Six projects ship some version of it. None has traction
  yet, and one of them gaining it would set the default. Our defence is the fleet focus and the
  trust model, and being first with an outside audit.
- **1Password closes the gap.** It has the customers, the SSH agent, and now Apono. Remote
  approval for agents is a requested feature on its forum.
- **hoop.dev is close.** It differs by sitting in the data path and by approving per command or
  per time window rather than per fleet grant. That difference has to stay real.
- **It holds the keys to the customer's fleet.** One serious bug ends the product. The signer must
  be small, separate, open, and audited by an outside party before we charge for it.
- **Agent vendors build approvals in.** They already do, but inside the agent's own process, which
  is not a security boundary. A separate broker stays necessary. We should say this clearly.
- **Approval fatigue.** If the admin taps Approve without reading, the product protects nothing.
  The approval page and the grant model have to keep the number of taps low and each one
  meaningful.
- **`session` grants are weaker than the pitch.** Ansible and `rsync` need them, and a hijacked
  agent inside one is root. The product must say this itself, before a reviewer does.

## Plan

1. **Build the first version for ourselves** (see the spec). Four milestones, each usable.
2. **Run it on our estate for a month.** Every write the agent makes goes through it.
3. **Decide on the product** with that month's evidence: how many approvals a day, how often we
   reached for the break-glass key, what the checks reported, what we wanted that was missing.
4. If yes: outside security review, public repository, documentation, then the paid tier.

## What success looks like after the trial month

- No root key for the fleet exists on the agent's machine.
- Routine work needs at most a few approvals a day, each taking under ten seconds on the phone.
- A fleet-wide change (43 hosts) takes one approval.
- We used the break-glass key zero times for work the broker should have covered, and the
  reconcile report agrees.
- The post-grant check produced few enough false alarms that we still read it.
- A deliberately hostile test (an injected instruction telling the agent to wipe a host) ends in
  a request we would not approve, or in a certificate that cannot do it.
