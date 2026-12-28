# SecondKey

SSH access for AI agents that a person approves. An AI agent gets to use SSH only while a
person has approved it: with a passkey on their phone or their Mac, with Touch ID on a Mac, or
with Face ID in the iPhone app. Approvals go through a small self-hosted broker that the agent
cannot reach around. The part of the broker that faces the network holds no secret.

There are two ways the agent gets access. Both use the same broker, passkeys, policy file and
audit log.

| | Enclave keys (the current focus) | Certificates |
|---|---|---|
| What the agent machine holds | An SSH key in the Mac's Secure Enclave that cannot be copied, and half of the password the chip needs to use it; the broker keeps the other half | Nothing that lasts: a five-minute certificate while a grant is live |
| What an approval does | Releases the broker's half to the Mac for a set time | Lets the broker sign certificates for a set time, or for one exact command |
| Host setup | One line in `authorized_keys` | `sshd` trusts the broker's CA |
| Works with | Anything that accepts an SSH key: Linux, appliances, Git hosting. A key can also keep the credentials of an AWS account, an Azure tenant or a DigitalOcean team, or sign files | Hosts with OpenSSH certificate support |
| Scope of one approval | All of the key's hosts, or only some of them | Chosen hosts, or one command run at most once per host |
| Agent machine | A Mac with a Secure Enclave | Any |

> **Status: prototype.** SecondKey has not had a security review. Do not use it on production
> systems. What it does not protect against is written down in
> [docs/enclave-keys.md](docs/enclave-keys.md#what-it-protects-against).

SecondKey is source-available under the [Functional Source License](LICENSE.md)
(FSL-1.1-ALv2). You may use, change and run it for free, at home or at work, including to
protect your company's own servers. You may not sell it, or offer it or something built from
it as a competing product or service. Two years after each release, that release also becomes
available under the Apache License 2.0. See [License](#license).

## Install

You need:

- A Mac with Apple silicon
- A server you can already reach over SSH with your usual key, a Linux server for example
- To approve on your phone: an iPhone with Face ID, and [Tailscale](https://tailscale.com) on
  the Mac and the iPhone, signed in to the same tailnet, with HTTPS certificates turned on.
  Without them, or with `--local-only`, the set-up is for this Mac only: the approval site on
  `localhost`, a passkey made in Safari on the Mac, and approvals there with Touch ID. No phone
  and no Tailscale are needed for that
- Optional, to be told that a request waits: the [ntfy](https://ntfy.sh) app or Telegram. A
  phone with the approval site on its Home Screen, and the iPhone app, are notified without
  either

In Terminal:

```
curl -fsSL https://secondkey.secondstack.ai/install.sh | sh
sudo /Library/SecondKey/setup.sh
```

The first command downloads the newest package, checks it is signed with the SecondKey release
key, and installs it (it asks for your password). Run it again to upgrade. The second sets up
the broker and the local agent on this Mac, makes your passkey with you (on the iPhone from a
QR code, or in Safari on the Mac), makes a first key in the Mac's chip and puts it on your
server. Then:

```
secondkey ssh web1                                  # asks you to approve, then connects
claude mcp add --scope user secondkey -- secondkey mcp   # let Claude Code ask too
```

The [quickstart](https://secondkey.secondstack.ai/quickstart.html) has every step and what to do when one fails. To
build from source instead, see [Prototype](#prototype).

## The iPhone app

The SecondKey iPhone app approves an unlock with Face ID, with no web page and no passkey
prompt, and works with Tailscale off on the phone. It is one more way to approve, beside your
passkeys and a Mac's Touch ID.

It is in the App Store:
[SecondKey](https://apps.apple.com/us/app/secondkey-secrets-for-agents/id6849417520). A new build
gets there only after Apple's review, so the app in the store can be a build behind what is
described here. To use it:

1. Install the app. The iPhone needs iOS 17 or later.
2. Install SecondKey 0.11.0 or later on the Mac, with a passkey enrolled.
3. Pair: `sudo secondkey admin phone add NAME` on the Mac, scan the code in the app, compare all
   five groups of the codes, and tap **Allow with Passkey** on the Passkeys page.
4. If you keep keys only with your passkeys, run `secondkey phone ready` on the Mac: it asks a
   one-minute unlock of each, which you approve with your passkey, and the phone can approve
   those keys from then on. The Mac app's Add an iPhone window does steps 3 and 4 in one.

The app has four tabs (Settings became one in build 21, which has not been on a real iPhone
yet):

- **Requests**: an unlock that waits, with what the agent asks for, why, which key and which
  Mac. With several waiting, one shows at a time ("Request 1 of 3"), and the buttons are always
  those of the request shown. Approve it with Face ID for the time asked or a shorter one, on all the servers asked or
  fewer of them, or deny it. The servers you leave ticked are in the text Face ID signs; the Mac
  reads them from there and refuses any it did not ask for. The app also says how many new keys,
  certificate requests and logins without an unlock wait for the approval site, and notifies you
  of each; you answer those on the site.
- **Keys**: each key, locked or unlocked, until when, for which program, approved by whom, and
  its servers by name. A key that is unlocked can be locked with a tap, with no Face ID: the
  app has that button (Lock Key, or a long press on the row).
- **Activity**: the approval site's history, newest first.
- **Settings**: the Macs the phone is paired with, notifications, and what the app does not
  protect.

Reading needs no Face ID, and works through the relay too. The app shows names only: no
server's address, host key or fingerprint. The Keys tab has been seen working on a real iPhone, with the keys of both of the author's Macs
(app build 14). The Activity tab and the lock have not yet been seen on a real iPhone.

With no Mac to pair with, **Try a demo Mac** on the app's first screen pairs it with a pretend Mac
inside the app (build 16), so you can see Requests, Keys, Activity and Lock work. It sends nothing
anywhere and nothing real is unlocked; its keys take Face ID or the passcode, and keys for a real
Mac take Face ID only. The owner tried it on his iPhone on 2026-12-21.

For the rest the app opens the Mac's approval site in Safari's sheet: a passkey approval,
confirming a new key, servers, key settings and passkeys. Those stay on the site on purpose. The
site needs the Mac's network or Tailscale on the phone; the app's own calls work without. With
the app, the site need not be on the phone's Home Screen. The Home Screen way remains for a
phone without the app, an Android phone for example.

Problems and questions go in a new issue. The app is not open source. What it speaks and signs is: see
[Approving on an iPhone with Face ID](docs/enclave-keys.md#approving-on-an-iphone-with-face-id).

## Documentation

- [Enclave keys on a Mac](docs/enclave-keys.md): how it works, what it protects against, setup.
  Also its [requirements](docs/enclave-keys-requirements.md) and
  [spike results](docs/enclave-keys-prototype.md).
- [First-version spec](docs/spec-v1.md): the broker, policy, certificates, approval, audit and
  host checks, threat model, milestones and acceptance tests. Open decisions are in section 13.
- [Product brief](docs/product-brief.md): the problem, who it is for, the competition, how it
  differs, risks. Written for the certificate modes.
- [AGENTS.md](AGENTS.md): for AI coding agents and people working on this repository.

## Enclave keys on a Mac

The SSH key lives in the Mac's chip. The chip refuses to use it without a password, and the
password is in two halves: the local agent keeps one, the broker the other. Approving on the
phone sends the broker's half to the local agent for a set time; it puts the password together,
holds it in memory, signs logins with it, and forgets it when the time is up or you revoke. At
each unlock it also picks new halves, so a broker half that leaked is worth nothing afterwards.
The broker runs under its own accounts on the same Mac, or on another machine.

![Enclave key architecture](docs/enclave-architecture.drawio.png)

The local agent runs as a system service under its own account, so other programs of yours,
including the AI agent, cannot read the key, the password or the agent's memory. They ask it for
signatures through a socket, with plain `ssh`.

```
go build -o bin/secondkey ./cmd/secondkey
swiftc -O helper/enclave/main.swift -o bin/secondkey-enclave
test/e2e/enclave.sh                       # 613 checks on the real chip, no containers, no root

sudo packaging/macos/setup.sh             # guided set-up of everything on this Mac (below)
secondkey ssh web1                        # unlocks web1 only (30m) if locked, waits, connects
secondkey unlock fleet --for 2h --reason "patching"                # waits for your approval
secondkey unlock fleet --hosts web1,web2 --for 30m                 # only those of its servers
secondkey unlock fleet --scope app                                 # any program of this app, not only this tab
ssh -F ~/.secondkey/ssh_config HOST       # plain ssh while unlocked
secondkey lock fleet | lock all           # lock one key, or every key that is unlocked
secondkey status | key list | key rotate fleet | key delete fleet   # both check you keep a way in (sudo, once confirmed)
secondkey name "Office Mac"               # what your other Macs and the app call this Mac
secondkey key uninstall fleet [SERVER]    # take this Mac's line off its servers
secondkey key times fleet --max-ttl 8h --default-ttl 1h   # longest unlock, and the one when none is asked (sudo)
secondkey key open-only fleet on|off      # only the approval pages may unlock it, or the Mac too (sudo)
secondkey key until-locked github on|off  # an unlock for one app stays until you lock it, 7 days at most; for every program only when asked (sudo)
secondkey key users fleet root,deploy     # who it logs in as (sudo); then key install fleet
secondkey key remove-server fleet db1     # its line off db1 with your own ssh, then db1 out of the key (sudo)
secondkey key move-server fleet db1       # give db1 a new key of its own (or --to KEY): old line off, new key on
secondkey import                          # bring servers in from ~/.ssh/config (or --config FILE)
secondkey git add github                  # a key for git push and pull on GitHub (or gitlab, or a host)
secondkey aws add                         # a key for an AWS account: the aws command gets credentials while it is unlocked
secondkey azure add                       # a key for an Azure tenant: keeps your sign-in to Microsoft
secondkey az account list                 # the az command, with tokens from SecondKey while that key is unlocked
secondkey digitalocean add                # a key for a DigitalOcean team: keeps an API token, which no program gets
secondkey doctl compute droplet list      # the doctl command, each call made by SecondKey while that key is unlocked
secondkey sign add release --as NAMESPACE # a key that signs files and logs in nowhere
secondkey sign file release FILE          # sign a file as ssh-keygen -Y sign does: FILE.sig, after you approve an unlock
secondkey servers                         # each server, its keys, and where it is written down
secondkey servers use NAME                # let SecondKey take a name that means another place here
secondkey trust list | trust hosts        # the passkeys and the server host keys this Mac trusts
packaging/macos/build-app.sh              # the menu bar app, dist/SecondKey.app (below)
```

`curl -fsSL https://secondkey.secondstack.ai/install.sh | sh` installs or upgrades from the GitHub
releases, checking the package's signature; `packaging/macos/release.sh VERSION` builds the commit
you are on, signs and publishes a release from this Mac (see [docs/enclave-keys.md](docs/enclave-keys.md#releases)).
`packaging/macos/build-pkg.sh` makes an installer package (`dist/SecondKey-VERSION.pkg`, unsigned)
that puts the programs and the set-up script in `/Library/SecondKey` and the menu bar app in
`/Applications`; installing a newer one over a running set-up upgrades both in place.

`packaging/macos/setup.sh` installs the broker and the local agent as three services under their
own hidden accounts, publishes the pages on your tailnet (or, for this Mac only, on `localhost`),
shows a QR code and a link in the terminal to make your passkey, has the agent make a first key
in the chip, and waits while you confirm it with that passkey, on the phone or in Safari on the
Mac. For this Mac only it proposes no notification: the menu bar shows a waiting request. `add-passkey` enrols another passkey the same way (`add-phone` is the same command); the Passkeys page can also add one,
with a code from `sudo secondkey admin approver code NAME` and a passkey signature. To keep the broker on another
machine instead, `packaging/macos/service.sh` installs only the local agent. A quickstart and set-up
instructions for an AI agent are in `site/` (published at https://secondkey.secondstack.ai).
`sudo packaging/macos/setup.sh add-key` adds a further key, named by you, with its servers, and puts it on
them over SSH; `remove-key NAME` takes it off its servers, out of the chip and out of the policy. `secondkey key check NAME`
asks each of a key's servers whether it accepts the key, without unlocking it; `secondkey key install NAME
[SERVER] [--via SSH-HOST]`, run as you without `sudo`, puts a confirmed key on them over your own ssh, which
the set-up cannot do for keys in 1Password or servers behind a jump host. `ssh` to a server whose key is
locked says so, with the unlock command, and never falls through to a password. The set-up names the Mac
after its network name (`--name` to choose), and offers to rename an `~/.ssh/config` entry that has the
same name as a new server. Both use
`sudo secondkey admin key add|remove`, which edit the policy file block by block (your comments stay) and
reload the broker, so the file need not be edited by hand; the set-up and `add-key` also take their answers as options (`--key work --servers
"web1=203.0.113.10" --users root`). A key can log in as different users on different servers
(`--servers "web1=203.0.113.10 ubuntu@proxy=203.0.113.11"`): the approval shows and signs the user of each
server, and the Mac signs a login only as a user named for that server. `sudo packaging/macos/setup.sh notify ntfy` (or `telegram`, `none`) changes how the phone is told
about a waiting request: for ntfy it makes up a topic, prints the taps for the ntfy app, waits, sends a test
and asks whether it arrived.

On the broker, `[[key]]` in the policy file declares a key, `secondkey admin host-setup --key NAME
HOST` prints the script that installs it on a host, and `secondkey admin key line NAME` prints the
bare `authorized_keys` line. [The guide](docs/enclave-keys.md) has the policy, the steps and the
threat model.

`test/e2e/demo.sh enclave` adds this mode to the demo estate below: two hosts that take a plain
key, this Mac as the agent machine, approvals from the phone.

An unlock can be for all of a key's servers or only some: asked for that way, narrowed when
approving, or chosen when unlocking from the page. The local agent then signs logins to those
servers only. While a key is unlocked the agent also reads each server's own log of logins, and
a login with the key that no unlock accounts for shows up on the first page and as a
notification.

An unlock is also for one program: by default the one that asked and what it starts (a Terminal
tab, or one agent thread in T3 Code or Claude), so another program on the Mac cannot use the key,
and the key locks when that program quits. `--scope app` widens it to the app, `--scope any` to
every program. The approval page shows which. A key can be unlocked for several programs at
once, each with its own approval. The menu bar app lists the unlocks and locks them. Its
Connect button opens a terminal window that asks for an unlock only that window can use, and
its **Unlock…** asks for one every program can use, which its sheet says before it asks.

A key can also be for **GitHub or GitLab**: `secondkey git add github` makes one whose user is
`git`, has you paste its public key into GitHub's settings, and checks GitHub accepts it (the
menu bar app: **+ Add**, **GitHub or GitLab…**). From then on `git push` and `git pull` to github.com go
through SecondKey. As with 1Password, using the locked key asks: the Touch ID window or the
phone, and once approved, the app that asked (T3 Code, Terminal) can push and pull until the
time is up or it quits. The approval says it covers every repository the account can reach:
SecondKey cannot see which repository is pushed to, and GitHub keeps no log it can read. Your
old key on GitHub (1Password's, say) goes around all of this until you take it off.

And a key can be for an **AWS account**: **Add**, **AWS Account…** in the app, or
`secondkey aws add`, keeps an IAM user's access key encrypted to the Mac's chip, under a key of
its own, and gives a profile for `~/.aws/config`.
The `aws` command, Terraform and the SDKs then get credentials from SecondKey, only while that
key is unlocked for the program that asks, and made to end with the unlock. This is weaker than
a login to a server in one way, and the pages say so: the program is handed the credentials, so
it can copy them, and a copy works until it ends by itself (never sooner than 15 minutes after
it was made), even after you lock the key. The broker never sees the access key.

And a key can be for an **Azure tenant**: **Add**, **Azure Sign-In…** in the app, or
`secondkey azure add`. You sign in at Microsoft in your browser, and the sign-in is kept
encrypted to the Mac's chip, under a key of its own. `az` has no setting that names a program to
ask, so it is run through SecondKey: `secondkey az ...`, or `secondkey azure run -- COMMAND` for
Terraform and other tools. It gets tokens only while that key is unlocked for the program that
asks. The same weakness, and a larger one: Microsoft makes a token work for about an hour, which
cannot be made shorter, so a copy outlasts a short unlock and a lock. One unlock covers
everything you may do in that tenant with `az`. The broker never sees the sign-in. Not yet tried
against a real tenant.

And a key can be for a **DigitalOcean team**: **Add**, **DigitalOcean Token…** in the app, or
`secondkey digitalocean add`, keeps an API token encrypted to the Mac's chip, under a key of its
own. A DigitalOcean token does not end by itself, so no program is handed it, or anything made
from it: `secondkey doctl ...`, or `secondkey digitalocean run -- COMMAND` for Terraform and
other tools, gives the command an address on this Mac in place of DigitalOcean's, and SecondKey
makes each call itself, only while that key is unlocked for the program that asks. A lock ends
it at once. What is not protected: the program gets DigitalOcean's answers, and some hold
secrets of their own (a cluster's kubeconfig, a registry's login, a database's password), which
work after a lock. One unlock covers everything the token may do in that team, and calls are
not recorded one by one. The broker never sees the token. Not yet tried against DigitalOcean
itself.

And a key can **sign files**: **Add**, **Signing Key…** in the app, or
`secondkey sign add NAME --as NAMESPACE`. It logs in nowhere. `secondkey sign file NAME FILE`
writes `FILE.sig`, the signature `ssh-keygen -Y sign` makes, which `ssh-keygen -Y verify` checks
anywhere. Each unlock needs an approval like any other, and is for a time, not for a file:
while the key is unlocked, the program it is unlocked for can sign any file in that namespace,
you are not shown which, and a signature cannot be taken back. SecondKey's own releases are
signed with such a key, approved with Touch ID.

When you work at the Mac you can approve there instead: turn on **Touch ID** on the menu bar
app's Approvers page and allow it once with your passkey on the Passkeys page, after comparing a code.
A request that waits then opens a window, and one touch approves it as asked, or for a shorter
time picked in the window. A key kept only
with your passkeys needs the phone once more, at its next unlock, which gives Touch ID a copy of
its half that only the Mac's chip opens; approving fewer servers needs the iPhone app or the
approval pages.
While you use the Mac, the phone hears of a request only if Touch ID has not answered it within
30 seconds, and a notification it did get is replaced once the request ends on the Mac. Being at another Mac of yours that can approve the request holds the phone back the same way. Anyone at the Mac with an enrolled finger can approve, so it is
off by default (see docs/enclave-keys.md, "Approving on the Mac with Touch ID").

The local agent checks each approval itself. The broker hands it your passkey's signature, and
the agent unlocks only if that signature is from a passkey on the Mac's own list
(`secondkey trust list`) and is for the request it made: the same key, reason, servers, users
and time. So a broker that has been taken over can refuse to unlock a key, and cannot unlock
one. The agent also checks every server name, address and id the broker sends before using it,
and remembers each server's host key, so a server it knows cannot be passed off as another.

The broker's half can be kept only with your passkeys: the broker then holds copies it cannot
open, and your browser opens one and locks it for the Mac when you approve. The page handles a
half, never a whole password. It needs a passkey made with a current SecondKey. Built and tested
with a software passkey; not yet tried with a real one on a phone. Keys from before the split
(kept whole by the signer, or handed to a passkey the older way) still unlock, and are split at
that unlock.

Not protected, in plain words: an approval page that was tampered with can turn one real tap
into a different action and copy the broker's half (useless alone). The pages are published with
`tailscale serve` as your own account, so a program running as you, including a misled AI agent,
can change what the tailnet address serves and put such a page there. Tailscale lets any admin
account on the Mac do this, and making a hidden account its "operator" did not stop it. While you
add a passkey, such a page could put one of its own in place of yours, and the codes would still
match. The Mac checks where the address leads before it takes a passkey; that does not cover a
front end that was taken over. Code with root, or running as the local agent's account, can read
the agent's half and keep the password after one approval, and can change the Mac's list of
passkeys. A passkey removed on the pages stays on that list
until `sudo secondkey trust remove CODE`; the phones and Macs it had allowed stop approving at once.
[The guide](docs/enclave-keys.md#what-it-protects-against) has the full table.

What it does not do yet: bring a fleet in from `~/.ssh/config`, and anything that stops malware
with root on the Mac, which it can only notice afterwards.

## Certificates

![Architecture](docs/architecture.drawio.png)

Both diagrams open for editing in draw.io.

The agent holds no standing credentials: read access is issued automatically, and every write
needs a passkey approval. Approved access is a five-minute certificate limited to the approved
hosts, or to one exact command, renewed only while the grant is live. Milestones M0 to M2 of the
[spec](docs/spec-v1.md) are built: the broker, the agent-side client and MCP server, and the
approval pages with passkeys.

## Prototype

Needs Go 1.27 or later (the `go` command fetches the exact one `go.mod` names), containers for the certificate end-to-end test and the demo (on the
Mac we use OrbStack, which provides the `docker` command; any Docker engine works), and for
enclave keys a Mac with a Secure Enclave and the Swift compiler (the Xcode command line tools).

```
go build -o secondkey ./cmd/secondkey     # one binary for broker and agent machine
go test ./...                             # unit tests
test/app/run.sh                           # the menu bar app: fake agent, JSON against Go, every view drawn
test/e2e/run.sh                           # end-to-end test against real sshd, about four minutes
test/e2e/enclave.sh                       # enclave keys on this Mac's chip, under a minute
test/e2e/demo.sh                          # the same estate, left running, pages on localhost:8443
```

The end-to-end test starts a throwaway estate in containers (a broker, an agent machine, a machine
that steals a certificate, three hosts running stock `sshd`) and checks the spec's acceptance
items 1 to 8. Approvals in the test are made by a software passkey (`test/e2e/testkey`) through
the same HTTP calls the pages make. The test estate has its own name, network and port, so it can
run while the demo is up.

### Trying it

`test/e2e/demo.sh` prints the steps: enrol your passkey with one console command, open
`http://localhost:8443`, then play the agent in a second terminal, or let Claude Code be the
agent through the MCP server. Passkeys work on `localhost` without TLS, so the demo runs in this
machine's browser with Touch ID. `test/e2e/demo.sh restart` picks up new code without losing the
enrolled passkey.

`test/e2e/demo.sh phone` moves the demo onto this Mac's Tailscale name over HTTPS
(`tailscale serve` on port 8443, tailnet only) so a phone on the tailnet can approve, and sends
notifications to an ntfy topic. ntfy.sh needs no account; the topic name is the only secret, so
the script makes up a random one. A notification carries the agent's name, the mode, the user,
the host count and a link to the request, never the reason or the command.
`test/e2e/demo.sh telegram CHAT_ID < token-file` switches the notifications to a Telegram bot
instead; the token is read from standard input.

### Using it from an AI agent

`secondkey mcp` serves the client's operations as MCP tools on standard input and output. On the
agent machine, for Claude Code:

```
claude mcp add secondkey -- secondkey mcp
```

| Tool | What it does |
|---|---|
| `scopes` | What this agent may ask for |
| `status` | Live grants, grants opened in advance, pending requests |
| `request_access` | Ask for access, or with `key` for an enclave key to be unlocked, for all of its servers or only the `hosts` given. Waits for the approval, and returns the request id if it is still pending |
| `wait_for_request` | Keep waiting for a pending request |
| `ssh_run` | Run a command on a host with the access held; fetches read access by itself |
| `give_back_access` | Hand a grant back early, which for a key locks it again, or withdraw a pending request |

The tool descriptions tell the agent to ask for the narrowest grant, to prefer one exact command
over a session, and to treat a denial as an answer.

The pages, made for a phone (tabs along the bottom; "Add to Home Screen" makes them open like
an app, and the iPhone app opens them in Safari's sheet):

- **Home:** what waits for you, with Approve and Deny; then one card per key, saying Locked,
  Unlocked with the time left counting down, or New, with one button: Unlock, Lock Now or Confirm.
  Confirming a new key also chooses who keeps the other half of its password: only your passkeys
  (chosen as the page opens; a lost passkey means making those keys again) or the broker (less
  secure: admin rights on the Mac are enough to use the key).
  It shows whether the key's Mac is answering. Certificate access that is live, and access you
  can open ahead of a request, follow. The page reloads itself when anything changes.
- **Servers:** every server with the keys that open it, whether the key is installed there, and
  the last login. Search, add servers by pasting a list, and **Check Now**, which has the Mac ask
  each server whether it would accept the key, without unlocking anything.
- **Activity:** one row per request: who asked for what, the reason given, who decided and
  whether a passkey signature is on record, the servers an unlock was approved for when they were
  fewer than asked ("Approved for web1 only, of 2 servers asked"), each login with its server and
  time, and how it ended.
- **Passkeys:** your passkeys with a name, a short code, the keys each holds a copy for, and
  whether the Mac accepts its approvals; rename, remove one, or add another with a code from the
  Mac and a passkey signature, which gives a link that works once, shown as a QR code for
  another device.

Every change on any page is one passkey signature. Adding a passkey also needs a one-time code
from the Mac's console. A notification's link opens the request it is about.

### What is built

- The **signer** as its own process: CA, policy file and validator, grant ledger, hash-chained
  audit log. It verifies each agent request's signature, freshness and policy itself, and it
  verifies every passkey signature itself.
- The **front end** as a second process under a second Unix user. It serves the agent API and
  the pages and holds no key. It can read only with a session the signer issued after a passkey
  sign-in, and it can change nothing without a passkey signature over a challenge the signer
  issued for that exact action.
- **Passkeys:** enrolment through a one-time link confirmed on the console, or from the Passkeys
  page with a one-time code from the console and a signature from a passkey you already have;
  sign-in, kept across a broker restart;
  and signed approve, deny, open, revoke and every other change. Each signature is stored in the
  audit log.
- The **client**: `agent-init`, `request`, `ssh`, `status`, `release`, `scopes`, a generated
  `ssh_config` fragment, and a background loop that renews certificates while a grant is live.
- All three modes: `auto`, `session`, and `command` (with `force-command` and closed standard
  input), plus grants the approver opens in advance.
- **A command runs at most once on each host** unless the request says `--repeat`. A guard inside
  the certificate makes a marker on the host before running and refuses if it is there; renewed
  certificates share the marker.
- The **MCP server** (`secondkey mcp`), built on the official Go SDK.
- **Approving on an iPhone with Face ID** (the broker's and the Mac's side; the app itself is
  in the App Store, see [The iPhone app](#the-iphone-app)): `sudo secondkey admin phone add NAME` shows a code for the SecondKey iPhone
  app to scan. The phone counts once you compared its code at the Mac, a passkey allowed its keys
  on the Passkeys page, and the Mac put them on its own list. It then approves a waiting unlock
  as asked, or for a shorter time, or on fewer of the servers asked, and can deny one, with Face
  ID. It reads the keys and the Activity, by name, never an address or a host key. It locks a
  key with a tap: every unlock of that one key ends, as at the console, and the audit log keeps
  the call as the phone's device key signed it (`phone_lock`). Nothing else. Reading and locking
  need no face, so whatever can use the app's device key on the phone can read them and lock
  every key, which stops work and gives nobody access. A broker that was taken over can show
  them wrong, as on the pages, and can hold a lock back until the unlock's own time is up: the
  Mac's menu bar app and `secondkey status` are the witnesses, and `secondkey lock NAME` at the
  Mac is sure. Fewer servers are in the text Face ID signs, and the Mac takes them from there; a Mac
  with an older SecondKey refuses them, and the app says to update it. A key kept only with your
  passkeys needs one unlock approved with a passkey before the phone can approve it:
  `secondkey phone ready` asks for those, one minute each. A key that is unlocked when the
  phone is added needs none, and neither does a key handed to the passkeys after the phone was
  allowed: the signer gives the phone its copy in that same step. The app is not open source,
  and nothing proves that its keys are in the phone's chip: a build that was dishonest at pairing
  could approve at any time with no face, until you remove the phone.
  What it speaks and signs is: `internal/channel`, `internal/wire/phone.go` and the Swift package
  `swift/SecondKeyProtocol`, tested against the signer, with a software phone
  (`internal/phone/softphone`) in the app's place. Anyone whose face opens the phone can approve.
  The app can be told when an unlock waits: the front end gives the phone's push address to the
  relay (`relay/`, a Cloudflare Worker that holds the app's push key), which is told nothing of
  the request and writes the notification's fixed words itself. A new key that waits to be
  confirmed, a certificate request that waits and a login without an unlock are announced the
  same way, each in the relay's own words, and the phone is told how many of each wait, numbers
  only; it answers none of them. Once nothing of a sort waits any more, the notification is
  replaced quietly with "The request was answered, withdrawn or expired.", or "The new key was confirmed or deleted." (for up to a day after it was sent; not
  after the front end restarted; a login without an unlock is never taken back). The relay was deployed again on 2026-12-20 and accepts the new
  kinds; one deployed before that refuses them until its owner deploys it again, and the other
  ways still tell you. `[broker] relay = "off"` in the policy turns that off.
  The app also works where the phone cannot reach the Mac (no Tailscale on it): the Mac keeps
  a connection open to the relay, and the relay carries the app's sealed calls to it and the
  sealed answers back, reading none. On once an iPhone is paired;
  `sudo secondkey admin phone reach off` turns it off. The relay sees that a phone and the Mac
  talk, when, and from which addresses.
  See [Approving on an iPhone with Face ID](docs/enclave-keys.md#approving-on-an-iphone-with-face-id).
- **Approving from another Mac**: a second Mac's Touch ID approves the first one's unlocks, once
  a passkey allowed its keys and the first Mac put them on its own list (`sudo secondkey trust
  add`, with a code to compare). The second Mac holds no key and no half. A Mac that has its own
  broker links to the other's with `sudo secondkey approve-for add URL NAME`. Its app has a page
  for the first Mac: the requests that wait, and the first Mac's keys and whether they are
  unlocked, as its broker says, and **Add Key**, which runs `secondkey aws add`, `git
  add` or `import` on that Mac over your own ssh, in a terminal. Approving was tried on one pair
  of Macs; that page was not yet.
  The unit tests stand in for the chips.
- **ntfy and Telegram notifications** for requests that wait for approval, sent by the front end with
  settings the signer hands it; `admin notify-test` sends a test. **Notifications to the
  home-screen app** (Web Push): turned on per phone on the approval site's Notifications page with a passkey
  signature, encrypted to the phone, opening the approval site itself rather than Safari. The phone
  confirms each one it shows; ntfy and Telegram are sent only when no phone confirms within 15
  seconds. `setup.sh notify none` keeps the ntfy topic for turning it back on. The signer keeps
  whether each phone has been showing its notifications; `secondkey notify` says so, `secondkey
  notify test` sends a fixed test each way and says which phone showed it, and `sudo secondkey
  admin notify set ntfy|telegram|none` turns ntfy or Telegram on or off; `secondkey notify telegram-chat` finds
  the chat id Telegram needs, from the bot's token on standard input. The app's Notifications page has all three as
  buttons, with a test of Touch ID, and warns when a phone has stopped showing notifications
  and nothing backs it up. A new key that waits to be confirmed is announced too, every way, with
  fixed words that name the Mac's agent and no key; keys made within a minute are announced
  once. Those notifications are not taken back when the key is confirmed; the iPhone app's are.
- **Unlocks for some servers only**, enforced by the local agent, which checks the server's own
  signature on each connection before it signs. **Logins that no unlock accounts for**, found by
  reading the servers' logs while a key is unlocked. **MCP tools for keys.** An **installer
  package**.
- **Unlocks for one program**: the local agent ties each unlock to the process that asked (or
  its app, or nobody), signs only for programs under it, and locks the key when it quits.
- **`secondkey ssh SERVER`**: asks for an unlock of that one server if its key is locked, waits
  for the approval, and runs `ssh` with your own options. **`secondkey lock all`** locks every
  unlocked key and withdraws waiting requests.
- **A key's line on a server names no addresses** (no `from=`): the key cannot leave the Mac's
  chip, so a list of addresses added nothing and refused the Mac behind a router or a VPN. Lines
  from older versions still carry one; `secondkey key install KEY` replaces them.
- **On the first page, a key that was never made can be removed** with a passkey signature. A key
  that exists is removed at the Mac.
- **A menu bar app for the Mac** (`app/macos`, built with `packaging/macos/build-app.sh`): the
  icon shows whether a key is locked, unlocked or waiting; its menu and window (Setup while something is left, Servers, Git, Cloud, Signing, Keys,
  Map, Approvers, Activity, Notifications, Services, General, with one search in the toolbar and a Go menu) list each unlock with the program it is for, lock it, lock all,
  withdraw a request, and **Connect** in the terminal you choose, whose window asks for its own
  unlock. **+ Add** brings servers in, typed in or from your ssh config,
  with new or existing keys, through one administrator dialog, then your passkey, then the servers.
  A new key is confirmed with a passkey in Safari on the Mac or on the phone: the app's guide opens
  the approval site at the key's card and sees when it is done, a menu row and **Confirm…** in
  the Keys list lead to it, and a key made in a terminal is told once in a notification. The app
  itself cannot confirm a key.
  It also takes keys off servers, rotates and deletes them (checking you keep a way in), shows
  where each server is written down, starts and stops the services, notifies on the Mac, and
  updates SecondKey from the release site after checking the signature. It talks to the local
  agent's socket and runs the installed `secondkey` as the commands do, holds no secret, and
  approves only with Touch ID, if you turned it on and a passkey allowed it. The installer package puts it in `/Applications`, owned by root; it is signed
  ad hoc.
- **The Mac's own Activity**: `secondkey activity [--key NAME] [--json]` and the app's
  **Activity** page list what this Mac asked for and how each request ended: who approved it and
  with what, for how long, and the logins made under it. The Mac asks the broker for its own
  history and is told of no other Mac's requests. It only reads, and it is the broker's record:
  a broker that was taken over can show a wrong one.
- **Keys for git hosts**: `secondkey git add github|gitlab|HOST`, and git hosts in `import`.
  The pages and the app say "push and pull" for a key whose one user is `git`; GitHub's and
  GitLab's published host keys are built in; the Mac learns which account the key is from the
  host's greeting. A locked git key asks for an unlock for the app that used it, as 1Password
  does, once per app at a time and not again for ten minutes after a denial. The app adds one
  with **+ Add**, **GitHub or GitLab…**, and lists them on its **Git** page. Not built: deploy keys per repository.
- **Keys that sign files**: `secondkey sign add`, `sign file` and `sign signers`, and **Key that
  signs files…** in the app's Add menu, with **Sign Files…** on the key's page. The local agent
  signs only OpenSSH's file signature, only for a namespace the approval names, and no login
  with such a key. `packaging/macos/release.sh` signs releases with one.
- **Keys for AWS accounts**: `secondkey aws add`, and **AWS Account…** in the app's Add menu,
  with Replace and Forget on the key's page. An IAM user's access key is kept encrypted to
  the chip, and the `aws` command (Terraform and the SDKs too) gets credentials that end with
  the unlock. They can be copied by the program that gets them, and a copy outlasts a lock by
  up to the unlock's end. Not yet tried against AWS itself.
- **Keys for Azure tenants**: `secondkey azure add`, `azure signin` and `azure remove`, and
  **Azure Sign-In…** in the app's Add menu, with Sign In Again and Forget on the key's page. A
  person's sign-in to Microsoft, made in the browser as the Azure CLI, is kept encrypted to the
  chip. `secondkey az ...` and `secondkey azure run -- COMMAND` run `az`, or a tool that uses
  it, with an address on this Mac to ask for tokens, for the length of the command. A token can
  be copied by the program that gets it, and works for about an hour after it was made, also
  after a lock. Tried only against stand-ins for Microsoft, not against a real tenant.
- **Keys for DigitalOcean teams**: `secondkey digitalocean add` and `digitalocean remove`, and
  **DigitalOcean Token…** in the app's Add menu, with Replace and Forget on the key's page. An
  API token is kept encrypted to the chip and never handed to a program. `secondkey doctl ...`
  and `secondkey digitalocean run -- COMMAND` run `doctl`, or another tool, with an address on
  this Mac in place of DigitalOcean's, for the length of the command, and the local agent makes
  each call under `/v2/` itself while the key is unlocked. An answer can hold a secret of its
  own, which outlasts a lock. Tried only against a stand-in for DigitalOcean's API.
- **`secondkey import`** brings servers in from `~/.ssh/config`, and **`secondkey servers`**
  shows where each server is written down (see the guide's sections on both). A server whose name
  already means another place on this Mac is left out of ssh's configuration until you say yes:
  `secondkey servers use NAME`, or the server's page in the app.
- **Signed releases**: `release.sh` signs each package and a manifest with the release
  key; `install.sh` and the app's updates check both, and root checks them again on its own copy
  before installing it. A package is built from the tagged commit alone. Each key's line on a server carries a mark
  naming the key and this Mac, so keys of the same name from different Macs do not replace each
  other's lines.
- **The app on the Home Screen** has pull to refresh, and reloads when you come back to it.
- **The Mac's own check of each approval**: the local agent verifies the passkey signature
  against its own list (`secondkey trust list|add|remove`), takes the time, servers and users
  from the signed text, signs only SSH logins as those users, and reports an unlock it refuses.
  It checks the names, addresses and ids a broker sends, and remembers servers' host keys
  (`secondkey trust host NAME` after a rebuild).
- **Enclave keys:** `[[key]]` in the policy, key creation and confirmation by passkey, unlock
  requests and grants opened by the approver, the chip's password split between the local agent
  and the broker with new halves at each unlock, the broker's half sealed to a one-time key the
  passkey signed, the local agent (`secondkey agent`) as a service under its own account, the Secure
  Enclave helper (`helper/enclave`), rotation, and audit entries for each release and each login
  the agent reports.
- Console: `admin init`, `approver add|code|list|remove|export`, `pending`, `grants`, `deny`, `revoke`,
  `host-setup`, `key list|line`, `box-pub`, `check-policy`, `log verify`. There is no console
  approval.

### What is not built yet

- Notifications other than ntfy and Telegram (Slack, generic webhook).
- Built-in certificate management. `serve --tls-cert --tls-key` serves HTTPS with a certificate
  you provide, which a phone needs; without it passkeys work on `localhost` only, and the agent
  API is plain HTTP.
- The sealed CA key, log forwarding, `lockdown`, the checker and `log reconcile`, CA rotation (M3).
  The broker's halves of unlock passwords are stored the same way as the CA key: unencrypted in
  the signer's state, unless kept only with passkeys.
- For enclave keys: importing from an inventory (Ansible and the like), servers behind a jump
  host, and an Apple signature on the installer. The menu bar app does not change the list of
  passkeys; it shows the commands for that.

### Where the prototype differs from the spec

- **Passkey verification is written by hand** in `internal/passkey` (ES256 only, about 200
  lines) instead of using `go-webauthn`, which pulls HTTP code into the signer. It has tests,
  but it is security-critical code that needs an outside review.
- The signer has **two sockets** (`signer.sock` for the front end, `admin.sock` for the console)
  separated by file permissions, instead of one socket that checks peer credentials.
- State is a JSON file, not SQLite. Sign-ins are kept in it, and so is a sign-out.
- The Activity page reads the whole audit log on each view, and shows the newest part of it when
  it is too long for one page.
- A grant covers at most 256 hosts.
- The replay cache for agent API calls is in memory and is empty after a signer restart.
- The agent accepts a host's key on first contact (`StrictHostKeyChecking accept-new`). The spec
  does not yet say how the agent machine should verify host keys.
- When the agent holds several certificates for one host, plain `ssh` with the generated
  `ssh_config` offers them in turn. `secondkey ssh` and the `ssh_run` tool use exactly one grant
  (`--grant ID` chooses). A revoked grant's certificate stays usable until it expires, at most
  `cert_ttl`.
- "At most once" is enforced by the host, with a marker under `/var/lib/secondkey-once`. An agent
  that also holds a `session` grant as the same user on that host can remove the marker; it is
  root there anyway. Markers are empty directories and are not cleaned up yet.
- The once-per-host guard assumes the account's login shell is a POSIX shell.

### Running it for real

On the broker machine:

```
secondkey admin init                         # creates the CA key in /var/lib/secondkey
$EDITOR /etc/secondkey/policy.toml           # see docs/spec-v1.md section 5; set public_url
secondkey admin check-policy
secondkey signer &                           # as the signer's user
secondkey serve --listen :8443 --tls-cert cert.pem --tls-key key.pem &   # as another user
secondkey admin approver add ivan            # prints the enrolment link, asks you to confirm
secondkey admin host-setup vm113 | ssh root@vm113 sh
```

On the agent machine:

```
secondkey agent-init --broker https://approve.example.com --name ops-agent
secondkey ssh vm113 -- uptime                                       # read access, no approval
secondkey request --hosts label:guest --user root --for 30m --reason "kernel patch"
```

The request waits until it is approved or denied on the first page.

## Security

Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md), not in a
public issue.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and, for the rules every change must keep,
[AGENTS.md](AGENTS.md).

## License

Copyright 2026 Ivan Baranov.

SecondKey is licensed under the Functional Source License, Version 1.1, with the Apache 2.0
future license ([LICENSE.md](LICENSE.md)). In short:

- **Allowed:** using it for your own or your employer's servers, changing it, sharing your
  changes, education and research, and setting it up for clients as a consultant.
- **Not allowed:** selling it, or offering a commercial product or service that stands in for
  SecondKey or does substantially the same thing.
- **Later:** each version becomes available under the Apache License 2.0 two years after it
  is released.

This summary is not the license; [LICENSE.md](LICENSE.md) is. SecondKey is source-available,
not open source in the OSI sense, until a version turns into Apache 2.0.
