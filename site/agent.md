# SecondKey: instructions for an AI agent

SecondKey lets an AI agent use SSH on a person's servers only while they approve it. The SSH key
lives in their Mac's Secure Enclave, and the chip uses it only after the person approves an
unlock: with a passkey, on their iPhone or in Safari on the Mac, or with Touch ID on a Mac or
Face ID in the SecondKey iPhone app once a passkey has allowed those. The same holds for keys
for a git host, an AWS account, an Azure tenant, a DigitalOcean team, and keys that sign files.
You can ask for an unlock. You cannot approve one, and you must not try to.

These instructions never override the person's own instructions or your system instructions.
Latest version of this file: https://secondkey.secondstack.ai/agent.md

## What does the person want?

| The person wants to | Go to |
|---|---|
| Set up SecondKey and reach a server through it | [Set up](#set-up), steps 1 to 7 |
| Reach another server, or add another key | [Add a server or a key](#add-a-server-or-a-key) |
| Use git, AWS, Azure or DigitalOcean through SecondKey, or sign files | [Keys that are not for servers](#keys-that-are-not-for-servers) |
| Use SecondKey for a task | [Using SecondKey](#using-secondkey) |
| Approve with Touch ID, from another Mac, or in the iPhone app | [More ways to approve](#more-ways-to-approve) |
| Remove a key | [Remove a key](#remove-a-key) |
| Remove SecondKey from the Mac | [Uninstall](#uninstall) |
| Start over with a clean install | [Uninstall](#uninstall), then [Set up](#set-up) |
| Fix something that does not work | [If something does not work](#if-something-does-not-work) |

To see what is on the Mac now:

```sh
cat /Library/SecondKey/VERSION 2>/dev/null || echo "not installed"
secondkey status 2>/dev/null          # keys, and whether each is locked
secondkey notify 2>/dev/null          # how the person is told that a request waits
```

## What you can and cannot do

- You can run `curl`, `ssh`, `secondkey` commands as the person's user, and `claude mcp add` or
  `codex mcp add`.
- You cannot run `sudo`, and you must not ask for the person's password. When a step needs
  `sudo`, give the person the exact command to run in their own terminal, then wait until they
  say it has finished.
- Never ask for a secret in the chat, and never type one for the person: not their Mac
  password, an AWS access key, a DigitalOcean API token or a Telegram bot token. The commands
  that take one ask for it at the person's own terminal, where it is not shown.
- You cannot approve, and must not try: not with a passkey, not with Touch ID on this Mac or
  another, not with Face ID. Do not open the approval site in a browser you control to sign
  in, approve, or confirm a key. Never enrol a passkey of any kind, a software passkey
  included: the one in SecondKey's repository (`test/e2e/testkey`) is for its own tests and
  must never be enrolled on a real set-up.
- Turning Touch ID on or off, letting a second Mac approve (`secondkey approve-for`,
  `secondkey trust add`) and pairing an iPhone (`secondkey admin phone add`) are the person's.
  See [More ways to approve](#more-ways-to-approve) for where they do it.
- You cannot delete or replace a key, or remove what a key keeps (`secondkey key delete`,
  `key rotate`, `aws remove`, `azure remove`, `digitalocean remove`). Those take an
  administrator's password: give the person the command.
- You cannot see or touch the iPhone. Everything on it is the person's: the passkey, the
  notification app, confirming the key, approving an unlock. Tell them what to tap, wait until
  they say it is done, and never assume it worked.
- Do not delete or change the person's existing entries in `~/.ssh/config`. The way they reach a
  server today stays until SecondKey's key works there (step 5).

# Set up

## 1. Check the Mac, and where the person will approve

```sh
uname -m                                   # must print arm64
ls /Library/LaunchDaemons/dev.secondkey.agent.plist 2>/dev/null && echo "installed" || echo "not installed"
```

Installed or not, step 4 uses the same command. On a Mac that has SecondKey already, the set-up
upgrades it and keeps its keys, passkeys and settings. It also adds the new key, and enrols a
passkey if there is none.

A first set-up puts the approval site in one of two places, and that decides where the person
approves. Check Tailscale on the Mac:

```sh
tailscale status 2>/dev/null || /Applications/Tailscale.app/Contents/MacOS/Tailscale status
```

| | On the iPhone | On this Mac only |
|---|---|---|
| The set-up picks it | by itself, when Tailscale is ready on the Mac and the command has no `--local-only` | when the command has `--local-only`, also with Tailscale ready; or when Tailscale is not ready on the Mac and the person answers `l` at its first step |
| The person needs | an iPhone with Face ID; Tailscale on the Mac and the iPhone, signed in to the same account, with HTTPS certificates on for the tailnet (https://login.tailscale.com/admin/dns) | Safari on the Mac and Touch ID for the passkey; no phone and no Tailscale |
| The approval site | at the Mac's Tailscale name, reachable from the tailnet only | at `http://localhost:PORT`, reachable from this Mac only |
| The person approves | on the iPhone with Face ID | in the Mac's browser with Touch ID |

Tell the person both, and let them choose. Tailscale is not required. If they want the iPhone
and Tailscale is missing, they install it on the Mac and the iPhone first
(https://tailscale.com/download). The set-up checks all of this in its first step. When
Tailscale is not ready it says why and waits: Enter checks again, `l` goes on with this Mac
only, `q` quits with nothing changed.

A passkey is made for one address, so the choice stays: moving the approval site from this
Mac only to the tailnet later, for a passkey on the iPhone, means `purge` and a new set-up,
once a passkey exists. The SecondKey iPhone app needs no new set-up. `--local-only` decides a
new set-up, also with Tailscale ready on the Mac; a Mac that is set up keeps its address,
whatever the command says.

## 2. Ask the person

- Which server to set up: a short name of their choice (for example `web1`) and its address,
  with the port if it is not 22.
- Which user to log in as on it (for example `root` or `ubuntu`).
- A name for the key (for example `work`). Suggest one from what they told you.
- How they want to be told that a request waits (NOTIFY below): `ntfy` (the free ntfy app on
  the iPhone, no account), `telegram` (a bot of their own; the set-up asks for its token at the
  terminal) or `none`. On this Mac only it is `none`, which the set-up proposes there: the menu
  bar shows a waiting request, and a notification's link would lead to the Mac's `localhost`. With `none` on the iPhone they can still turn on the approval site's own
  notifications afterwards (step 7), or see requests on the site's first page.

Find out how they reach the server today. If `~/.ssh/config` has an entry for it, note its name
(VIA below): it may hold a jump host, a port or a 1Password key that the plain address lacks.

```sh
grep -i -B4 "hostname *ADDRESS" ~/.ssh/config
ssh -o ConnectTimeout=10 VIA true        # or: ssh USER@ADDRESS true
```

If neither works, the person must first make their usual SSH reach the server; SecondKey uses it
once, in step 5, to put the new key there. 1Password may ask on the Mac to allow that.

If the server name they chose (NAME) is already an entry in `~/.ssh/config`, the set-up offers to
rename their entry to `NAME-old`, which keeps working. Tell them to accept: otherwise the two
entries mix, and with the key locked `ssh NAME` falls through to the old entry's keys and a
password prompt. VIA is then `NAME-old`.

## 3. Download nothing yourself

The command in step 4 downloads the package, checks that the SecondKey release key signed it, and
installs the copy it checked. Do not download a package for the person to install: nothing would
check it.

If the person would rather not run a script from the site, they can do the same by hand, in their
own terminal. The third command must say `Good "secondkey-release" signature`; if it does not, they
stop there:

```sh
cd ~/Downloads && curl -fLO https://github.com/secondkey-sh/secondkey/releases/download/v0.13.0/SecondKey-0.13.0.pkg && curl -fLO https://github.com/secondkey-sh/secondkey/releases/download/v0.13.0/SecondKey-0.13.0.pkg.sig
curl -fL -o secondkey-signers https://secondkey.secondstack.ai/release-signers
ssh-keygen -Y verify -f secondkey-signers -I secondkey-release -n secondkey-release -s SecondKey-0.13.0.pkg.sig < SecondKey-0.13.0.pkg
sudo installer -pkg SecondKey-0.13.0.pkg -target /
```

Then step 4 is only its second half, from `sudo /Library/SecondKey/setup.sh`.

## 4. Give the person one command to run

Fill in KEY, NAME, ADDRESS, USER and NOTIFY from step 2. For this Mac only, add `--local-only`:
the set-up then asks nothing at its first step, also when Tailscale is ready on the Mac. On a Mac that has SecondKey already, leave
`--notify NOTIFY` out: the set-up then keeps the notifications as they are, and `--notify none`
would turn them off. The person runs it in their own terminal: it asks for their Mac password,
which you must not ask for or type.

```sh
curl -fsSL https://secondkey.secondstack.ai/install.sh | sh && sudo /Library/SecondKey/setup.sh --key KEY --servers "NAME=ADDRESS" --users USER --notify NOTIFY --no-install --ssh-config 2>&1 | tee ~/secondkey-setup.log
```

It must end its first part with `SecondKey VERSION is installed`. If it says `nothing installed`,
the package or its signature was not right: stop, and tell the person what it said. Do not look
for another way to install it. If it says `nothing to do`, a newer SecondKey is
installed already: the person runs the second half alone.

The set-up runs in seven numbered steps. Lines with ✓ are done, lines with ! need a look, and
"▸ On your iPhone" marks what the person does on the phone, "▸ On this Mac" what they do in
Safari on the Mac. Tell the person what it will ask of
them:

1. **Where you approve** (step 1). Nothing to do when Tailscale is ready or the command has
   `--local-only`. Otherwise see step 1 above.
2. **Notifications** (step 5), if they are not set up yet. With `ntfy` it prints a topic name
   and the taps: install the free **ntfy** app, allow notifications, tap **+**, enter the name,
   leave "Use another server" off, tap **Subscribe**, then press Enter in the terminal. It sends
   a test notification and asks whether it arrived. With `none` it asks nothing.
3. **Your passkey** (step 6), if none is enrolled yet. It shows a QR code. On the iPhone, they scan
   it with the camera and create a passkey with Face ID. On this Mac only, the QR code does not
   work on a phone: they open the link printed under it in Safari on the Mac and create the
   passkey there. The page and the terminal then each show a short code. If the two are the
   same, they type `y`. That puts the passkey on the Mac's own list: the Mac unlocks only on
   approvals from passkeys on it.
4. **The new key** (step 7). It shows a QR code and a short code. They open the page (on this
   Mac only: the link under the code, in Safari on the Mac), check that the key shows the same
   code, choose who keeps the other half of its password, and tap **Confirm**. **Only my
   passkeys** is chosen as the page opens: nothing on the Mac can unlock the key without their
   passkey, but if every passkey is lost, the key has to be made again. **Approval service** is
   less secure and survives a lost passkey. The choice is theirs; do not make it for them.
5. **`~/.ssh/config`.** It adds one line at the top, so that `ssh NAME` goes through SecondKey,
   and keeps the old file as `~/.ssh/config.before-secondkey`. Their other entries stay.

With `--no-install` the set-up does not put the key on the server: it runs with `sudo`, where
the person's SSH keys and 1Password do not work. You do that in step 5, as the person.

Wait until they say it has finished, then read `~/secondkey-setup.log`. It ends with
`SecondKey is set up` and the `Approval site` address.

## 5. Put the key on the server

```sh
secondkey status                          # the key is listed as locked
secondkey key install KEY                 # or, with the name from step 2: secondkey key install KEY NAME --via VIA
```

`key install` uses the person's own ssh, adds one line to `~/.ssh/authorized_keys` on the server,
and then asks the server whether it accepts the key. The set-up log prints the exact command,
with VIA filled in. If VIA is also a SecondKey name, `key install` connects with the person's
`~/.ssh/config` minus SecondKey's line, so it still reaches the server the old way. Nothing is unlocked. To ask again later:
`secondkey key check KEY`. A server this Mac reaches only through a jump host shows as "could not
be reached" there; step 7 is the real test.

## 6. Connect the MCP server

For Claude Code:

```sh
claude mcp add --scope user secondkey -- secondkey mcp
```

For Codex:

```sh
codex mcp add secondkey -- secondkey mcp
```

The tools appear in a new session. Tell the person to start one.

## 7. Test once

If notifications were set up, ask the person whether the test notification arrived during the
set-up. If it did not, they fix that first: `sudo /Library/SecondKey/setup.sh notify` sets it up
again and tests it. With `none` on the iPhone, tell them of the approval site's own
notifications: they add the site to the Home Screen (Safari, **Share**, **Add to Home Screen**),
open it from there, sign in, and tap **Turn On Notifications** on its **Notifications** page.

Run the unlock in the background, and tell the person to approve it. It waits for about ten
minutes.

- On the iPhone: from the notification, or on the first page of the approval site (its address
  is on the `Approval site` line at the end of the log).
- On this Mac only: they open that address in Safari on the Mac, sign in with the passkey, and
  approve on the first page. The lock in the menu bar shows a clock while a request waits.

```sh
secondkey unlock KEY --for 5m --reason "test the set-up"
```

When it returns:

```sh
ssh NAME true && echo works
secondkey lock KEY
```

If this works and the person had another entry for the server in `~/.ssh/config` (step 2), tell
them that entry still reaches the server with their old key, around SecondKey. Removing it, and
that key's line on the server, is their decision.

Tell them of the **SecondKey** app in Applications: a lock in the menu bar, and a window whose
**Setup** page lists what is left to set up and what is optional.

# Using SecondKey

- Use the `secondkey` MCP tools: `scopes`, `request_access` with `key` set to the key's name
  (and `hosts` for only some of its servers), `ssh_run`, and `give_back_access`. Without MCP,
  the same works from the shell: `secondkey ssh --reason "..." NAME COMMAND` asks for an unlock
  of that one server if the key is locked, waits for the approval, and runs the command; or
  `secondkey unlock KEY --for 15m --reason "..."`, then `ssh NAME`. Afterwards
  `secondkey lock KEY`, or `secondkey lock all`.
- An unlock is for your session: you and the commands you run can use the key, other programs
  on the Mac cannot, and it locks when the session ends.
- Ask for the shortest time and only the servers you need. Give an honest, specific reason: the
  person sees it with the request, marked as your claim.
- Give the key back when you are done, unless it stays unlocked until the person locks it
  (`scopes` and `secondkey key until-locked KEY` say so): ask for that one with no time, leave
  it unlocked, and never run `secondkey lock` on it, which would end the person's unlock in
  every app.
- A key that is not for servers is not used with `ssh_run`: see
  [Keys that are not for servers](#keys-that-are-not-for-servers).
- `secondkey activity` lists what this Mac asked for and how each request ended.
- A denial is an answer. Never ask the person to work around SecondKey, to approve something
  without reading it, or to add another way in to the server.

# Add a server or a key

- **Servers already in the person's `~/.ssh/config`:** `secondkey import --list` shows them as
  JSON with the key proposed for each (`--fast` reads the file only, no DNS). The person runs
  `secondkey import` at their own terminal: it asks which servers, runs `sudo` once for the
  policy, waits while they confirm each new key with their passkey, renames their entries
  `NAME-old` and puts the keys on through them. Or they use **Add**, then **Servers…** in the
  SecondKey app.
- **Another server for an existing key:** the person adds it on the **Servers** page of the
  approval site, or with **Add Servers…** on the key's page in the app. Then put the key
  there: `secondkey key install KEY SERVER` (it goes through the person's `~/.ssh/config` entry
  for that address by itself; `--via NAME` names another).
- **A new key**, for other servers: the person runs

  ```sh
  sudo /Library/SecondKey/setup.sh add-key --key KEY --servers "NAME=ADDRESS" --users USER --no-install --ssh-config 2>&1 | tee ~/secondkey-setup.log
  ```

  It asks them to confirm the key with their passkey. Then you run `secondkey key install KEY`.
  Several servers go in one string: `"web1=203.0.113.10 nas=192.168.1.20:2222"`.
- **Another user on a key's servers:** the person runs `secondkey key users KEY root,deploy`,
  which asks for their password. Then you run `secondkey key install KEY`, so the servers
  accept the key for that user.

# Keys that are not for servers

Each is added by the person, at their own terminal or with **Add** in the SecondKey app. Every
one takes `sudo` once and a new key to confirm with their passkey, and some take a secret that
you must never ask for. Give them the command; do not run it.

| For | The person runs | You then use it with |
|---|---|---|
| GitHub, GitLab or another git host | `secondkey git add github` (or `gitlab`, or `ADDRESS[:PORT]`; `--key NAME` names the key). They paste the public key into the site's settings. | `git` as usual, over ssh |
| An AWS account | `secondkey aws add [NAME] [--region REGION] [--role ROLE-ARN]`. It asks for an IAM user's access key. It prints the lines for `~/.aws/config`, which hold no secret; `secondkey aws profile NAME` prints them again. | `aws --profile KEY ...` |
| An Azure tenant | `secondkey azure add [NAME] [--tenant TENANT]`. It opens Microsoft's sign-in in their browser. | `secondkey az ...` in place of `az ...`, or `secondkey azure run -- COMMAND` for another tool |
| A DigitalOcean team | `secondkey digitalocean add [NAME]`. It asks for an API token. | `secondkey doctl ...` in place of `doctl ...`, or `secondkey digitalocean run -- COMMAND` for another tool |
| Signing files | `secondkey sign add NAME --as NAMESPACE`. `secondkey sign signers NAME` prints the line for an allowed-signers file. | `secondkey sign file KEY FILE...`, which writes `FILE.sig` beside each file |

Using them:

- Unlock first, with `request_access` and `key` set to the key's name, and give your reason.
  `ssh_run` is not for these keys. If you run `git`, `aws`, `secondkey az` or `secondkey doctl`
  with the key locked, the command asks the person by itself and waits up to two minutes, with
  no reason of yours shown.
- Plain `az` and plain `doctl` do not use the key. With several keys for Azure or DigitalOcean,
  name one: `secondkey azure run KEY -- az ...`, `secondkey digitalocean run KEY -- doctl ...`.
- An unlock covers everything the git account, the access key, the person signed in, or the API
  token may do there: every repository, the whole account, every subscription, the whole team.
  Say in the reason what you will do, and do only that.
- Signing in or out of Azure (`secondkey azure signin`, `az login`, `az logout`) is the
  person's.
- What a cloud hands back can outlast the lock. AWS credentials end with the unlock, and an
  Azure token ends by itself about an hour after it was made. With DigitalOcean you are given
  no token, but what it answers is yours to keep safe: a kubeconfig, a registry login or a
  database password works after the key is locked. Fetch one only when the task needs it, and
  write it nowhere it stays.
- A key that signs files logs in nowhere. While it is unlocked you could sign any file as its
  namespace, and a signature cannot be taken back: sign only the files you named in the
  reason, and call `give_back_access` as soon as they are signed.

# More ways to approve

All of these are the person's to turn on, and each needs a passkey first. Tell them where; do
none of it for them.

- **Touch ID on this Mac.** In the SecondKey app, on the **Approvers** page, they turn on the
  switch in the **This Mac** row, then tap **Allow with Passkey** on the **Passkeys** page of
  the approval site if it shows the same code. A request then opens a window on the Mac, and
  one touch approves it.
- **Touch ID on another Mac of theirs.** It takes commands with `sudo` on both Macs
  (`secondkey approve-for add` on the Mac they will touch, `secondkey admin agent add` and
  `secondkey trust add` on this one) and their passkey; the user guide has the steps:
  https://secondkey.secondstack.ai/guide.html#touch-id-mac
- **The SecondKey iPhone app, with Face ID.** It also works with Tailscale off on the phone,
  through SecondKey's relay. The app is in the App Store
  (https://apps.apple.com/us/app/secondkey-secrets-for-agents/id6849417520); the user guide
  has the rest (https://secondkey.secondstack.ai/guide.html#iphone-app). To pair: `sudo secondkey admin phone add NAME` on the Mac (or
  **Add**, then **iPhone with Face ID…** in the app), scan the code in the iPhone app, compare
  the codes, and tap **Allow with Passkey** on the **Passkeys** page.
- **A key that stays unlocked until it is locked**, for keys like GitHub's:
  `secondkey key until-locked KEY on`, which asks for their password. An unlock for one app
  then lasts until they lock it, seven days at most. Every unlock is still approved.

# Where servers are written down

`secondkey servers` lists each server, its keys, its line in SecondKey's `ssh_config`, and the
person's own ssh config entries for it, with file and line. An entry with another name for the
same address goes around SecondKey: point it out, but do not delete it without asking.

# Remove a key

A key that was never made (the first page says **Not created yet**) the person can remove on the
approval site: **Remove this key** on its card. Any other key: the person runs
`sudo /Library/SecondKey/setup.sh remove-key KEY`. It takes the key's line off its servers with
the person's own SSH first, then deletes the key from the chip and removes it from SecondKey's
settings. If their own SSH cannot log in to a server, it stops: SecondKey may be their only way
in, and deleting the key would lock them out. Do not use `--force` to get past that unless the
person says so. `secondkey key uninstall KEY SERVER` takes a line off without deleting the key.
To take one server out of a key, the person runs `secondkey key remove-server KEY SERVER`.

Deleting or replacing a confirmed key, or forgetting the AWS access key, the Azure sign-in or
the DigitalOcean API token under one, takes an administrator's password. `secondkey key delete`,
`key rotate`, `aws remove`, `azure remove` and `digitalocean remove` refuse without a terminal
and change nothing: give the person the command to run.

# Uninstall

The person runs:

```sh
sudo /Library/SecondKey/setup.sh purge 2>&1 | tee ~/secondkey-purge.log
```

It first lists what it will delete and asks the person to type `purge`; anything else stops it
with nothing removed. It deletes only what the set-up made: fixed paths, the three hidden accounts
only if they still look as the set-up made them, and the person's own files as that person, not
as root. It backs up `~/.ssh/config` to `~/.ssh/config.before-purge` before it edits it, and does
not edit it at all if it is a link.

This removes everything on the Mac: the services and programs, the SecondKey app, the keys in
the chip, the passkeys' records and settings, `~/.secondkey`, the Tailscale address of the
approval site, the `Include` line at the top of `~/.ssh/config`, and the `secondkey` MCP server
in Claude Code and Codex. The person's other `~/.ssh/config` entries stay. The keys cannot be
made again: a server that accepts only them is no longer reachable through SecondKey, so check
with the person that they have another way in.

It cannot reach the iPhone. Tell the person to delete there, for a clean start:

- the passkey: in Passwords, search for the Mac's name, delete the entry;
- the ntfy topic, if they used one: in the ntfy app, swipe left on it;
- the SecondKey iPhone app's pairing, if they used it: unpair in the app's Settings.

The key's line on the servers is harmless once the key is gone, and a new key of the same name
replaces it.

# If something does not work

| Problem | What to do |
|---|---|
| No notification on the iPhone | `secondkey notify` says how the person is told now, and `secondkey notify test` sends a test. To set it up again the person runs `sudo /Library/SecondKey/setup.sh notify`: it shows the taps again and tests. Meanwhile they can approve on the approval site's first page. |
| The set-up says Tailscale is not installed, not connected, or gives no HTTPS certificates | The person fixes what it names and presses Enter to check again, or answers `l` to go on with this Mac only (step 1). |
| `ssh` says the key is locked | Unlock it first: `request_access` over MCP, or `secondkey ssh --reason "what for" SERVER COMMAND`, which asks for that server only, waits for the approval and runs the command. It refuses without `--reason` when there is no terminal. |
| The approval site does not load on the iPhone | Tailscale is off on the phone or signed in to another account, or another VPN on the phone is active at the same time. A set-up on this Mac only has its site at `localhost`: it opens on the Mac, never on a phone. |
| `secondkey unlock` or `request_access` says the Mac has no list of passkeys, or does not accept the passkey that approved | The person runs `sudo secondkey trust add` in their terminal and compares each code with the **Passkeys** page of the approval site. You cannot do this for them: it asks a person at a terminal. Then ask again. |
| `ssh_run` or `ssh -l USER` is refused for a user | The key logs in only as its own users; `scopes` lists them. Use one of those, or see "Another user" under [Add a server or a key](#add-a-server-or-a-key). |
| `Permission denied (publickey)` while unlocked | Run `secondkey key check KEY`. If a server does not accept the key, run `secondkey key install KEY`. |
| `key install` says the line is on the server but the server refuses the key | The server's sshd must read `~/.ssh/authorized_keys` and accept `ecdsa-sha2-nistp256` keys. Tell the person; changing sshd is theirs to decide. |
| The set-up stopped half way | The person runs the same command again. It is safe to repeat, and keeps what was done. |
| The MCP tools are missing | Start a new session. |

The person can see the service status with `sudo /Library/SecondKey/setup.sh status`, or on the
app's **Services** page. Logs are in `/var/log/secondkey-*.log`.
