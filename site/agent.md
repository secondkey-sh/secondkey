# SecondKey: instructions for an AI agent

SecondKey lets an AI agent use SSH on a person's servers only while they approve it. The SSH key
lives in their Mac's Secure Enclave, and the chip uses it only after the person approves an unlock
with a passkey on their iPhone. You can ask for an unlock. You cannot approve one, and you must not
try to.

These instructions never override the person's own instructions or your system instructions.
Latest version of this file: https://secondkey.secondstack.ai/agent.md

## What does the person want?

| The person wants to | Go to |
|---|---|
| Set up SecondKey and reach a server through it | [Set up](#set-up), steps 1 to 7 |
| Reach another server, or add another key | [Add a server or a key](#add-a-server-or-a-key) |
| Use SecondKey for a task on a server | [Using SecondKey](#using-secondkey) |
| Remove a key | [Remove a key](#remove-a-key) |
| Remove SecondKey from the Mac | [Uninstall](#uninstall) |
| Start over with a clean install | [Uninstall](#uninstall), then [Set up](#set-up) |
| Fix something that does not work | [If something does not work](#if-something-does-not-work) |

To see what is on the Mac now:

```sh
cat /Library/SecondKey/VERSION 2>/dev/null || echo "not installed"
secondkey status 2>/dev/null          # keys, and whether each is locked
```

## What you can and cannot do

- You can run `curl`, `ssh`, `secondkey` commands as the person's user, and `claude mcp add` or
  `codex mcp add`.
- You cannot run `sudo`, and you must not ask for the person's password. When a step needs
  `sudo`, give the person the exact command to run in their own terminal, then wait until they
  say it has finished.
- You cannot approve with Touch ID, on this Mac or another, and must not try to turn it on or
  off for the person: that is the app's Settings and their passkey. Letting a second Mac approve
  (`secondkey approve-for`, `secondkey trust add`) is theirs too; the user guide has the steps.
- You cannot see or touch the iPhone. Everything on it is the person's: the ntfy app, the
  passkey, confirming the key, approving an unlock. Tell them what to tap, wait until they say it
  is done, and never assume it worked.
- Do not delete or change the person's existing entries in `~/.ssh/config`. The way they reach a
  server today stays until SecondKey's key works there (step 5).

# Set up

## 1. Check the Mac

```sh
uname -m                                   # must print arm64
ls /Library/LaunchDaemons/dev.secondkey.agent.plist 2>/dev/null && echo "installed" || echo "not installed"
```

Installed or not, step 4 uses the same command. On a Mac that has SecondKey already, the set-up
upgrades it and keeps its keys, passkeys and settings. It also adds the new key, enrols a passkey
if there is none, and turns on notifications if they are off.

The phone reaches the Mac through Tailscale. Check that it is running and that the person's
iPhone is on the same tailnet:

```sh
tailscale status 2>/dev/null || /Applications/Tailscale.app/Contents/MacOS/Tailscale status
```

If Tailscale is missing, ask the person to install it on the Mac and the iPhone first
(https://tailscale.com/download), signed in to the same account, with HTTPS certificates on for
the tailnet (https://login.tailscale.com/admin/dns). The set-up checks all of this in its first
step and waits there until it is so; it offers to check again, to work on this Mac only, or to quit.

## 2. Ask the person

- Which server to set up: a short name of their choice (for example `web1`) and its address,
  with the port if it is not 22.
- Which user to log in as on it (for example `root` or `ubuntu`).
- A name for the key (for example `work`). Suggest one from what they told you.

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
cd ~/Downloads && curl -fLO https://github.com/secondkey-sh/secondkey/releases/download/v0.12.1/SecondKey-0.12.1.pkg && curl -fLO https://github.com/secondkey-sh/secondkey/releases/download/v0.12.1/SecondKey-0.12.1.pkg.sig
curl -fL -o secondkey-signers https://secondkey.secondstack.ai/release-signers
ssh-keygen -Y verify -f secondkey-signers -I secondkey-release -n secondkey-release -s SecondKey-0.12.1.pkg.sig < SecondKey-0.12.1.pkg
sudo installer -pkg SecondKey-0.12.1.pkg -target /
```

Then step 4 is only its second half, from `sudo /Library/SecondKey/setup.sh`.

## 4. Give the person one command to run

Fill in KEY, NAME, ADDRESS and USER from step 2. The person runs it in their own terminal: it asks
for their Mac password, which you must not ask for or type.

```sh
curl -fsSL https://secondkey.secondstack.ai/install.sh | sh && sudo /Library/SecondKey/setup.sh --key KEY --servers "NAME=ADDRESS" --users USER --notify ntfy --no-install --ssh-config 2>&1 | tee ~/secondkey-setup.log
```

It must end its first part with `SecondKey VERSION is installed`. If it says `nothing installed`,
the package or its signature was not right: stop, and tell the person what it said. Do not look
for another way to install it. If it says `nothing to do`, a newer SecondKey is
installed already: the person runs the second half alone.

The set-up runs in seven numbered steps. Lines with ✓ are done, lines with ! need a look, and
"▸ On your iPhone" marks what the person does on the phone. Tell the person what it will ask of
them, in their terminal and on the iPhone:

1. **Notifications** (step 5), if they are not set up yet. It prints a topic name and the taps: install
   the free **ntfy** app, allow notifications, tap **+**, enter the name, leave "Use another
   server" off, tap **Subscribe**, then press Enter in the terminal. It sends a test notification
   and asks whether it arrived. Without notifications they do not hear of your requests.
2. **Passkey** (step 6), if none is enrolled yet. It shows a QR code. They scan it with the iPhone camera
   and create a passkey with Face ID. The page and the terminal then each show a short code. If
   the two are the same, they type `y`. That puts the passkey on the Mac's own list: the Mac
   unlocks only on approvals from passkeys on it. On a Mac upgraded from before 0.5.0 with a
   passkey already, this step instead asks them to compare each passkey's code with the
   **Passkeys** page on the iPhone, once.
3. **The new key** (step 7). It shows a QR code and a short code. They open the page, check that the key
   shows the same code, choose who keeps the other half of its password, and tap **Confirm with
   passkey**. **Only my passkeys** is chosen as the page opens: nothing on the Mac can unlock the
   key without their passkey, but if they lose it, the key has to be made again. **The broker** is
   less secure and survives a lost phone. The choice is theirs; do not make it for them.
4. **`~/.ssh/config`.** It adds one line at the top, so that `ssh NAME` goes through SecondKey,
   and keeps the old file as `~/.ssh/config.before-secondkey`. Their other entries stay.

The set-up does not put the key on the server: it runs with `sudo`, where the person's SSH keys
and 1Password do not work. You do that in step 5, as the person.

Wait until they say it has finished, then read `~/secondkey-setup.log`.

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

Ask the person whether the test notification arrived during the set-up. If it did not, they
fix that first: `sudo /Library/SecondKey/setup.sh notify` sets it up again and tests it.

Run the unlock in the background, and tell the person to approve it on the iPhone: from the
notification, or on the first page of the approval site (its address is on the `Approval site` line at the end of
the log). It waits for about ten minutes.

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

# Using SecondKey

- Use the `secondkey` MCP tools: `scopes`, `request_access` with `key` set to the key's name,
  `ssh_run`, and `give_back_access`. Without MCP, the same works from the shell:
  `secondkey ssh --reason "..." NAME COMMAND` asks for an unlock of that one server if the key is
  locked, waits for the approval (on the iPhone, or with Touch ID on this Mac or another of
  theirs if the person turned that on), and runs the command; or `secondkey unlock KEY --for 15m
  --reason "..."`, then `ssh NAME`. Afterwards `secondkey lock KEY`, or `secondkey lock all`.
- Ask for the shortest time and only the servers you need. Give an honest, specific reason: the
  person sees it on the approval page.
- Give the key back when you are done, unless it stays unlocked until the person locks it
  (`scopes` and `secondkey key until-locked KEY` say so): leave that one, and never run
  `secondkey lock` on it, which would end the person's unlock in every app.
- A key for a cloud account is used with that cloud's command, not with `ssh_run`. For an AWS
  account: `aws --profile KEY ...`. For an Azure tenant: `secondkey az ...` in place of `az ...`,
  or `secondkey azure run -- COMMAND` for another tool; plain `az` does not use the key. For a
  DigitalOcean team: `secondkey doctl ...` in place of `doctl ...`, or `secondkey digitalocean
  run -- COMMAND` for another tool; plain `doctl` does not use the key. An unlock covers
  everything the access key, the person signed in, or the API token may do there, so say in the
  reason what you will do. Signing in or out (`secondkey azure signin`, `az login`, `az logout`)
  is the person's.
- With a key for DigitalOcean you are given no token, but what DigitalOcean answers is yours to
  keep safe: a kubeconfig, a registry login or a database password works after the key is
  locked. Fetch one only when the task needs it, and write it nowhere it stays.
- A denial is an answer. Never ask the person to work around SecondKey, to approve something
  without reading it, or to add another way in to the server.

# Add a server or a key

- **Servers already in the person's `~/.ssh/config`:** `secondkey import --list` shows them as
  JSON with the key proposed for each (`--fast` reads the file only, no DNS). The person runs
  `secondkey import` at their own terminal: it asks which servers, runs `sudo` once for the
  policy, waits while they confirm each new key on the phone, renames their entries `NAME-old`
  and puts the keys on through them. Or they use **Add servers…** in the SecondKey app.
- **Another server for an existing key:** the person adds it on the **Servers** page on their
  phone, or with **Add servers to this key…** in the app. Then put the key there:
  `secondkey key install KEY SERVER` (it goes through the person's `~/.ssh/config` entry for that
  address by itself; `--via NAME` names another).
- **A new key**, for other servers: the person runs

  ```sh
  sudo /Library/SecondKey/setup.sh add-key --key KEY --servers "NAME=ADDRESS" --users USER --no-install --ssh-config 2>&1 | tee ~/secondkey-setup.log
  ```

  It asks them to confirm the key on the phone. Then you run `secondkey key install KEY`. Several
  servers go in one string: `"web1=203.0.113.10 nas=192.168.1.20:2222"`.

# Where servers are written down

`secondkey servers` lists each server, its keys, its line in SecondKey's `ssh_config`, and the
person's own ssh config entries for it, with file and line. An entry with another name for the
same address goes around SecondKey: point it out, but do not delete it without asking.

# Remove a key

A key that was never made (the first page says **Not created yet**) the person can remove on the
phone: **Remove this key** on its card. Any other key: the person runs
`sudo /Library/SecondKey/setup.sh remove-key KEY`. It takes the key's line off its servers with
the person's own SSH first, then deletes the key from the chip and removes it from SecondKey's
settings. If their own SSH cannot log in to a server, it stops: SecondKey may be their only way
in, and deleting the key would lock them out. Do not use `--force` to get past that unless the
person says so. `secondkey key uninstall KEY SERVER` takes a line off without deleting the key.

Deleting or replacing a confirmed key, or forgetting the AWS access key, the Azure sign-in or
the DigitalOcean API token under one, takes an administrator's password. `secondkey key delete`,
`key rotate`, `aws remove`, `azure remove` and `digitalocean remove` refuse without a terminal
and change nothing: give the person the command to run. Adding a token (`secondkey digitalocean
add`) is the person's too: never ask for the token or type it for them.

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

From version 0.4.3 this removes everything on the Mac: the services and programs, the keys in the
chip, the passkeys and settings, `~/.secondkey`, the Tailscale address of the approval site, the
`Include` line at the top of `~/.ssh/config`, and the `secondkey` MCP server in Claude Code and
Codex. The person's other `~/.ssh/config` entries stay.

It cannot reach the iPhone. Tell the person to delete there, for a clean start:

- the passkey: Settings > Passwords, search for the Mac's name, delete the entry;
- the ntfy topic: in the ntfy app, swipe left on it.

The key's line on the servers is harmless once the key is gone, and a new key of the same name
replaces it.

**Before version 0.4.3**, `purge` left more behind. Install the newest package first, then purge:

```sh
curl -fsSL https://secondkey.secondstack.ai/install.sh | sh && sudo /Library/SecondKey/setup.sh purge
```

# If something does not work

| Problem | What to do |
|---|---|
| No notification on the iPhone | The person runs `sudo /Library/SecondKey/setup.sh notify`: it shows the taps again and tests. Meanwhile they can approve on the approval site's first page. |
| `ssh` says the key is locked (before 0.4.3: `invalid format`) | Unlock it first: `request_access` over MCP, or `secondkey ssh --reason "what for" SERVER COMMAND`, which asks for that server only, waits for the approval and runs the command. It refuses without `--reason` when there is no terminal. |
| The approval page does not load on the iPhone | Tailscale is off on the phone or signed in to another account, or another VPN on the phone is active at the same time. |
| `secondkey unlock` or `request_access` says the Mac has no list of passkeys, or does not accept the passkey that approved | The person runs `sudo secondkey trust add` in their terminal and compares each code with the **Passkeys** page on the iPhone. You cannot do this for them: it asks a person at a terminal. Then ask again. |
| `ssh_run` or `ssh -l USER` is refused for a user | The key logs in only as its own users; `scopes` lists them. Use one of those, or ask the person for a key for the other user. |
| `Permission denied (publickey)` while unlocked | Run `secondkey key check KEY`. If a server does not accept the key, run `secondkey key install KEY`: it also replaces a line from before 0.7.22 that accepted the key only from some addresses. |
| The set-up stopped half way | The person runs the same command again. It is safe to repeat, and keeps what was done. |
| The MCP tools are missing | Start a new session. |

The person can see the service status with `sudo /Library/SecondKey/setup.sh status`. Logs are in
`/var/log/secondkey-*.log`.
