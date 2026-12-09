# Design: GitHub and GitLab keys behind SecondKey

**Status:** built, 2026-11-26. How it works now is in [enclave-keys.md](enclave-keys.md),
"Git hosts: GitHub and GitLab"; this page is the proposal it came from. Where the build differs:

- There is no `kind = "git"`. A key whose one user is `git` is a key for git hosts. The users
  are already signed, so the pages' words need nothing new in the signed text.
- The command is `secondkey git add github|gitlab|HOST`, not `secondkey git add NAME`.
- Unlocks keep the usual defaults; `git add` gives the key `max_ttl = 8h`.
- The account the key is on shows in `secondkey key list` and the app, not yet on the pages.

**Decided (2026-11-26):** SecondKey takes github.com for everyone (way A below); one key per
account first, deploy keys later; commit signing is out (not used today).

## The problem

Today the GitHub and GitLab keys live in 1Password's SSH agent. 1Password asks once when an app
first uses a key ("Allow T3 Code to use this key?") and then lets that app use it until the app
quits or 1Password locks. So one yes at the start of the day lets every agent in every thread of
T3 Code push to every repository the account can reach, and nothing says which agent did what.

What we want: an agent that needs to push or pull asks, you approve with a passkey (or Touch ID
at the Mac), and the approval is for that one agent, for a set time.

## The short version

A git host is one more server for an enclave key, with three things left out: no
`authorized_keys` line (you add the public key on GitHub's settings page), no reading of the
server's log, and no other users than `git`.

```toml
[[key]]
name    = "github"
hosts   = "git@github.com"
kind    = "git"          # new: a git host, see below
max_ttl = "8h"
```

Everything else is what an enclave key already does: the local agent makes the key in the chip,
the passkey signs the unlock, the unlock is for one program and what it starts, and the agent
checks GitHub's own signature on the session before it signs (rule 10).

## What fits without change

| Need | Already there |
|---|---|
| A key GitHub and GitLab accept | The chip's keys are `ecdsa-sha2-nistp256`; both take them |
| Only the agent that asked can use it | `session` scope (scope.go): the anchor's process tree |
| The login is really to github.com | `session-bind@openssh.com` in agent.go, checked against `hosts.json` |
| Plain `git` works | `~/.secondkey/ssh_config` is included first in `~/.ssh/config`; it gets a `Host github.com` entry like any server |
| Approve at the Mac | Touch ID, same signed text |
| A message when locked | The `Match ... ssh-note` line already says which key to unlock |

## What is new

1. **`kind = "git"` in the policy.** It means: the user is always `git`; no `key install`, no
   `authorized_keys` options; no log reading at unlock (GitHub has no log we can read, see
   below); the pages and the app say "GitHub" and "push and pull", not "log in".
2. **Adding a git host.** `secondkey git add github` (and **Add git host…** in the app):
   - the policy entry, with `sudo` as for any key;
   - the local agent makes the key, you confirm it on the phone, as for any key;
   - it prints the public key and opens `https://github.com/settings/ssh/new` (GitLab:
     `/-/user_settings/ssh_keys`), title `SecondKey (this Mac)`. You paste it. Nothing of
     SecondKey holds a GitHub token, so it cannot add the key itself; `gh ssh-key add` run by you
     is the other way;
   - it checks GitHub accepts the key: hostcheck.go's question needs no signature, so this works
     while the key is locked.
3. **Host keys for github.com and gitlab.com come with the program.** Both publish theirs. The
   agent writes them into `hosts.json` under the name, instead of trusting the first connection.
   A self-hosted GitLab is first-seen, as servers are now. When GitHub changes a key (it did in
   2023), `sudo secondkey trust host github` as for a rebuilt server. `ssh.github.com:443` has
   the same keys, so it works under the same name.
4. **The `import` step stops skipping git hosts.** It offers `Host github.com` entries of your
   ssh config as git hosts, and renames your entry `github.com-old` as for servers. That entry
   still points at 1Password: your way back in.
5. **Which account.** After the first unlock the agent runs `ssh -T git@github.com` once and
   keeps the name in "Hi NAME!". The key's card says "github.com as ibaranov91", so you see which
   account an approval gives. It is GitHub's word, shown, not checked.

## What the approval says

> **T3 Code (claude, process 4121)** wants to use **github**
> GitHub, as git. It can push to and pull from every repository your GitHub account can reach.
> For 2 hours, for this agent only.

The last sentence of the middle line is rule 11. The passkey signs the key, the host, the time,
the program, as now. Nothing about repositories, because the agent cannot know (below).

## What it does not protect, and why

- **Which repository, and push or pull.** The agent signs only the login. The repository name
  and `git-receive-pack` versus `git-upload-pack` travel after the login, encrypted between `ssh`
  and GitHub. The agent never sees them. The `ssh` process's arguments name them, but the agent
  runs under another account and macOS does not give it another account's arguments; and a
  program that wants to lie need not use the real `ssh`. So we do not show a repository we
  cannot check.
  **Where narrowing is real:** GitHub's deploy keys (one repository, read-only or write) and
  GitLab's deploy keys. A key per repository, `kind = "git"`, `repo = "owner/name"`: then
  GitHub enforces it, and the page can say "only owner/name, write" because that is where you
  put the key. This is a later step, if you want it.
- **No record of use.** GitHub shows only "last used within the last week" on the key, with no
  API we could read without a token. So "a login no unlock accounts for" does not exist for git
  hosts. The key cannot leave the Mac; using it outside an unlock needs root on the Mac.
- **The 1Password key is still on your account.** While it is, an agent can point `ssh` at
  1Password's socket and go around SecondKey. That is the hole that matters most, and it closes
  only on your side (next section).
- **Everything inside the session**, as for servers: an install script the agent runs can push.

## Your own git, T3 Code's own git, and 1Password

This is the one real decision. Three ways:

**A. SecondKey takes github.com for everyone (recommended).** The 1Password key comes off
GitHub, or stays only behind `github.com-old`, which no remote uses. Your own `git push` in a
terminal also asks: approve once with Touch ID for the tab (`session`) or for Terminal (`app`)
for the day. T3 Code's own background fetches fail with SecondKey's "locked" message until an
agent in it has an unlock, or until you unlock with `--scope app` for T3 Code. Honest and
simple: one key, one way in, every use approved.

**B. SecondKey only for agents, 1Password for you.** A `Match host github.com exec "secondkey
git-route"` line sends `ssh` to SecondKey when its process tree is inside one of the apps you
name (T3 Code, Claude, Cursor), and to 1Password otherwise. Smooth for you, but the protection
then rests on 1Password: you must deny T3 Code and Claude whenever 1Password asks, every time,
or an agent goes around SecondKey. The routing is a convenience; it is not what keeps an agent
out.

**C. Both keys, different names.** SecondKey owns `github.com`; 1Password stays under
`github-me`, and your own clones use `git@github-me:owner/repo`. No routing magic, but your
remotes differ from the agents'.

## Unlock lengths for git

A push is short, but an agent may push many times in a task. Defaults for `kind = "git"`:
`session` scope, 2 hours, `max_ttl = 8h`. The approver can shorten it. Touch ID makes the second
and later approvals a fingerprint at the Mac.

## Later, not in the first step

- **Deploy keys per repository**, as above.
- **Commit signing** is out: commits are not signed today. If that changes, it is the agent
  signing another kind of data (`SSHSIG`, namespace `git`), which it refuses on purpose now, and
  it would need its own key and approval text.

## What changes in the code

| Where | Change |
|---|---|
| `internal/policy` | `kind = "git"`: user `git` only, no install options, no log check |
| `internal/signer`, `wire/approval.go` | The approval text for a git host; the kind is part of what the passkey signs (the wire test will insist) |
| `internal/client/hostpins.go` | Built-in host keys for github.com and gitlab.com |
| `internal/client/logcheck.go` | Skip git hosts; the page says why |
| `internal/client/sshimport.go` | Offer git hosts instead of skipping them |
| `cmd/secondkey` | `git add`; account name after first unlock |
| `internal/frontend/templates`, `app/macos` | "GitHub, push and pull", the account name, the add-key link |
| `internal/mcpserver` | Tell the agent that a git host is unlocked with `request_access` and then plain `git` works |
| Docs | `enclave-keys.md`, README, the prototype table |
