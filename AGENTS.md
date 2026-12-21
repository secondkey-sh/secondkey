# Working on SecondKey

For AI coding agents and people working in this repository.

SecondKey lets an AI agent use SSH only while a person has approved it with a passkey on their
phone. A self-hosted broker sits between the agent and the hosts. It is a prototype and has not
been reviewed.

The current focus is **enclave keys on a Mac**: an SSH key in the Mac's Secure Enclave that the
chip will not use without a password, which the broker releases for a set time after an approval.
By default the broker (signer and front end) and the local agent all run on the one Mac, as three
services under three hidden accounts.
The older **certificate modes** share the same broker and are kept working.

## Read first

- [docs/enclave-keys.md](docs/enclave-keys.md): how the Mac mode works, what it protects against,
  where things are installed. Start here.
- [docs/enclave-keys-prototype.md](docs/enclave-keys-prototype.md): what was measured on the chip,
  what is built, what is not.
- [docs/enclave-keys-requirements.md](docs/enclave-keys-requirements.md): the requirement numbers
  (E-K1, E-R3, ...) that comments and tests refer to.
- [docs/spec-v1.md](docs/spec-v1.md): the broker, passkeys, policy file, audit log, certificates.
- [README.md](README.md): what is built and how to run it.

## Layout

| Path | What it is |
|---|---|
| `cmd/secondkey` | The one binary: broker (`signer`, `serve`, `admin`) and agent machine (`agent`, `unlock`, `key`, `request`, `ssh`, `mcp`, ...) |
| `internal/signer` | The trusted core: policy, CA, the broker's halves of unlock passwords, passkey checks, grants, audit log. `keys.go` is the enclave-key side; `portal.go` is what the pages show and change beyond requests: key states, servers, passkeys; `logins.go` finds logins no unlock accounts for; `presence.go` is whether the person is at the Mac, which only delays a phone notification; `macs.go` is one Mac's Touch ID approving another Mac's request, and what that Mac is told of the other's keys; `phones.go` is an iPhone's Face ID approving a Mac's request: pairing at the console, its sealed calls, and the little it may do: approve on all the servers asked or fewer, for the time asked or shorter, or deny, with Face ID, and lock a key with a tap and no face; `phonekeys.go` is what a phone reads beside: the keys and the Activity, by name, with no face |
| `internal/signerd` | Puts the signer behind two local sockets: one for the front end, one for the console |
| `internal/frontend` | The network-facing process: agent API relay and the approval pages (`templates/`, `assets/`) |
| `internal/client` | The agent machine. `sshimport.go` reads servers from an ssh config for `secondkey import`; `agent.go` is the local agent and the user-side `Front`; `destroy.go` is who may have it delete or replace a key, or forget an access key: as a service, for a key in use, only root, who gets nothing else from it; `approval.go` checks the passkey signature behind an unlock against the Mac's own list; `hostpins.go` remembers servers' host keys; `sshnames.go` leaves a server out of ssh's configuration while its name means another place on this Mac, until a person there says yes; `keys.go` creates keys; `halves.go` splits the chip's password and picks new halves at each unlock; `scope.go` decides which programs may use an unlocked key, from the process tree; `hostcheck.go` asks servers whether they accept a key; `logcheck.go` reads their logs of logins; `cloud.go` keeps an AWS access key under a key, encrypted to the key's second chip key, and hands out credentials made from it; `aws.go` is the three calls to AWS that needs, signed here with no SDK; `signfile.go` asks the agent to sign a file and writes the signature in `ssh-keygen`'s format, for a key that signs files; `macs.go` is both sides of one Mac approving for another: the list entry and the copies on the Mac that asks, the link, the watch, the prompt and what the app is shown of the other Mac's keys on the Mac that approves; `phones.go` is an iPhone on the Mac's list and the copies locked to it; `client.go` is the certificate client |
| `internal/ownfile` | Replaces a file in a folder that belongs to another account, as root does with the policy and the local agent's files, without following a link put there. Every such write goes through it, and `setup.sh` writes the policy as the signer's account instead |
| `internal/enclave` | Go wrapper around the Secure Enclave helper |
| `helper/enclave` | The Swift helper, `secondkey-enclave`: the only code that talks to the chip. It makes two kinds of key under a password: one that signs logins, and one that only agrees on a shared secret, for what a key keeps under it |
| `app/macos` | The menu bar app (SwiftUI). A client of the local agent's socket and the installed `secondkey`, like the commands: no secret, and no approval except Touch ID (`TouchID.swift`), with keys the local agent keeps and hands only to the installed app, after a passkey allowed them. For a key kept with passkeys the agent locks a copy of each new half to the Touch ID box key, and the app passes back only the chip's shared secret that opens it (`internal/client/touchid.go`, `internal/signer/touchid.go`). `OtherMacs.swift` is the page and the map of a Mac this one approves for: it shows what that Mac's broker says and must not gain a button that locks or unlocks. `AddElsewhere.swift` adds a key on that Mac by running the installed `secondkey` there over your own ssh, in a terminal: that Mac's agent makes the key, and this app never handles its secrets. `Provision.swift` adds keys through the system's admin dialog and must check every value it puts in that command. `KeyTimes.swift` changes a key's longest and usual unlock the same way, and `KeySettings.swift` its users, whether only the approval pages may unlock it, and takes a server out of it (its line off first, with your own ssh); `MoveServer.swift` gives a server a key of its own, or another key, with the steps of `secondkey key move-server`. `AddSign.swift` is the sheet for a key that signs files, its signers line, and Sign files…, which opens a terminal on the installed `secondkey sign file`: the app signs nothing itself. `ConfirmKey.swift` leads a person through confirming a new key with a passkey in Safari on this Mac: it opens the approval site at the key's card and reads the status, and must never gain a way to confirm a key itself. `AddAWS.swift` is the sheet for an AWS account: the one secret the app ever handles is an access key typed there, which goes only to the local agent's socket and is cleared once stored. Its types mirror `AgentRequest` and `AgentReply` in `internal/client/agent.go` and must change with them. `packaging/macos/build-app.sh` builds and signs it ad hoc |
| `internal/channel` | How an iPhone and the signer talk: one sealed call, signed by the phone's device key, and one sealed answer. No networking, so the signer can use it; whatever carries the frames can read none |
| `internal/phone/softphone` | A software iPhone for tests: what the closed iPhone app must do, in Go. It must change with the app and with `swift/SecondKeyProtocol`. Never pair it with a real broker |
| `swift/SecondKeyProtocol` | The open Swift package the closed iPhone app is built on: the sealed frames, the request's hash, the text Face ID signs (fewer servers in it as Go writes them) and the check before it signs, which refuses a server the request did not name; the keys and Activity it reads (`Reading.swift`); and a lock with a tap (`Locking.swift`). `internal/signer/swift_test.go` builds it with `swiftc` and runs it against the signer; it must change with `internal/channel`, `internal/wire/phone.go` and `internal/wire/phonekeys.go`. The closed app's demo Mac holds a pretend signer that copies `internal/signer/phones.go` and must change with it |
| `relay` | The relay: a Cloudflare Worker (plain JavaScript, no dependencies) that holds the iPhone app's push key and asks Apple to show a notification when a front end says something waits that the approval site would announce: an unlock, a certificate request or a new key, a login without an unlock, and, quietly under the same collapse id, that nothing of a sort waits any more (`internal/notify/wake.go`). It is told a phone's push address and a kind, never anything of a request, and writes every word of a notification itself: it must never take a text, a link or a name from a caller (rule 9). It is not trusted and a notification approves nothing. It also carries the iPhone app's sealed frames to a Mac the phone cannot reach, and the sealed answers back (`src/mailbox.js`, a Durable Object the Mac's front end keeps a WebSocket open to): it must never read, keep or change a frame, and only the holder of a pass the Mac's signer signed may listen on that Mac's mailbox. `go test ./internal/notify` runs its own tests (`node --test relay/test/`) and runs it in Node against the front end's call; `test/serve.mjs` is the same for `enclave.sh`. The owner deploys it and puts the push key there himself (`wrangler secret put`); never ask for that key or for the Cloudflare login |
| `internal/mailbox` | The name of a Mac's mailbox at the relay and the pass that lets its front end listen there, signed by the signer. No networking, so the signer can use it. `Check` is the relay's check in Go, and a test holds the two together |
| `internal/wsock` | The client's half of a WebSocket, written here: what the front end keeps open to the relay (`internal/frontend/mailbox.go`) |
| `internal/sealbox` | Encrypts a password to a key. `internal/frontend/assets/box.js` does the same in the approver's browser, and checks a challenge against the intent it names; a test runs it in Node against the Go code, and the two must change together |
| `internal/passkey` | Hand-written WebAuthn (ES256) verification. `softkey` is a software passkey for tests; `softkey/page.go` does what the approval page does with it, and must change with `app.js` |
| `internal/policy`, `audit`, `wire`, `notify`, `webpush`, `hostsetup`, `mcpserver` | Policy file, hash-chained log, shared message types, notifications, host scripts, MCP tools. `webpush` encrypts a notification to a phone and signs the push service's token, with no networking, so the signer can sign; `assets/sw.js` shows it on the phone. `wire/approval.go` is the text a passkey signs and the hash of a request, written by the signer and checked by the local agent from the one copy; `wire/valid.go` is the shapes of names; `wire/cloud.go` is what marks a key for an AWS account: the user `aws` and servers named `aws-<account>`, both in the signed text; `wire/signing.go` is the same for a key that signs files, the user `sign` and servers named `sign-<namespace>`, and reads what OpenSSH has a key sign for a file; `wire/phone.go` is everything an iPhone is sent and sends of requests: a test fails when it is sent a field of a request that the hash lacks; `wire/phonekeys.go` is what it reads of keys and Activity, each field held by a test |
| `packaging/macos/setup.sh` | Guided set-up of everything on one Mac: three services under three hidden accounts, the passkey by QR code, a first key. Needs root and a person at the terminal |
| `packaging/macos/build-pkg.sh` | Makes the installer package in `dist/`, with the menu bar app for `/Applications`. No root |
| `packaging/macos/build-commit.sh` | Builds that package from a commit written out into an empty folder, so nothing uncommitted gets in, and checks the Go version against `go.mod`. `release.sh` builds with it |
| `packaging/macos/release.sh` | Builds and signs a release, and publishes it with one `git push` (no GitHub token): the tag and a branch of signed files, from which `.github/workflows/release.yml` makes the GitHub release after checking every signature. The release key is a SecondKey key that signs files, or a key in a file with a passphrase; only the owner unlocks either; never run it without being asked |
| `packaging/macos/install.sh` | The one-command installer, fetched with curl and piped to sh from the site: downloads from the GitHub releases, checks the release signature, then has root check it again on its own copy and install that. The text root runs (`AS_ROOT`) is the same as `Update.asRoot` in `app/macos/Update.swift` and must change with it. The Pages workflow fills in the key and the newest version, the least it takes. `packaging_test.go` tests it and the other scripts with stand-ins for `sudo` and the installer |
| `site` | The documentation site, `https://secondkey.secondstack.ai`: quickstart, user guide, architecture, the instructions for AI agents. `.github/workflows/pages.yml` publishes it on GitHub Pages at each push |
| `packaging/macos/service.sh` | Installs only the local agent as a service, for a broker on another machine. Needs root |
| `test/e2e` | `enclave.sh` (Mac, real chip), `run.sh` (certificates, containers in OrbStack), `demo.sh` (the estate left running). `testkey` is the software passkey and `testphone` the software iPhone they use |
| `test/app` | The menu bar app's tests, a plain runner built with `swiftc` and `-D PROBE -D TESTS` (no Xcode): `ContractTests.swift` holds the app's JSON against the Go types through `contract/`, a Go program that answers as the local agent with the same ssh-agent library; `StoreTests.swift` drives `Store` against `FakeAgent.swift`, a socket in a temporary folder; `LogicTests.swift` the app's own rules and the commands it builds; `UpdateTests.swift` what it has root run to install a release, with stand-ins; `ViewTests.swift` draws every view of `.claude/skills/app-ui/panes.swift`. In a test build the app's `#if TESTS` lines record instead of opening a terminal, a window, a notification or a browser, and `Store.asRoot` and `Store.touchIDSign` are recorders, so no administrator dialog and no finger |

## Build and test

```
go build ./... && go vet ./...
go build -o bin/secondkey ./cmd/secondkey
swiftc -O helper/enclave/main.swift -o bin/secondkey-enclave
packaging/macos/build-app.sh  # the menu bar app, dist/SecondKey.app
go test ./...                 # unit tests; the enclave test skips where there is no chip
test/app/run.sh               # the menu bar app's tests: fake agent, JSON against Go, every view drawn; no root, about twenty seconds
test/e2e/enclave.sh           # Mac only, real chip, software passkey, no containers, no root
test/e2e/run.sh               # certificate modes against real sshd in containers (OrbStack), about four minutes
```

Run all four test commands before saying a change works (`.claude/skills/check/check.sh` runs
them all). `gofmt` everything.

## Rules that must keep holding

These are the product. A change that breaks one is wrong even if the tests pass.

1. **The signer has no network code.** No `net/http`, no HTML in `internal/signer`. A test checks
   it. Keep the package small enough to read alone.
2. **The front end holds no secret and is not trusted.** Whatever it relays, the signer checks
   for itself: the agent's signature, the policy, and every passkey signature.
3. **Every change needs a passkey signature over a challenge the signer issued for that exact
   action.** The challenge must cover everything the approval page shows: a test in
   `internal/wire` reads the page and fails on a field the request hash lacks. There is no
   approval from the console, and none may be added. The other approvers are a Mac's Touch
   ID and an iPhone's Face ID, and only after a passkey signature allowed their keys: they sign
   the same challenge. A Mac's Touch ID may be the Mac that asked or another Mac of the same
   owner; for another Mac or a phone, the Mac that asked must also have those keys on its own
   list (rule 12). A phone approves a waiting unlock on all the servers asked or fewer of them,
   for the time asked or shorter, or denies it, with Face ID; it reads the keys and the
   Activity; and it locks a key with no Face ID, since a lock only takes access away, as at the
   console. It does nothing else: what it can do must not exceed what a passkey can, a lock
   must never read as an approval, and the calls it may make are a closed list a test holds. Everything a phone is sent of a request must be in the
   request hash: a test in `internal/wire` fails on a field that is not. What it is told only
   to read names servers by name, never an address or a host key, and is no part of what it
   approves.
4. **A password or certificate is written to the audit log before it leaves the signer.**
5. **The chip's password is split, and only the local agent ever holds it whole**, in memory
   while a key is unlocked. The agent keeps one half beside the wrapped key and picks new halves
   at every unlock. The broker's half travels only encrypted to the one-time key of the approved
   request, and that key is part of what the passkey signed; the page locks to no other. The one
   other way is a copy the agent locked to a Mac's Touch ID box key or a phone's Face ID box key,
   which a passkey on its own list allowed, released on a Touch ID or Face ID approval: its own
   Mac's, or another Mac's or a phone's on its list. What opens another Mac's or a phone's copy
   travels locked to the request's one-time key. In the clear the broker's half exists in the
   signer for a key the signer keeps, and for a moment in the approver's browser, or in the local
   agent on a Touch ID approval, for a key kept only with passkeys. Copies for passkeys are made
   by the agent, or by the signer when a key is handed over, never by the page; the Touch ID
   copies only by the agent, and the Face ID copies by the agent, or by the signer at that same
   handover, while it still holds the half, for the phones a passkey allowed. A phone never holds a half. A phone or another Mac sends
   only the key that opens its copy for the agent and key its person was shown, never its chip's
   bare shared secret, and nothing may ask it for that older form. The one exception is a
   key from before the split, whose whole password is in the signer or the browser once more, at
   its first unlock after the upgrade, when the agent splits it.
6. **A key is never a rule mode and never automatic.** Every unlock needs an approval.
7. **The local agent makes the enclave keys, not the command the user runs.** The chip ties a
   key to where it was made; a key from a login session does not work in the service.
8. **Secrets never go in command-line arguments, logs, the chat or the repository**: unlock
   passwords, bot tokens, anyone's `sudo` password. Pass them on standard input or in a file.
9. **A notification carries fixed text and a link.** Never the agent's reason or command. The
   iPhone app's notification carries less: the relay that sends it is told nothing of the
   request and writes the words itself.
10. **The local agent decides which server a login is for from the server's own signature on the
    session, never from what `ssh` says**, and from host keys it has seen and written down
    itself: a host key it knows under one name never counts for another, whatever addresses
    the broker gives. An unlock for some servers rests on this.
11. **Say what is not protected.** When something is detected but not prevented, or not handled
    at all, the docs and the pages say so in plain words. Malware with root on the Mac is an
    accepted risk, recorded in the docs.
12. **The agent machine takes nobody's word.** The local agent unlocks only on a passkey
    signature it has checked itself, against its own list of passkeys, for that exact unlock,
    or on a Touch ID or Face ID signature from keys a passkey on that list allowed: its own
    app's, or another Mac's or an iPhone's that a person at this Mac, as root, put on the list
    after comparing a code. The iPhone app is closed source and is trusted only to show the
    request it signs: every approval of its is checked here against the request this Mac made.
    How long, which servers and which users come from the signed text. Fewer servers from a
    phone count as from a passkey: only servers the request named. The broker cannot change
    that list; only a person at the Mac does, after comparing a code. Every name, address, port,
    user and id from the broker is checked before it is stored, written into `ssh_config` or
    used in a path. A taken-over broker may refuse to unlock; it must not be able to unlock.
    A lock from the pages or from a phone is the broker's word: the Mac locks when the broker
    no longer lists the unlock. `secondkey lock` at the Mac needs nobody's.
13. **A cloud's credentials are for the account the approval names, and nothing lasting leaves
    the agent.** The local agent hands out AWS credentials only under an approval whose signed
    text names the account that AWS itself said the access key belongs to; such an approval
    signs no login, and one for servers gives no credentials. The address it asks is built from
    its own record, never from the broker, and a redirect is not followed. The access key is in
    the clear only in the local agent, between the chip opening it and AWS answering, and where
    a person types it, the command or the app (or a terminal on another Mac of theirs, from which
    it goes inside ssh to the command), until the local agent has stored it; a program
    gets credentials that end by themselves, never the access key. The broker never sees the
    access key, encrypted or not. That a program can copy what it is handed, and that a copy
    outlasts a lock, is said on the pages, in the app and in the docs (rule 11).

14. **A key that signs files signs only files, as what the approval names, and never a login.**
    Under an unlock of such a key the local agent signs only what OpenSSH has a key sign for a
    file, read from the bytes themselves, and only for a namespace in the signed text; under any
    other unlock it signs no file. The key is listed to no program, so `ssh` offers it nowhere.
    That an unlock is for a time and not for a file, that the approver is not shown the files,
    that a signature cannot be taken back and that the key cannot be backed up is said on the
    pages, in the app, by the command and in the docs (rule 11).

## Working on the owner's Mac

- **You have no root.** `packaging/macos/setup.sh` and `packaging/macos/service.sh` need it.
  Say exactly what the script will create, then let the owner run it in their own terminal with
  `| tee ~/some.log` so you can read the result. Do not ask for the password.
- **The installed service runs its own copy** of the programs in `/Library/SecondKey/bin`.
  Rebuilding `bin/` does not change it; the owner reinstalls to upgrade. You cannot read
  `/var/db/secondkey`, and that is intended.
- **The demo estate holds real state.** The compose project `secondkey-e2e` (in OrbStack) has the owner's
  enrolled passkeys and notification settings inside the broker container. Never run
  `demo.sh down`, and never recreate that container, without asking. `test/e2e/demo.sh restart`
  deploys new code and keeps the state; it signs approvers out. `run.sh` uses its own project
  (`secondkey-test`) and is safe to run beside it.
- **Never enrol the software passkey** (`test/e2e/testkey`) on the demo broker or any real one.
- **Approvals come from the owner's phone.** To test a flow end to end, start the request in the
  background, tell them what to tap, and wait. Do not log in to a host in a loop while waiting:
  each login is an audit entry.
- **Do not restart the Mac**, and do not change `~/.ssh` or `~/.secondkey`. The demo uses
  `~/.secondkey-demo`.
- **To see every state of a page at once**, with no broker: `SK_UI_DUMP=/some/dir go test
  ./internal/frontend/` writes each page the test renders into that directory. Copy
  `internal/frontend/assets` to `assets/` beside them, serve the directory (`python3 -m
  http.server`), and open them in `agent-browser` at phone size. The pages' own script runs,
  so times count; nothing can be signed.
- **To see the pages live**, run `STOP_AT=servers UNLOCK_FOR=9m test/e2e/enclave.sh`, get a sign-in
  cookie with `bin/testkey --url http://localhost:8446 --key test/e2e/.tmp-enclave/testkey.json
  cookie`, and open them in `agent-browser` at phone size (390 by 844). Stop its processes and
  delete `test/e2e/.tmp-enclave` afterwards. Restart a signer and a front end one at a time: a
  signer that exits removes the socket file, even if a newer one has taken it over.
- **Containers run in OrbStack**, not Docker Desktop. It provides the `docker` command and is the
  active docker context, so the scripts' `docker compose` calls go to it. If `docker info`
  fails, OrbStack is not running: ask the owner to start it (`orb start`), and do not report
  `run.sh` as passed.
- **Unix socket paths are short on macOS** (about 100 bytes). Put test directories under
  `test/e2e/.tmp-*`, which is ignored by git. In a git worktree even that is too long:
  give `enclave.sh` a short work directory with `SK_WORK=/short/path test/e2e/enclave.sh`.

## Conventions

- **What the command can do, the app can do.** Something a person does with `secondkey` (add a
  kind of key, store or remove what a key keeps) gets its place in the menu bar app in the
  same change, drawn with the `app-ui` skill and looked at. The same rules hold there.

- Go, standard library first. New dependencies need a reason; the signer takes none lightly.
- Comments say why, not what. Error messages are for the person at the keyboard: plain words,
  and what to do next.
- Tests are named as sentences about behaviour (`TestTheSecretGoesOnlyToTheApprovedRequestsRecipient`).
  End-to-end checks read as one line each.
- Docs and page text are plain language: short sentences, no jargon, the user's words ("password",
  "unlock", "the Mac") over internal ones.
- When behaviour changes, update `docs/enclave-keys.md` and the README in the same change, and
  the "what is built" tables in `docs/enclave-keys-prototype.md`.
- Diagrams are `docs/*.drawio.png` with the drawing embedded. Open in draw.io, edit, export again
  with the diagram embedded.
- Work on the `main` branch. Commit and push only when asked.
- **Ask the owner for decisions with the question tool** (`AskUserQuestion` in Claude Code), not
  as a list at the end of a long reply. One question per decision. Each must make sense without
  the rest of the conversation: say what it is about, what each choice costs, and put the one you
  recommend first. Ask only what is theirs to decide; for the rest pick the usual choice and say so.
