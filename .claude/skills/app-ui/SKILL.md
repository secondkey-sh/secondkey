---
name: app-ui
description: Draw the SecondKey menu bar app's views to PNG files, offscreen, from app/macos as it is now, and look at them before the owner has to. Use after any change to app/macos/*.swift that alters how something looks, and when the owner sends a screenshot of the app with a layout complaint.
---

# Look at the Mac app

The owner should not be the one who finds a misaligned row. Draw the views, read the pictures,
fix what is wrong, and only then show them.

```
.claude/skills/app-ui/shoot.sh --made-up menu keys key:prod map
.claude/skills/app-ui/shoot.sh keys servers                      # this Mac's own keys: for your eyes only
.claude/skills/app-ui/shoot.sh --made-up --dark --size 980x1400 map
```

It prints one PNG path per view; read each with the Read tool. It builds from the source, so
no `build-app.sh` first. It does not open, quit or touch the running app, and clicks nothing.

**`--made-up` is the only mode for a picture anyone else will see**: the site, the docs, a
chat, an issue. Without it a picture shows this Mac: the owner's servers and addresses, the
names in their ssh config, their user name, this Mac's public key. Such a picture is for
looking at a layout with real names and lengths, and is shown to nobody and put nowhere.

| Option | What it does |
|---|---|
| `--made-up` | Keys from `fixture.json`: one locked, one unlocked for two programs with a request waiting and a long server name, one not confirmed. Nothing of this Mac is asked or read: no local agent, no installed `secondkey` (`fixture-commands.json` answers for it: the servers, the ssh config's entries), no service, no ssh config, and a home folder of its own with nothing in it. Without it, the keys this Mac's local agent reports, and this Mac's servers, services and ssh config |
| `--dark` | Dark appearance |
| `--size WxH` | The main window's size. Default 980x640, the app's own default |
| `--wait S` | Seconds to let a view settle, default 1.5 |
| `--out DIR` | Where the pictures go, default `dist/app-ui` |

With `SK_UI_SCALE=2` in the environment the pictures are drawn at twice the size, as on a Retina screen: for the site, not for looking.

Views: `menu` (the menu bar panel), `keys`, `key` (the first key's page), `key:NAME`,
`servers`, `git`, `cloud` (the accounts at each cloud: AWS, Azure and DigitalOcean), `signing`, `map`, `passkeys` (the Approvers page), `activity` (the Activity page, a story of each outcome), `activity:empty` and `activity:error` (nothing asked yet, and an approval service that does not answer), `passkeys:offered` (with Touch ID waiting for a passkey), `passkeys:setup` and `passkeys:accept` (its sheets), `passkeys:approver` and `menu:approver` (a Mac with no key that approves for another), `unlock:NAME` (the sheet that asks for an unlock for every program), `unlock:NAME:week` (the same with "Until locked, up to 7 days" picked, for a key that stays unlocked), `agent` or `services` (the Services page) and `agent:services` (with its three cards shown), `setup` (what is left to set up), `search` and `search:TEXT` (what the window's search finds for "web", or TEXT), `details:NAME` (a key's page with Details open), `settings` (the General page), `settings:notifications` and `settings:notifications:many` (the Notifications page, the second with several phones), `notify:site` and `notify:stop` (the sheets for the approval site's notifications), `mac` (the page of another Mac this one approves for), `mac:wait` (before a passkey there allowed it), `mac:add` and `mac:add:servers` (the sheet that adds a key on that Mac over ssh), `times:NAME` (the sheet that changes a key's unlock times), `users:NAME` and `openonly:NAME` (the sheets that change who it logs in as and who may ask), `untillocked:NAME` (the same sheet with "Until locked, up to 7 days" picked the other way from the key's), `remove:KEY:SERVER` (the sheet that takes a server out of a key), `move:KEY:SERVER` (the sheet that gives a server a key of its own), `server` and `server:NAME` (a server's page: the keys that open it, what can change for it, where it is written down), `server:held` (the same last part for a server whose name means another place on this Mac), `servers:search` and `servers:search:TEXT` (the Servers page with "web", or TEXT, typed in its search), `refused:KEY` (a key's page after your own ssh could not take the line off), `cancelled:KEY` (the same after the administrator dialog of its deletion was cancelled), `map:approver` (the map of a Mac with no key that approves for another), `map:both` (of one with keys of its own too), `touchid` (the window a waiting request opens, with the time asked picked), `touchid:shorter` (the same with a shorter time picked), `touchid:two` (with two servers of short names: the site's picture, drawn with `SK_UI_SCALE=1.5`), `touchid:mac` (the same for another Mac's request), `touchid:mac:any` (another Mac's, for any program there), `touchid:git`, `touchid:aws`, `touchid:azure`, `touchid:digitalocean`, `touchid:sign` (for a git key, a key for an AWS account, an Azure tenant or a DigitalOcean team, or one that signs files), `touchid:many` (forty servers), `touchid:all` (all of a key's servers), `touchid:stopped` (after macOS gave up waiting for a touch), `add` (the Add servers sheet), `add:result`
(its last step, with one server of three that still needs the person), `add:many` (the same for forty servers), `add:aws` (the sheet for an AWS account), `add:aws:key` (the same, to replace a key's access key), `add:aws:confirm` and `add:aws:done` (its later steps), `add:azure` (the sheet for a sign-in to Azure), `add:azure:signed` (after the sign-in, with the tenant Microsoft named), `add:azure:confirm` and `add:azure:done` (its later steps), `add:digitalocean` (the sheet for a DigitalOcean API token), `add:digitalocean:checked` (after DigitalOcean said whose it is), `add:digitalocean:key` (the same, to replace a key's token), `add:digitalocean:confirm` and `add:digitalocean:done` (its later steps), `key:azure-work` and `key:do-shop` (with `--made-up`: the page of a key for an Azure tenant and for a DigitalOcean team), `azure:empty` and `digitalocean:empty` (the same with nothing stored yet), `azure:signing` (with a sign-in under way in the browser), `mac:add:azure` and `mac:add:digitalocean` (the sheet that adds one on another Mac, over ssh), `add:sign` (the sheet for a key that signs files), `add:sign:confirm` and `add:sign:done` (its later steps), `add:confirm` and `add:confirm:one` (the Add servers sheet's step that confirms two new keys, or one), `guide:open` (with `--made-up`: the page of a key that waits to be confirmed, with "Is your passkey only on your iPhone?" open), `mac:add:sign` (the same on another Mac, over ssh), `key:release` and `key:backups` (with `--made-up`: a key that signs files, locked and unlocked), `passkey:add` (the Add a passkey sheet), `phone:add` (the Add an iPhone sheet), `update` (what is shown when the installed SecondKey is older than the app). `backup` (the Second
notification sheet, on Telegram), `backup:start` (a bot nobody wrote to), `backup:found`,
`backup:several`. `keys:problem`, `cloud:problem` and `menu:problem` (what an Unlock…, a Lock
or a Connect could not do, under the key's row on Keys, on a card and in the menu),
`installagain:KEY` (a key's page after its login users changed, with the line that carries
Install on Servers), `key:home` (a key only the approval site unlocks: Open Approval Site and
a greyed Connect). `local:VIEW` (any view on a Mac set up for this Mac only, with the approval
site at `localhost`: `local:phone:add`, `local:passkeys:setup`, `local:add:confirm:one`,
`local:setup`). A sheet that says where to approve has two wordings; draw both.

A sheet that is as tall as what it holds (the Add sheets for an AWS account, an Azure sign-in,
a DigitalOcean token and a signing key, a git host's first step, and the small sheets of a
key's page) is drawn at its own size: a cut-off or empty sheet in the picture is one in the app.

## Which pictures to take

- The view you changed, with `--made-up` (every state at once) and with this Mac's keys (real
  names and lengths; that picture stays with you).
- At 980x640: this is what the owner sees when the window opens. Content cut off here is a
  defect, as the map once was.
- At a tall size such as 980x1400 when the page scrolls: a picture cannot scroll.
- `--dark` once for anything with its own colours.
- Any other view that uses a row or word you touched. The same server row and the same words
  appear on several pages.

## What to look for

- **One vocabulary.** The words in `enum Words` in `App.swift`, and Lock, Lock key, Lock all,
  Withdraw, Connect, mean the same on every page.
- **The left edge.** Labels and values in one section start at the same place.
- **Nothing extra.** Only what was asked for. A countdown added to the menu bar item unasked
  was taken out again.
- **No folds for everyday things.** What the owner uses on each visit is shown, not behind an
  arrow.
- **Long names** do not push buttons off the row or break the layout.
- **Plain words**, and where something is not protected the page says so (rule 11).

## What a picture cannot show

The title bar and toolbar, popovers, a sheet over the window, hover, and anything that
happens on a click: Connect opening a terminal, the admin dialog of `Provision.swift`, a lock.
Say plainly which of these the change touches and that the owner has to try them. To hand them
the build:

```
packaging/macos/build-app.sh
pkill -f 'SecondKey.app/Contents/MacOS/SecondKey'; open dist/SecondKey.app
```

That replaces the installed app's menu bar icon with the new build until they open
`/Applications/SecondKey.app` again or upgrade. Tell them so.

Two things a picture shows that the app does not, both only in this tool's build (`-D PROBE`):

- **The fingerprint** in the Touch ID window and in the Touch ID test is the system's
  `touchid` symbol. Apple's own view draws nothing offscreen; the app shows Apple's.
- **The sidebar's words in dark** are a fixed white. A picture drawn offscreen does not blend
  the sidebar's glass, which left them nearly black; the app's window shows them bright (held
  against the window server's own picture of the same window). The section titles there
  (Access, Overview, This Mac) still come out brighter in a dark picture than in the app.

Without `--made-up`, Servers, Services, General and Add Servers read this Mac (the installed
`secondkey`, launchd, the ssh configs).

## Keeping it working

- `panes.swift` draws each view by name (`probePane`) and lists every name in
  `probePaneNames`; `probe.swift` writes them as PNGs. A new view goes in both places in
  `panes.swift`: the app's tests (`test/app/run.sh`) draw every name in that list and fail on
  one that does not draw. If a build error points at `panes.swift` or `main.swift`, a view or
  `Store.probe` was renamed: change them there.
- `fixture.json` is an `AgentReply` as the local agent sends it (`internal/client/agent.go`).
  When a field is added there and shown in the app, add it to the fixture.
- `fixture-commands.json` is what the installed `secondkey` would say, by its arguments
  (`servers --json`, `import --list --fast`), for `--made-up`. Its servers are the fixture's
  keys' servers: change the two together. A view that runs another command gets "Not asked"
  until its answer is added there.
- With made-up keys nothing real may be read. `probeMadeUp` (set in `probe.swift`) is what
  stops it: `AgentClient.callRaw`, `Program.run` and `runSplit`, `Services.read`,
  `Update.candidates` and `installedVersion`, `SSHConfig.alias` and the user name in
  `AddElsewhere.swift` each look at it. New code in the app that reads this Mac some other way
  (a file, a program, the user's name) needs the same line, and a look at its picture.
- `Store.probe` and the `#if PROBE` lines in `App.swift` and `Store.swift` exist for this.
  Keep them when editing those files.
