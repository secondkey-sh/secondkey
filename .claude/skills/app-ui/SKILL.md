---
name: app-ui
description: Draw the SecondKey menu bar app's views to PNG files, offscreen, from app/macos as it is now, and look at them before the owner has to. Use after any change to app/macos/*.swift that alters how something looks, and when the owner sends a screenshot of the app with a layout complaint.
---

# Look at the Mac app

The owner should not be the one who finds a misaligned row. Draw the views, read the pictures,
fix what is wrong, and only then show them.

```
.claude/skills/app-ui/shoot.sh --made-up menu keys key:prod map
.claude/skills/app-ui/shoot.sh keys servers                      # this Mac's own keys
.claude/skills/app-ui/shoot.sh --made-up --dark --size 980x1400 map
```

It prints one PNG path per view; read each with the Read tool. It builds from the source, so
no `build-app.sh` first. It does not open, quit or touch the running app, and clicks nothing.

| Option | What it does |
|---|---|
| `--made-up` | Keys from `fixture.json`: one locked, one unlocked for two programs with a request waiting and a long server name, one not confirmed. Without it, the keys this Mac's local agent reports |
| `--dark` | Dark appearance |
| `--size WxH` | The main window's size. Default 980x640, the app's own default |
| `--wait S` | Seconds to let a view settle, default 1.5 |
| `--out DIR` | Where the pictures go, default `dist/app-ui` |

With `SK_UI_SCALE=2` in the environment the pictures are drawn at twice the size, as on a Retina screen: for the site, not for looking.

Views: `menu` (the menu bar panel), `keys`, `key` (the first key's page), `key:NAME`,
`servers`, `map`, `passkeys`, `agent`, `settings`, `settings:offered` (Touch ID waiting for a passkey), `settings:approver` and `menu:approver` (a Mac with no key that approves for another), `mac` (the page of another Mac this one approves for), `mac:wait` (before a passkey there allowed it), `mac:add` and `mac:add:servers` (the sheet that adds a key on that Mac over ssh), `times:NAME` (the sheet that changes a key's unlock times), `users:NAME` and `openonly:NAME` (the sheets that change who it logs in as and who may ask), `untillocked:NAME` (the sheet that lets an unlock stay until it is locked, picked the other way from the key's), `remove:KEY:SERVER` (the sheet that takes a server out of a key), `move:KEY:SERVER` (the sheet that gives a server a key of its own), `server` and `server:NAME` (a server's page: the keys that open it, what can change for it, where it is written down), `server:held` (the same last part for a server whose name means another place on this Mac), `servers:search` and `servers:search:TEXT` (the Servers page with "web", or TEXT, typed in its search), `refused:KEY` (a key's page after your own ssh could not take the line off), `cancelled:KEY` (the same after the administrator dialog of its deletion was cancelled), `map:approver` (the map of a Mac with no key that approves for another), `map:both` (of one with keys of its own too), `touchid` (the window a waiting request opens, with the time asked picked), `touchid:shorter` (the same with a shorter time picked), `touchid:mac` (the same for another Mac's request), `touchid:mac:any` (another Mac's, for any program there), `touchid:git`, `touchid:aws`, `touchid:sign` (for a git or AWS key, or one that signs files), `touchid:many` (forty servers), `touchid:all` (all of a key's servers), `touchid:stopped` (after macOS gave up waiting for a touch), `add` (the Add servers sheet), `add:result`
(its last step, with one server of three that still needs the person), `add:many` (the same for forty servers), `add:aws` (the sheet for an AWS account), `add:aws:key` (the same, to replace a key's access key), `add:aws:confirm` and `add:aws:done` (its later steps), `add:sign` (the sheet for a key that signs files), `add:sign:confirm` and `add:sign:done` (its later steps), `add:confirm` and `add:confirm:one` (the Add servers sheet's step that confirms two new keys, or one), `guide:open` (with `--made-up`: the page of a key that waits to be confirmed, with "Is your passkey only on your iPhone?" open), `mac:add:sign` (the same on another Mac, over ssh), `key:release` and `key:backups` (with `--made-up`: a key that signs files, locked and unlocked), `passkey:add` (the Add a passkey sheet), `phone:add` (the Add an iPhone sheet), `update` (what is shown when the installed SecondKey is older than the app). `backup` (the backup
notification sheet, on Telegram), `backup:start` (a bot nobody wrote to), `backup:found`,
`backup:several`.

## Which pictures to take

- The view you changed, with `--made-up` (every state at once) and with this Mac's keys (real
  names and lengths).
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

Servers, Agent, Settings and Add servers read this Mac (the installed `secondkey`, launchd,
the ssh configs) whatever the keys are, so `--made-up` changes little there.

## Keeping it working

- `panes.swift` draws each view by name (`probePane`) and lists every name in
  `probePaneNames`; `probe.swift` writes them as PNGs. A new view goes in both places in
  `panes.swift`: the app's tests (`test/app/run.sh`) draw every name in that list and fail on
  one that does not draw. If a build error points at `panes.swift` or `main.swift`, a view or
  `Store.probe` was renamed: change them there.
- `fixture.json` is an `AgentReply` as the local agent sends it (`internal/client/agent.go`).
  When a field is added there and shown in the app, add it to the fixture.
- `Store.probe` and the `#if PROBE` lines in `App.swift` and `Store.swift` exist for this.
  Keep them when editing those files.
