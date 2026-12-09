---
name: check
description: Run every check AGENTS.md asks for before saying a SecondKey change works (gofmt, build, vet, unit tests, the Swift helper, the menu bar app and its tests, test/e2e/enclave.sh, test/e2e/run.sh), one line each. Use before reporting a change as done, before a commit and before a release; use it with --fast in the middle of the work.
---

# Check a change

```
.claude/skills/check/check.sh          # everything, about four minutes
.claude/skills/check/check.sh --fast   # no end-to-end runs, about forty seconds
```

Both run the menu bar app's tests (`test/app/run.sh`): the app against a fake local agent,
its JSON against the Go types, and every view the `app-ui` skill knows drawn offscreen. Run it
alone while working on `app/macos`; `test/app/run.sh WORD` runs only the tests whose name holds
WORD.

Run the full one in the background and go on with other work; it needs no person and no root.

## Reading the result

- `all checks passed` and exit 0 is the only result that lets you say the change works.
- `FAIL` shows the end of that check's output. The whole output is in the log folder named on
  the last lines.
- `NOT RUN` is not a pass. `--fast` always ends this way, on purpose. Say which checks did not
  run when you report.

When a check could not run:

- **Port 8446 is in use**: another `enclave.sh` is running, or one was left up with `STOP_AT`
  or `KEEP=1`. Find whose it is with `lsof -nP -iTCP:8446 -sTCP:LISTEN`. Stop it only if this
  session started it; another session may be in the middle of a run.
- **The `secondkey-test` estate is up**: the same, for `run.sh`. Never touch `secondkey-e2e`,
  which is the demo and holds the owner's passkeys.
- **OrbStack is not running** (`docker info` fails): the containers run in OrbStack, which
  provides the `docker` command. Ask the owner to start it (`orb start`). Do not report the
  certificate modes as checked.

## After it passes

- `enclave.sh`, `run.sh` and `test/app/run.sh` print how many checks they made. The README,
  `docs/enclave-keys.md` and `docs/enclave-keys-prototype.md` state the number for
  `enclave.sh`. If the count changed, change it there in the same commit:
  `grep -n '[0-9]* checks' README.md docs/enclave-keys*.md`.
- The script rebuilds `bin/` and `dist/SecondKey.app`. The installed service still runs its own
  copy in `/Library/SecondKey/bin`; only a release changes that (the `release` skill).

## What it does not check

- The scripts that need root: `packaging/macos/setup.sh`, `service.sh`. The owner runs those.
- How the app looks: the `app-ui` skill. The app's tests only check that each view draws and
  is not blank.
- The app's Touch ID with the chip, clicks, sheets over the window, the administrator dialog and
  the terminal window it opens: the tests stand in for each of these and never show one. The
  owner tries them.
- How the approval pages look: the recipe under "To see the pages" in `AGENTS.md`.
- The rules in `AGENTS.md`. Tests cover some; read the diff against the rest.
