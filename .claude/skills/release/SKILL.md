---
name: release
description: Take a finished SecondKey change to the installed Mac. Works out the next version, gives the owner the commit, release and upgrade commands to run, then checks the GitHub release and commits the site pages. Use when a change in cmd/, internal/, helper/, app/macos or packaging/ is done, when the owner asks for the release commands, and when they say they ran release.sh.
---

# Release

The owner runs the release: the release key is theirs to unlock (an approval with Touch ID or
a passkey for the key in the chip, a passphrase for the key in a file). Never run
`packaging/macos/release.sh` yourself, and never ask for the passphrase or the `sudo`
password. Your part is everything before and after.

## 1. Where things stand

```
.claude/skills/release/state.sh
```

It prints the last tag, the latest GitHub release, what this Mac runs, what changed since, and
the next version. If it says `UNFINISHED`, an earlier release was published and its pages not
committed, or its tag not fetched: do step 3 for that version first. Another session may be doing exactly that; if the tag appears
by itself, leave it.

The next version is the last place plus one. The owner sometimes names the version; theirs
wins. If only `site/` changed, there is no new version: committing and pushing it publishes
the site on GitHub Pages (`.github/workflows/pages.yml`).

## 2. Give the commands

Before giving them:

- The `check` skill ended with `all checks passed` on this tree.
- The docs changed with the behaviour, in the same commit (see Conventions in `AGENTS.md`).
- Everything that goes in the package is committed and pushed. `release.sh` refuses
  otherwise: it pushes the tag on the commit it is on.

`release.sh` needs no `gh` and no GitHub token: it publishes with one `git push` over ssh
(the tag, and a branch `release-files/vX.Y.Z` with the signed files), which SecondKey's `github`
key may ask the owner to approve. `.github/workflows/release.yml` checks the signatures, makes
the release and deletes the branch; `release.sh` waits until the release answers.
No comments in the command block: the owner's zsh does not take `#` as a comment when pasted.

Then end the reply with one block the owner can paste, and say which commit it releases:

```
cd ~/work/GIT/secondkey
git add <paths> && git commit -s -m "<message>" && git push
packaging/macos/release.sh X.Y.Z 2>&1 | tee ~/secondkey-release.log
curl -fsSL https://secondkey.secondstack.ai/install.sh | sh
```

Tell them what to expect: with the release key in the chip (`secondkey sign signers release`
prints a line that is in `packaging/macos/release-signers`), one request to unlock key
`release`, approved with Touch ID or on the phone, covers the package and the manifest; with
the key in a file, the passphrase is asked twice. The
last line installs and asks for their Mac password, and the upgrade restarts the services,
which locks every unlocked key. A second Mac upgrades with the last line alone.

Do not ask whether to release. A change that reaches the installed Mac always ends with this
block.

## 3. After they say it ran

```
.claude/skills/release/verify.sh X.Y.Z
```

It checks the release log, the latest GitHub release and its files, the manifest's signature
against `packaging/macos/release-signers`, and the installer from the site as a dry run, and
fetches the tag `release.sh` pushed.

If a check fails, show the failing lines and say what to run again.

If all pass, finish the release. These belong to the release the owner asked for; do them
without asking again:

```
git add site/quickstart.html site/agent.md
git commit -m "site for X.Y.Z"
git push origin main          # publishes the pages
```

`release.sh` changed those two pages to the new version; commit nothing else with them. Then
`cat /Library/SecondKey/VERSION` says whether this Mac was upgraded.

## When it goes wrong

- **`release.sh` says the commit is not on GitHub, or there are uncommitted changes.** Commit
  and `git push`, then run it again.
- **Stuck at a prompt.** It is waiting for the approval of key `release`, or for the
  passphrase, twice. Nothing is wrong.
- **Built, but the push failed** (network, the unlock denied). `release.sh X.Y.Z
  --deploy-only` pushes what `dist/release` holds, if you are still on the commit it was built
  from.
- **Pushed, but no release after five minutes.** Read the Release workflow's run on GitHub. A
  signature it refused means the files are not the release key's: stop and tell the owner.
  Otherwise fix the cause, then `git push origin :refs/tags/vX.Y.Z` and
  `release.sh X.Y.Z --deploy-only`. If the cause is in the workflow file itself, that is not
  enough: a tag runs the workflow of the commit it is on. Commit and push the fix, take the tag
  away there and here (`git push origin :refs/tags/vX.Y.Z && git tag -d vX.Y.Z`), and run
  `release.sh X.Y.Z` whole again, which builds from the new commit. Replay the workflow's steps
  locally under `bash` first, with the files in `dist/release`: each failed run costs the owner
  the passphrase twice.
- **The pages are stale.** Edit `site/`, commit and push; the Pages workflow publishes them.
- **The release key is lost.** See the top of `packaging/macos/release.sh`. Only the owner
  makes a new one.
