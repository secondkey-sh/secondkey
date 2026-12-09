#!/usr/bin/env bash
# After the owner has run packaging/macos/release.sh VERSION: checks that the release is really
# out, one line each. release.sh tags the release on GitHub itself. Changes nothing, installs nothing.
#
#   .claude/skills/release/verify.sh VERSION
set -uo pipefail
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)" || exit 2
VERSION=${1:-}
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "usage: $0 VERSION   (like 0.7.9)" >&2; exit 2; }
SITE=${SECONDKEY_SITE:-https://secondkey.secondstack.ai}
RELEASES=${SECONDKEY_RELEASES:-https://github.com/secondkey-sh/secondkey/releases}
LOG=${SECONDKEY_RELEASE_LOG:-$HOME/secondkey-release.log}
TMP=$(mktemp -d "${TMPDIR:-/tmp}/secondkey-release.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
fail=0
ok()  { echo "  ok    $1"; }
bad() { echo "  FAIL  $1"; fail=$((fail + 1)); }

# The log is the owner's own run; without it GitHub still tells the truth.
if [ -f "$LOG" ]; then
  if grep -q "^Release $VERSION is in" "$LOG" && grep -q '^Published https://github.com/' "$LOG"; then
    ok "the release log says $VERSION was built and published"
  else
    bad "the release log $LOG does not show $VERSION built and published; its end:"
    tail -8 "$LOG" | sed 's/^/          /'
  fi
else
  echo "  --    no release log at $LOG (run release.sh with  2>&1 | tee $LOG)"
fi

onsite=$(curl -fsSL --max-time 20 "$RELEASES/latest/download/latest.json" 2>/dev/null | plutil -extract version raw -o - - 2>/dev/null || true)
if [ "$onsite" = "$VERSION" ]; then ok "the latest GitHub release is $VERSION"; else bad "the latest GitHub release is '${onsite:-nothing readable}', not $VERSION"; fi
# GitHub's public API, with no token: the release's files by name.
assets=$(curl -fsSL --max-time 20 "https://api.github.com/repos/secondkey-sh/secondkey/releases/tags/v$VERSION" 2>/dev/null |
  python3 -I -c 'import json,sys; print(" ".join(sorted(a["name"] for a in json.load(sys.stdin)["assets"])), end=" ")' 2>/dev/null)
need="SecondKey-$VERSION.json SecondKey-$VERSION.json.sig SecondKey-$VERSION.pkg SecondKey-$VERSION.pkg.sig latest.json latest.json.sig "
if [ "$assets" = "$need" ]; then ok "release v$VERSION has the package, the manifests and their signatures"; else bad "release v$VERSION has '${assets:-nothing}', not $need"; fi

# The manifest's signature, against the key in the repository: what install.sh and the app check.
if curl -fsSL --max-time 20 "$RELEASES/latest/download/latest.json" -o "$TMP/latest.json" &&
   curl -fsSL --max-time 20 "$RELEASES/latest/download/latest.json.sig" -o "$TMP/latest.json.sig" &&
   ssh-keygen -Y verify -f packaging/macos/release-signers -I secondkey-release -n secondkey-release \
     -s "$TMP/latest.json.sig" < "$TMP/latest.json" >/dev/null 2>&1; then
  ok "the manifest is signed with the key in packaging/macos/release-signers"
else
  bad "the latest manifest is not signed with the key in packaging/macos/release-signers"
fi

# The whole installer, stopping before it would install: download, signature, checksum.
if curl -fsSL --max-time 20 "$SITE/install.sh" -o "$TMP/install.sh" &&
   SECONDKEY_INSTALL_DRY_RUN=1 sh "$TMP/install.sh" >"$TMP/dry.out" 2>&1 </dev/null &&
   grep -q "Dry run: not installing SecondKey-$VERSION.pkg" "$TMP/dry.out"; then
  ok "install.sh from $SITE downloads and accepts SecondKey-$VERSION.pkg (dry run)"
else
  bad "install.sh from $SITE did not get as far as SecondKey-$VERSION.pkg:"
  # Without curl's progress bar, which is one long line of carriage returns.
  tr '\r' '\n' < "$TMP/dry.out" 2>/dev/null | grep -v '%$' | tail -8 | sed 's/^/          /'
fi

other=$(grep -ohE 'SecondKey-[0-9]+\.[0-9]+\.[0-9]+\.pkg' site/quickstart.html site/agent.md | sort -u | grep -v "SecondKey-$VERSION.pkg" || true)
if [ -z "$other" ]; then ok "the pages in site name $VERSION"; else bad "the pages in site still name $(echo $other)"; fi

echo
# release.sh made the tag on GitHub, on the commit it was built from.
git fetch -q --tags origin 2>/dev/null
if git rev-parse -q --verify "refs/tags/v$VERSION" >/dev/null; then
  echo "tag:    v$VERSION is on $(git log -1 --format='%h %s' "v$VERSION" | cut -c1-70)"
else
  bad "no tag v$VERSION here after fetching it from origin"
fi
left=$(git status --porcelain --untracked-files=no)
pages=$(git status --porcelain -- site)
if [ -n "$pages" ]; then echo "pages:  to commit as \"site for $VERSION\":"; echo "$pages" | sed 's/^/        /'; fi
if [ "$left" != "$pages" ]; then
  echo "WARNING: more than the pages is uncommitted. If it was so when release.sh ran, the package"
  echo "         holds code no commit has, and the tag cannot name it. Tell the owner."
  git status --porcelain --untracked-files=no | grep -v ' site/' | sed 's/^/         /'
fi
ahead=$(git rev-list --count '@{u}..HEAD' 2>/dev/null || echo '?')
echo "push:   $ahead commits not pushed"

echo
if [ "$fail" = 0 ]; then echo "the release is out"; else echo "$fail checks failed"; exit 1; fi
