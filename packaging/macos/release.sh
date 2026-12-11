#!/bin/bash
# Makes a SecondKey release on this Mac and publishes it as a GitHub release:
#
#   packaging/macos/release.sh 0.9.0               build, sign, publish
#   packaging/macos/release.sh 0.9.0 --no-deploy   everything but the push, into dist/release
#   packaging/macos/release.sh 0.9.0 --deploy-only push what an earlier run left in dist/release
#
# 1. Builds dist/SecondKey-VERSION.pkg (the programs, the set-up script and the menu bar app).
# 2. Signs it, and a manifest naming its version, file name and SHA-256, with the release key
#    (SECONDKEY_RELEASE_KEY, default ~/.ssh/secondkey-release; ssh-keygen asks for its
#    passphrase for each) and checks the signatures against
#    packaging/macos/release-signers, the public half that install.sh and the app carry.
# 3. Copies the manifest to latest.json (with its .sig) and puts the new version in the
#    quickstart and the agent page (site/quickstart.html, site/agent.md), which you then commit and
#    push; the push publishes the site on GitHub Pages (.github/workflows/pages.yml).
# 4. Publishes with one git push, over ssh, so this Mac needs no GitHub token: the tag vVERSION
#    on the commit you are on (which must be pushed already), and a branch
#    release-files/vVERSION holding the package, the manifests, their signatures and the notes.
#    .github/workflows/release.yml checks every signature against release-signers, creates the
#    GitHub release from them and deletes the branch; this script waits until the release
#    answers. install.sh and the app read releases/latest/download/latest.json, so the newest
#    release is the one they offer.
#
# The key is made once, by a person, never by this script:
#   ssh-keygen -t ed25519 -f ~/.ssh/secondkey-release -C "secondkey release"
#   printf 'secondkey-release %s\n' "$(cut -d' ' -f1,2 ~/.ssh/secondkey-release.pub)" > packaging/macos/release-signers
# and release-signers is committed. Losing the key means a new one, and a package carrying the
# new public half installed by hand on every Mac, since the old app will not take it.
set -euo pipefail
cd "$(dirname "$0")/../.."

VERSION=${1:-}
DEPLOY=yes BUILD=yes
case "${2:-}" in
  --no-deploy) DEPLOY=no ;;
  --deploy-only) BUILD=no ;;
  '') ;;
  *) echo "usage: $0 VERSION [--no-deploy | --deploy-only]" >&2; exit 2 ;;
esac
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "usage: $0 VERSION [--no-deploy]   (VERSION like 0.9.0)" >&2; exit 2; }
KEY=${SECONDKEY_RELEASE_KEY:-$HOME/.ssh/secondkey-release}
SIGNERS=packaging/macos/release-signers
REPO=secondkey-sh/secondkey
TAG=v$VERSION
PAGES="site/quickstart.html site/agent.md"

[ -f "$SIGNERS" ] || { echo "no $SIGNERS: make the release key first (see the top of this script)" >&2; exit 1; }
[ -f "$KEY" ] || { echo "no release key at $KEY (set SECONDKEY_RELEASE_KEY to use another)" >&2; exit 1; }
# The key must be the one install.sh and the app will check against.
want=$(awk '{print $2, $3}' "$SIGNERS")
have=$(cut -d' ' -f1,2 "$KEY.pub" 2>/dev/null || true)
[ "$want" = "$have" ] || { echo "$KEY.pub is not the key in $SIGNERS" >&2; exit 1; }

# The tag names the commit the package was built from, so that commit must hold everything in it.
SHA=$(git rev-parse HEAD)
if [ "$DEPLOY" = yes ]; then
  dirty=$(git status --porcelain --untracked-files=no | grep -v ' site/' || true)
  [ -z "$dirty" ] || { printf 'commit and push these first; the release is tagged on the commit you are on:\n%s\n' "$dirty" >&2; exit 1; }
  [ "$(git remote get-url origin 2>/dev/null)" = "git@github.com:$REPO.git" ] ||
    { echo "origin is not git@github.com:$REPO.git; releases are pushed there" >&2; exit 1; }
  echo "Asking GitHub what it has (git over ssh: SecondKey may ask you to unlock your github key)..."
  remote=$(git ls-remote origin refs/heads/main "refs/tags/$TAG") ||
    { echo "could not reach github.com/$REPO over ssh" >&2; exit 1; }
  if echo "$remote" | grep -q "refs/tags/$TAG\$"; then
    echo "github.com/$REPO already has the tag $TAG; a version is released once" >&2; exit 1
  fi
  git fetch -q origin main && git merge-base --is-ancestor "$SHA" origin/main ||
    { echo "commit ${SHA:0:7} is not on github.com/$REPO main yet: git push first" >&2; exit 1; }
fi

OUT=dist/release
if [ "$BUILD" = yes ]; then
  packaging/macos/build-pkg.sh "$VERSION"
  PKG=dist/SecondKey-$VERSION.pkg

  rm -rf "$OUT"
  mkdir -p "$OUT/download"
  cp "$PKG" "$OUT/download/"
  echo "Signing $PKG (the key's passphrase is asked for)..."
  ssh-keygen -Y sign -f "$KEY" -n secondkey-release "$OUT/download/SecondKey-$VERSION.pkg"
  ssh-keygen -Y verify -f "$SIGNERS" -I secondkey-release -n secondkey-release \
    -s "$OUT/download/SecondKey-$VERSION.pkg.sig" < "$OUT/download/SecondKey-$VERSION.pkg" >/dev/null
  DIGEST=$(shasum -a 256 "$OUT/download/SecondKey-$VERSION.pkg" | cut -d' ' -f1)
  # The manifest says which version, which file and which bytes, and is itself signed: then a
  # signed older package cannot be offered under a newer name. latest.json is the newest one.
  MANIFEST=$OUT/download/SecondKey-$VERSION.json
  printf '{"version": "%s", "pkg": "SecondKey-%s.pkg", "sha256": "%s"}\n' "$VERSION" "$VERSION" "$DIGEST" > "$MANIFEST"
  echo "Signing the release manifest (the passphrase again)..."
  ssh-keygen -Y sign -f "$KEY" -n secondkey-release "$MANIFEST"
  ssh-keygen -Y verify -f "$SIGNERS" -I secondkey-release -n secondkey-release -s "$MANIFEST.sig" < "$MANIFEST" >/dev/null
  cp "$MANIFEST" "$OUT/download/latest.json"
  cp "$MANIFEST.sig" "$OUT/download/latest.json.sig"
  echo "$SHA" > "$OUT/commit"

  # The pages name the package to download by hand; they move to this version in the repository too.
  sed -i '' -E -e "s/SecondKey-[0-9]+\.[0-9]+\.[0-9]+\.pkg/SecondKey-$VERSION.pkg/g" \
    -e "s#/releases/download/v[0-9]+\.[0-9]+\.[0-9]+/#/releases/download/$TAG/#g" $PAGES
else
  [ -f "$OUT/download/SecondKey-$VERSION.pkg" ] && [ -f "$OUT/download/latest.json.sig" ] ||
    { echo "no release $VERSION in $OUT to publish; run without --deploy-only" >&2; exit 1; }
  [ "$(cat "$OUT/commit" 2>/dev/null)" = "$SHA" ] ||
    { echo "$OUT was built from another commit than the one you are on; run without --deploy-only" >&2; exit 1; }
fi
echo "Release $VERSION is in $OUT: $(ls "$OUT/download" | tr '\n' ' ')"
[ "$DEPLOY" = yes ] || exit 0

# The notes: what changed since the last release, one line per commit, as the commits say it.
NOTES=$OUT/notes.md
PREV=$(git describe --tags --abbrev=0 --match 'v[0-9]*' "$SHA^" 2>/dev/null || true)
{
  echo "## What changed"
  echo
  git log --no-merges --format='- %s' ${PREV:+"$PREV.."}"$SHA" | grep -v '^- site for ' | head -50
  echo
  echo "## Install or upgrade"
  echo
  echo '```'
  echo 'curl -fsSL https://secondkey.secondstack.ai/install.sh | sh'
  echo '```'
  echo
  echo "The package and the manifest are signed with the SecondKey release key"
  echo "(\`packaging/macos/release-signers\`); install.sh and the app check both before installing."
  echo "Check by hand: \`ssh-keygen -Y verify -f release-signers -I secondkey-release -n secondkey-release -s SecondKey-$VERSION.pkg.sig < SecondKey-$VERSION.pkg\`"
} > "$NOTES"

# The signed files go in a commit of their own, with no parent and outside the working tree, so
# they never enter main's history; the workflow deletes their branch once the release is made.
D=$OUT/download
IDX=$(mktemp "${TMPDIR:-/tmp}/secondkey-release-index.XXXXXX")
trap 'rm -f "$IDX"' EXIT
rm -f "$IDX"
for f in "SecondKey-$VERSION.pkg" "SecondKey-$VERSION.pkg.sig" "SecondKey-$VERSION.json" \
         "SecondKey-$VERSION.json.sig" latest.json latest.json.sig; do
  GIT_INDEX_FILE=$IDX git update-index --add --cacheinfo "100644,$(git hash-object -w "$D/$f"),$f"
done
GIT_INDEX_FILE=$IDX git update-index --add --cacheinfo "100644,$(git hash-object -w "$NOTES"),notes.md"
GIT_INDEX_FILE=$IDX git update-index --add --cacheinfo "100644,$(git hash-object -w "$OUT/commit"),commit"
FILES=$(git commit-tree "$(GIT_INDEX_FILE=$IDX git write-tree)" -m "SecondKey $VERSION, signed files for the release workflow")

echo "Pushing $TAG and the signed files (about $(( $(stat -f %z "$D/SecondKey-$VERSION.pkg") / 1048576 )) MB; SecondKey may ask you to approve)..."
git push --atomic origin "$SHA:refs/tags/$TAG" "$FILES:refs/heads/release-files/$TAG"
git fetch -q origin "refs/tags/$TAG:refs/tags/$TAG" 2>/dev/null || true

# The workflow takes a minute or so. Wait for the release itself to answer, as install.sh will.
URL=https://github.com/$REPO/releases/download/$TAG/SecondKey-$VERSION.json
echo "Waiting for the release workflow (https://github.com/$REPO/actions)..."
for _ in $(seq 60); do
  if curl -fsSL --max-time 10 "$URL" 2>/dev/null | cmp -s - "$D/SecondKey-$VERSION.json"; then
    echo "Published https://github.com/$REPO/releases/tag/$TAG"
    echo "Then commit and push the pages ($PAGES) as \"site for $VERSION\"; the push publishes the site."
    exit 0
  fi
  sleep 5
done
echo "No release after five minutes. See https://github.com/$REPO/actions: if the workflow failed," >&2
echo "fix it, then  git push origin :refs/tags/$TAG  and run  $0 $VERSION --deploy-only" >&2
echo "(if the fix is to the workflow file: commit and push it, remove the tag there and here, and run $0 $VERSION whole)" >&2
exit 1
