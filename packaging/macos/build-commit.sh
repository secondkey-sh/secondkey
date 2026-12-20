#!/bin/bash
# Builds the installer package from a commit, not from the files lying here:
#
#   packaging/macos/build-commit.sh COMMIT VERSION      makes dist/SecondKey-VERSION.pkg
#
# release.sh builds with this. The Go and Swift compilers take every file in a folder, also one
# no commit has: a stray file would go into a signed package, and the tag, which names the
# commit, would not show it. So the commit is written out into an empty folder, and the package
# is built there by its own build-pkg.sh. A file the build needs and nobody committed makes it
# stop. What this does not stop: a program on this Mac that changes the compilers, or the package
# between building and signing.
set -euo pipefail
cd "$(dirname "$0")/../.."
[ $# = 2 ] || { echo "usage: $0 COMMIT VERSION" >&2; exit 2; }
COMMIT=$(git rev-parse --verify --quiet "$1^{commit}") || { echo "there is no commit $1 here" >&2; exit 1; }
VERSION=$2

SRC=$(mktemp -d "${TMPDIR:-/tmp}/secondkey-build.XXXXXX")
trap 'rm -rf "$SRC"' EXIT
git archive --format=tar "$COMMIT" | tar -x -f - -C "$SRC"
# Nothing of this Mac's own Go settings goes in either: no workspace, no flags.
export GOENV=off GOWORK=off
unset GOFLAGS

# go.mod names the Go this is released with, for the faults fixed in its standard library. The
# go command fetches it by itself, unless GOTOOLCHAIN tells it not to.
WANT=$(sed -n 's/^toolchain go//p' "$SRC/go.mod")
HAVE=$(cd "$SRC" && go env GOVERSION | sed -e 's/^go//' -e 's/[^0-9.].*//')
[ -n "$WANT" ] || { echo "go.mod has no toolchain line: it says which Go a release needs" >&2; exit 1; }
[ "$(printf '%s\n%s\n' "$WANT" "$HAVE" | sort -V | head -1)" = "$WANT" ] ||
  { echo "a release needs Go $WANT or later, and this is $HAVE: upgrade Go, or unset GOTOOLCHAIN" >&2; exit 1; }

echo "Building from commit ${COMMIT:0:7} with Go $HAVE..."
extra=$(git status --porcelain | grep -v ' site/' || true)
[ -z "$extra" ] || printf 'Not in the package, because no commit has them:\n%s\n' "$extra"
"$SRC/packaging/macos/build-pkg.sh" "$VERSION"
mkdir -p dist
cp "$SRC/dist/SecondKey-$VERSION.pkg" "dist/SecondKey-$VERSION.pkg"
echo "Made dist/SecondKey-$VERSION.pkg here, from the commit alone"
