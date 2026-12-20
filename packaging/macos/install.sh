#!/bin/sh
# Installs or upgrades SecondKey on a Mac from its GitHub releases:
#
#   curl -fsSL https://secondkey.secondstack.ai/install.sh | sh
#   curl -fsSL https://secondkey.secondstack.ai/install.sh | sh -s -- --version 0.6.0
#
# It reads the signed manifest of the newest release (latest.json) or of the version asked for
# (SecondKey-VERSION.json), checks its signature against the release key written into this script, downloads
# the package it names and checks the package's SHA-256 against it. Then it asks for your password,
# and root copies the package to a folder of its own, checks signature and SHA-256 again on that
# copy, and installs that copy. It sets nothing up: on a new Mac, run
# sudo /Library/SecondKey/setup.sh  next. An upgrade restarts the services, which locks every
# unlocked key.
#
# What this protects: a package that does not carry the release key's signature is refused, so
# a swapped download is caught, wherever it came from, and so is a file changed on this Mac while
# you type your password. What it does not: this script itself comes from the docs site each time,
# so you trust that site for the key below, on a first install and on every upgrade made with it.
# (The app's own Settings > Updates uses the key it was installed with.) The key is also in the
# repository (packaging/macos/release-signers); compare it if that matters to you. And a program
# running as you can always show a password prompt that is not the real one.
set -eu

SITE=https://secondkey.secondstack.ai
# Where the packages and their signed manifests are: one GitHub release per version, tagged vVERSION.
RELEASES=${SECONDKEY_RELEASES:-https://github.com/secondkey-sh/secondkey/releases}
# Filled in by .github/workflows/pages.yml from packaging/macos/release-signers: one key to a
# line. A release signed with any of them is taken.
SIGNERS='@SIGNERS@'
# The newest release when the site was published, filled in by the same workflow; empty if it
# knew none. An older release carries the key's signature too, and may have faults fixed since, so
# one offered as the newest is refused; --version still gets any.
LEAST='@LEAST@'
case "$LEAST" in *[!0-9.]*) LEAST= ;; esac

# What root does, the same text as in app/macos/Update.swift (a test compares them). The package
# and the manifest are in a folder of yours, where any program of yours can change them after a
# check, for one while you type your password. So root trusts nothing that was checked before: it
# takes the key, the manifest and its signature as words, which nothing can change on the way, and
# checks and installs a copy of the package that only root can write. Arguments: the signers, the
# manifest and its signature, each in base64; the version; the package.
# PIPE and HUP are ignored because the package restarts the app, which may be what reads the output.
AS_ROOT='PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
trap "" PIPE HUP
stop() { echo "$1" >&2; exit 1; }
d=$(mktemp -d /var/root/secondkey-install.XXXXXX) || stop "could not make a folder for the package"
trap "rm -rf $d" EXIT
echo "$1" | base64 -D > "$d/signers"
echo "$2" | base64 -D > "$d/manifest"
echo "$3" | base64 -D > "$d/sig"
ssh-keygen -Y verify -f "$d/signers" -I secondkey-release -n secondkey-release -s "$d/sig" < "$d/manifest" >/dev/null 2>&1 ||
  stop "the release is not signed with the SecondKey release key: nothing installed"
[ "$(plutil -extract version raw -o - "$d/manifest")" = "$4" ] || stop "the signed release is not version $4: nothing installed"
cp "$5" "$d/SecondKey.pkg" || stop "could not copy the package: nothing installed"
[ "$(shasum -a 256 "$d/SecondKey.pkg" | cut -d" " -f1)" = "$(plutil -extract sha256 raw -o - "$d/manifest")" ] ||
  stop "the package was changed after it was downloaded: nothing installed"
installer -pkg "$d/SecondKey.pkg" -target / || stop "the installer stopped"'

die() { printf 'secondkey install: %s\n' "$1" >&2; exit 1; }
# older A B: whether version A is older than B
older() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" = "$1" ]; }

want=
while [ $# -gt 0 ]; do
  case "$1" in
    --version) want=${2:-}; shift 2 ;;
    --version=*) want=${1#--version=}; shift ;;
    -h|--help) printf 'usage: curl -fsSL %s/install.sh | sh [-s -- --version VERSION]\n' "$SITE"; exit 0 ;;
    *) die "unknown option $1; the only one is --version VERSION" ;;
  esac
done

[ "$(uname)" = Darwin ] || die "SecondKey installs on a Mac"
[ "$(uname -m)" = arm64 ] || die "the package is for Macs with Apple silicon"
case "$SIGNERS" in @*|'') die "this install.sh has no release key; get it from $SITE/install.sh" ;; esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

# The manifest names the version, the package file and its SHA-256, and carries the release
# key's signature; the package is then checked against that digest. So an older signed package
# cannot pass for a newer one.
case "$want" in *[!0-9.]*|.*|*.) die "\"$want\" is not a version such as 0.6.1" ;; esac
manifest=latest.json from=$RELEASES/latest/download
[ -n "$want" ] && manifest="SecondKey-$want.json" from=$RELEASES/download/v$want
curl -fsSL "$from/$manifest" -o "$tmp/manifest" || die "could not read $from/$manifest"
curl -fsSL "$from/$manifest.sig" -o "$tmp/manifest.sig" || die "$manifest has no signature in the release"
printf '%s\n' "$SIGNERS" > "$tmp/signers"
ssh-keygen -Y verify -f "$tmp/signers" -I secondkey-release -n secondkey-release -s "$tmp/manifest.sig" < "$tmp/manifest" >/dev/null 2>&1 ||
  die "$manifest is not signed with the SecondKey release key: nothing installed"
version=$(plutil -extract version raw -o - "$tmp/manifest" 2>/dev/null) || die "the manifest has no version"
pkg=$(plutil -extract pkg raw -o - "$tmp/manifest" 2>/dev/null) || die "the manifest names no package"
sha=$(plutil -extract sha256 raw -o - "$tmp/manifest" 2>/dev/null) || die "the manifest has no SHA-256"
case "$version" in ''|*[!0-9.]*|.*|*.) die "the manifest's version \"$version\" is not a version" ;; esac
[ "$pkg" = "SecondKey-$version.pkg" ] || die "the manifest names $pkg for version $version"
[ -z "$want" ] || [ "$want" = "$version" ] || die "asked for $want, the manifest is for $version"

installed=$(cat /Library/SecondKey/VERSION 2>/dev/null || true)
# Never step back by accident: an older version only when asked for by --version, and said aloud.
if [ -n "$LEAST" ] && older "$version" "$LEAST"; then
  [ -n "$want" ] || die "the newest release offered is $version, but $LEAST is out already: nothing installed. Try again later; if you do want the older one, add  -s -- --version $version"
  printf 'You asked for SecondKey %s. Version %s is out, and may fix faults that %s has.\n' "$version" "$LEAST" "$version"
fi
case "$installed" in
  *[!0-9.]*|'') ;;
  *) if older "$version" "$installed"; then
       [ -n "$want" ] || die "SecondKey $installed is installed, newer than the latest release, $version; nothing to do"
       printf 'This steps back from SecondKey %s, which is installed, to %s.\n' "$installed" "$version"
     fi ;;
esac

printf 'Downloading %s...\n' "$pkg"
curl -fSL --progress-bar "$RELEASES/download/v$version/$pkg" -o "$tmp/$pkg" || die "could not download $RELEASES/download/v$version/$pkg"
[ "$(shasum -a 256 "$tmp/$pkg" | cut -d' ' -f1)" = "$sha" ] ||
  die "the package is not the one the signed manifest names: nothing installed"
printf 'Checked: %s is the package the release key signed for %s.\n' "$pkg" "$version"

if [ -n "$installed" ]; then
  printf 'Installed now: %s. This upgrade restarts the services, which locks every unlocked key.\n' "$installed"
fi
[ -n "${SECONDKEY_INSTALL_DRY_RUN:-}" ] && { printf 'Dry run: not installing %s.\n' "$pkg"; exit 0; }

printf 'Installing SecondKey %s (asks for your password)...\n' "$version"
b64() { base64 | tr -d '\n'; }
# Standard input is this script when it comes through a pipe: root gets none of it.
sudo /bin/sh -c "$AS_ROOT" sh "$(b64 < "$tmp/signers")" "$(b64 < "$tmp/manifest")" "$(b64 < "$tmp/manifest.sig")" \
  "$version" "$tmp/$pkg" </dev/null || die "SecondKey $version was not installed"

if [ -f /Library/LaunchDaemons/dev.secondkey.agent.plist ]; then
  printf '\nSecondKey %s is installed and its services restarted.\n' "$version"
else
  printf '\nSecondKey %s is installed. Next, set it up (it asks a few questions and shows a QR code\nfor your phone):\n\n  sudo /Library/SecondKey/setup.sh\n' "$version"
fi
