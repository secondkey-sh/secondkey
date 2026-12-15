#!/bin/sh
# Installs or upgrades SecondKey on a Mac from its GitHub releases:
#
#   curl -fsSL https://secondkey.secondstack.ai/install.sh | sh
#   curl -fsSL https://secondkey.secondstack.ai/install.sh | sh -s -- --version 0.6.0
#
# It reads the signed manifest of the newest release (latest.json) or of the version asked for
# (SecondKey-VERSION.json), checks its signature against the release key written into this script, downloads
# the package it names, checks the package's SHA-256 against it, and installs it with
# `sudo installer`. It sets nothing up: on a new Mac, run  sudo /Library/SecondKey/setup.sh  next.
# An upgrade restarts the services, which locks every unlocked key.
#
# What this protects: a package that does not carry the release key's signature is refused, so
# a swapped download is caught, wherever it came from. What it does not: this script itself
# comes from the docs site, so on a first install you trust that site for the key below. Its fingerprint is also in the
# repository (packaging/macos/release-signers); compare it if that matters to you.
set -eu

SITE=https://secondkey.secondstack.ai
# Where the packages and their signed manifests are: one GitHub release per version, tagged vVERSION.
RELEASES=${SECONDKEY_RELEASES:-https://github.com/secondkey-sh/secondkey/releases}
# Filled in by .github/workflows/pages.yml from packaging/macos/release-signers: one key to a
# line. A release signed with any of them is taken.
SIGNERS='@SIGNERS@'

die() { printf 'secondkey install: %s\n' "$1" >&2; exit 1; }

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
# Never step back by accident: an older version only when asked for by --version.
case "$installed" in
  *[!0-9.]*|'') ;;
  *) if [ -z "$want" ] && [ "$installed" != "$version" ] && [ "$(printf '%s\n%s\n' "$version" "$installed" | sort -V | tail -1)" = "$installed" ]; then
       die "SecondKey $installed is installed, newer than the latest release, $version; nothing to do"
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
sudo installer -pkg "$tmp/$pkg" -target / || die "the installer stopped"

if [ -f /Library/LaunchDaemons/dev.secondkey.agent.plist ]; then
  printf '\nSecondKey %s is installed and its services restarted.\n' "$version"
else
  printf '\nSecondKey %s is installed. Next, set it up (it asks a few questions and shows a QR code\nfor your phone):\n\n  sudo /Library/SecondKey/setup.sh\n' "$version"
fi
