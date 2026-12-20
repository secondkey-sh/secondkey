#!/bin/bash
# Builds an installer package for a Mac: dist/SecondKey-VERSION.pkg
#
#   packaging/macos/build-pkg.sh [VERSION]      (no root needed; default version: the git describe)
#
# The package puts the programs and the set-up script in /Library/SecondKey, links
# /usr/local/bin/secondkey, and puts the menu bar app in /Applications/SecondKey.app. It sets
# nothing up by itself: after installing it, run
#   sudo /Library/SecondKey/setup.sh
# Installing a newer package over a running set-up replaces the programs and restarts the
# services; keys, passkeys and the policy are kept.
#
# The package is not signed, because that takes an Apple Developer ID. macOS will say it is
# from an unidentified developer: open it with a right-click and Open, or install it with
#   sudo installer -pkg dist/SecondKey-VERSION.pkg -target /
set -euo pipefail
cd "$(dirname "$0")/../.."
[ "$(uname)" = Darwin ] || { echo "the package is built on a Mac"; exit 1; }
VERSION=${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
ROOT=$STAGE/root
SCRIPTS=$STAGE/scripts
mkdir -p "$ROOT/Library/SecondKey/bin" "$ROOT/Applications" "$SCRIPTS" dist

echo "Building secondkey $VERSION for $(uname -m)..."
go build -trimpath -ldflags "-X main.version=$VERSION" -o "$ROOT/Library/SecondKey/bin/secondkey" ./cmd/secondkey
swiftc -O helper/enclave/main.swift -o "$ROOT/Library/SecondKey/bin/secondkey-enclave"
install -m 755 packaging/macos/setup.sh "$ROOT/Library/SecondKey/setup.sh"
install -m 755 packaging/macos/service.sh "$ROOT/Library/SecondKey/service.sh"
printf '%s\n' "$VERSION" > "$ROOT/Library/SecondKey/VERSION"
# The menu bar app, from the same build, so it and the programs it runs always match.
packaging/macos/build-app.sh "$ROOT/Applications/SecondKey.app" "$VERSION" >/dev/null
# The app's code hash, where only root can change it: the local agent gives the Touch ID key
# only to a process the kernel says runs this very code.
codesign -dvvv "$ROOT/Applications/SecondKey.app" 2>&1 | sed -n 's/^CDHash=//p' > "$ROOT/Library/SecondKey/app.cdhash"
[ "$(wc -c < "$ROOT/Library/SecondKey/app.cdhash")" -eq 41 ] || { echo "could not read the app's code hash" >&2; exit 1; }
# No extended attributes: they would be packed as stray ._ files beside each program.
xattr -cr "$ROOT"
export COPYFILE_DISABLE=1

cat > "$SCRIPTS/postinstall" <<'POST'
#!/bin/bash
# Runs as root after the files are in place.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
mkdir -p /usr/local/bin
ln -sf /Library/SecondKey/bin/secondkey /usr/local/bin/secondkey
# The app is root's, like the programs it runs, so that nothing running as the person can change
# it. It can still be moved away whole: /Applications is open to administrators. The docs say so.
chown -R root:wheel /Applications/SecondKey.app
chmod -R go-w /Applications/SecondKey.app
# An upgrade: the services are already set up, so start them again on the new programs.
for s in signer web agent; do
  if [ -f "/Library/LaunchDaemons/dev.secondkey.$s.plist" ]; then
    # Restart it if it runs; start it if an earlier set-up left it stopped.
    launchctl kickstart -k "system/dev.secondkey.$s" 2>/dev/null ||
      launchctl bootstrap system "/Library/LaunchDaemons/dev.secondkey.$s.plist" 2>/dev/null || true
  fi
done
# An app that was running is the old one: quit it and open the new one for the same person,
# after the services, so that it finds the new agent.
if pgrep -x SecondKey >/dev/null 2>&1; then
  who=$(stat -f %Su /dev/console)
  pkill -x SecondKey || true
  sleep 1
  if [ -n "$who" ] && [ "$who" != root ]; then
    launchctl asuser "$(id -u "$who")" sudo -u "$who" open /Applications/SecondKey.app || true
  fi
fi
exit 0
POST
chmod 755 "$SCRIPTS/postinstall"

# Installer would otherwise "upgrade" any other copy of the app it finds with the same bundle
# id (a build in dist/, say) instead of putting this one in /Applications.
pkgbuild --analyze --root "$ROOT" "$STAGE/components.plist" >/dev/null
/usr/libexec/PlistBuddy -c "Delete :0:BundleIsRelocatable" "$STAGE/components.plist" 2>/dev/null || true
/usr/libexec/PlistBuddy -c "Add :0:BundleIsRelocatable bool false" "$STAGE/components.plist"
# Its version is the git commit, not a number Installer can compare: always put this one in.
/usr/libexec/PlistBuddy -c "Set :0:BundleIsVersionChecked false" "$STAGE/components.plist"

OUT=dist/SecondKey-$VERSION.pkg
pkgbuild --quiet --root "$ROOT" --component-plist "$STAGE/components.plist" --scripts "$SCRIPTS" \
  --identifier dev.secondkey.pkg --version "${VERSION#v}" --install-location / --ownership recommended "$OUT"
echo "Made $OUT"
echo "Install it, then run:  sudo /Library/SecondKey/setup.sh"
