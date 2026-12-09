#!/bin/sh
# Builds the menu bar app from app/macos:  packaging/macos/build-app.sh [OUT.app] [VERSION]
# Default OUT is dist/SecondKey.app. build-pkg.sh builds it into the installer package, which
# puts it in /Applications. No Xcode, no root, no Apple developer account: the app is signed ad
# hoc, which is enough to run it on this Mac. Copied to another Mac on its own, Gatekeeper
# refuses it until it is signed with a Developer ID; installed by the package, it is not asked.
set -eu
cd "$(dirname "$0")/../.."

app=${1:-dist/SecondKey.app}
version=${2:-}
case "$app" in *.app) ;; *) echo "the output must end in .app: $app" >&2; exit 1 ;; esac
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
swiftc -O -parse-as-library -target "$(uname -m)-apple-macos14" \
  app/macos/*.swift -o "$app/Contents/MacOS/SecondKey"
cp app/macos/Info.plist "$app/Contents/Info.plist"
# The icon other programs show for the app: in Finder, in notifications, and where a password
# manager asks whether SecondKey may use a key. Drawn by packaging/macos/make-icon.swift.
cp app/macos/AppIcon.icns "$app/Contents/Resources/AppIcon.icns"
# The release key's public half: the app installs a downloaded package only if it carries its
# signature. A build without it does not offer downloads.
[ -f packaging/macos/release-signers ] && cp packaging/macos/release-signers "$app/Contents/Resources/release-signers"
if [ -n "$version" ]; then
  /usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString ${version#v}" "$app/Contents/Info.plist"
fi
codesign --force --options runtime --entitlements app/macos/entitlements.plist --sign - "$app"
echo "built $app; open it with: open $app"
