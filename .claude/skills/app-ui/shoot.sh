#!/usr/bin/env bash
# Draws the menu bar app's views to PNG files, offscreen, from the source in app/macos as it is
# now. It does not open, quit or touch the running app, clicks nothing, and needs no Screen
# Recording permission.
#
#   .claude/skills/app-ui/shoot.sh [--made-up] [--dark] [--size WxH] [--wait SECONDS] [--out DIR] PANE...
#
# PANE: menu keys servers map passkeys services settings add key key:NAME   (default: menu keys key)
#   --made-up   keys from fixture.json beside this script (locked, unlocked twice, waiting, not
#               confirmed) instead of this Mac's own keys from the local agent, and nothing else
#               of this Mac either: no agent, no installed secondkey (fixture-commands.json
#               answers for it), no service, an empty home folder. The only mode for a picture
#               anyone else will see
#   --size      the main window's size, default 980x640, the app's own default
#   --out       where the pictures go, default dist/app-ui (not in git)
#
# What a picture does not show: the window's title bar and toolbar, popovers, sheets over the
# window, hover and focus. Without --made-up, Servers, Services, General and Add servers read
# this Mac (the installed secondkey, launchd, the ssh configs): such a picture is for your eyes.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$(git -C "$HERE" rev-parse --show-toplevel)"

OUT=dist/app-ui FIXTURE=- LOOK=light W=980 H=640 WAIT=1.5
while [ $# -gt 0 ]; do
  case "$1" in
    --made-up) FIXTURE=$HERE/fixture.json ;;
    --dark) LOOK=dark ;;
    --size) W=${2%x*} H=${2#*x}; shift ;;
    --wait) WAIT=$2; shift ;;
    --out) OUT=$2; shift ;;
    -*) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
    *) break ;;
  esac
  shift
done
[ $# -gt 0 ] || set -- menu keys key

BUILD=$(mktemp -d "${TMPDIR:-/tmp}/secondkey-probe.XXXXXX")
# Its own bundle id, so the app's settings are neither read nor changed; forgotten afterwards.
trap 'rm -rf "$BUILD"; defaults delete dev.secondkey.probe >/dev/null 2>&1 || true' EXIT
APP=$BUILD/Probe.app
mkdir -p "$APP/Contents/MacOS" "$OUT"
sed 's#<string>dev.secondkey.app</string>#<string>dev.secondkey.probe</string>#; s#<string>SecondKey</string>#<string>probe</string>#g' \
  app/macos/Info.plist > "$APP/Contents/Info.plist"
# A bundle, because the store asks for the notification centre, which a bare program has not got.
# Swift takes top-level code only from a file called main.swift.
cp "$HERE/probe.swift" "$BUILD/main.swift"
swiftc -D PROBE -target "$(uname -m)-apple-macos14" app/macos/*.swift "$HERE/panes.swift" "$BUILD/main.swift" \
  -o "$APP/Contents/MacOS/probe" 2>"$BUILD/build.log" || { grep -E 'error' -A3 "$BUILD/build.log" >&2 || cat "$BUILD/build.log" >&2; exit 1; }
codesign --force --sign - "$APP" >/dev/null 2>&1

OUT=$(cd "$OUT" && pwd)
if [ "$FIXTURE" != - ]; then
  # Made up: a home folder of its own with nothing in it, so no ssh config, no ~/.secondkey and
  # no setting of yours is there to read, and nothing that names another agent or folder.
  mkdir -p "$BUILD/home"
  export CFFIXED_USER_HOME="$BUILD/home"
  unset SECONDKEY_HOME SECONDKEY_AGENT_SOCK
fi
# macOS complains on standard error about a program run from a temporary folder; it means nothing here.
"$APP/Contents/MacOS/probe" "$OUT" "$W" "$H" "$FIXTURE" "$WAIT" "$LOOK" "$@" \
  2> >(grep -v sandbox_extension_issue_file_to_process >&2)
