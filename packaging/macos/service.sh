#!/bin/bash
# Installs the SecondKey local agent on a Mac as a system service under its own account.
#
# Why its own account: the agent holds the enrolment key and the wrapped enclave keys, and, while
# a grant is live, an unlock secret in memory. Run under your everyday account, any program of
# yours could read the first two and ask for the third. Under a separate account they cannot:
# they reach the agent only through its socket, to ask for a signature or to ask it to ask you.
#
# Run as root, from the repository, after building as yourself:
#   go build -o bin/secondkey ./cmd/secondkey
#   swiftc -O helper/enclave/main.swift -o bin/secondkey-enclave
#
#   sudo packaging/macos/service.sh install --broker URL --name AGENT [--user YOU]
#   sudo packaging/macos/service.sh remove     stop the service and remove the programs; the
#                                              account, the enrolment key and the keys stay
#   sudo packaging/macos/service.sh purge      remove everything, the enclave keys included
#
# install creates: the hidden account and group _secondkey; /Library/SecondKey (programs, owned
# by root, and the socket directory); /var/db/secondkey (the agent's home, closed to everyone
# else); /Library/LaunchDaemons/dev.secondkey.agent.plist. Running it again upgrades the programs
# and keeps the enrolment key and the keys.
set -uo pipefail
# Root uses the system's programs and its own home only: sudo passes on your PATH and may pass on
# your HOME, and any program of yours can write to the folders they name.
PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME=/var/root TMPDIR=/private/var/tmp
export PATH HOME TMPDIR
[ "$(uname)" = Darwin ] || { echo "this installs the macOS service"; exit 1; }
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 1; }
U=_secondkey
DATA=/var/db/secondkey
LIB=/Library/SecondKey
BIN=$LIB/bin
RUN=$LIB/run
SOCK=$RUN/agent.sock
LABEL=dev.secondkey.agent
PLIST=/Library/LaunchDaemons/$LABEL.plist
SRC=$(cd "$(dirname "$0")/../.." && pwd)/bin
# Run from the installed package (/Library/SecondKey/service.sh), the programs are in place.
HERE=$(cd "$(dirname "$0")" && pwd)
[ "$HERE" = "$LIB" ] && SRC=$BIN

stop() { launchctl bootout system "$PLIST" 2>/dev/null; rm -f "$PLIST" "$SOCK"; }

cmd=${1:-}; shift || true
case "$cmd" in
remove)
  stop
  rm -f "$BIN/secondkey" "$BIN/secondkey-enclave"
  echo "The service is stopped and its programs are removed. The account $U and $DATA (enrolment key, enclave keys) were kept."
  exit 0 ;;
purge)
  stop
  for p in /Library/LaunchDaemons/dev.secondkey.*.plist; do [ -e "$p" ] && { launchctl bootout system "$p" 2>/dev/null; rm -f "$p"; }; done
  pkill -x SecondKey 2>/dev/null || true
  rm -rf "$LIB" "$DATA" /Applications/SecondKey.app
  dscl . -delete "/Users/$U" 2>/dev/null
  dscl . -delete "/Groups/$U" 2>/dev/null
  echo "Removed the service, $LIB, $DATA and the account $U. The enclave keys are destroyed; remove their lines from the hosts and delete them on the broker."
  exit 0 ;;
install) ;;
*) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac

BROKER= NAME= WHO=${SUDO_USER:-}
while [ $# -gt 0 ]; do
  case "$1" in
  --broker) BROKER=${2:-}; shift 2 ;;
  --name) NAME=${2:-}; shift 2 ;;
  --user) WHO=${2:-}; shift 2 ;;
  *) echo "unknown option $1"; exit 2 ;;
  esac
done
[ -x "$SRC/secondkey" ] && [ -x "$SRC/secondkey-enclave" ] || { echo "build bin/secondkey and bin/secondkey-enclave first (see the top of this script)"; exit 1; }
[ -n "$WHO" ] && id "$WHO" >/dev/null 2>&1 || { echo "--user: which account's programs may use the agent?"; exit 1; }
[ "$WHO" != root ] || { echo "--user must be your everyday account, not root"; exit 1; }

if ! dscl . -read "/Users/$U" >/dev/null 2>&1; then
  ID=
  for i in $(seq 450 499); do
    if ! dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx "$i" &&
       ! dscl . -list /Groups PrimaryGroupID | awk '{print $2}' | grep -qx "$i"; then ID=$i; break; fi
  done
  [ -n "$ID" ] || { echo "no free id between 450 and 499"; exit 1; }
  dscl . -create "/Groups/$U"
  dscl . -create "/Groups/$U" PrimaryGroupID "$ID"
  dscl . -create "/Groups/$U" Password '*'
  dscl . -create "/Users/$U"
  dscl . -create "/Users/$U" UniqueID "$ID"
  dscl . -create "/Users/$U" PrimaryGroupID "$ID"
  dscl . -create "/Users/$U" UserShell /usr/bin/false
  dscl . -create "/Users/$U" NFSHomeDirectory "$DATA"
  dscl . -create "/Users/$U" RealName "SecondKey local agent"
  dscl . -create "/Users/$U" Password '*'
  dscl . -create "/Users/$U" IsHidden 1
  echo "created the account $U"
fi

launchctl bootout system "$PLIST" 2>/dev/null
# The programs belong to root: the account that uses the agent must not be able to replace them.
install -d -o root -g wheel -m 755 "$LIB" "$BIN"
[ "$SRC" = "$BIN" ] || install -o root -g wheel -m 755 "$SRC/secondkey" "$SRC/secondkey-enclave" "$BIN/"
install -d -o "$U" -g "$U" -m 755 "$RUN"
install -d -o "$U" -g "$U" -m 700 "$DATA"

if [ ! -f "$DATA/enrol_key" ]; then
  [ -n "$BROKER" ] && [ -n "$NAME" ] || { echo "a first install needs --broker URL and --name AGENT"; exit 1; }
  sudo -u "$U" env SECONDKEY_HOME="$DATA" "$BIN/secondkey" agent-init --broker "$BROKER" --name "$NAME" >/dev/null 2>&1 ||
    { echo "could not create the enrolment key"; exit 1; }
  printf 'socket = "%s"\nallow_users = ["%s"]\n' "$SOCK" "$WHO" | sudo -u "$U" tee -a "$DATA/config.toml" >/dev/null
  echo "created the agent's enrolment key"
else
  echo "kept the existing enrolment key and keys in $DATA"
fi

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>UserName</key><string>$U</string>
  <key>GroupName</key><string>$U</string>
  <key>ProgramArguments</key>
  <array><string>$BIN/secondkey</string><string>agent</string></array>
  <key>EnvironmentVariables</key>
  <dict><key>SECONDKEY_HOME</key><string>$DATA</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ProcessType</key><string>Background</string>
  <key>StandardOutPath</key><string>$DATA/agent.log</string>
  <key>StandardErrorPath</key><string>$DATA/agent.log</string>
</dict>
</plist>
EOF
chown root:wheel "$PLIST"; chmod 644 "$PLIST"
launchctl bootstrap system "$PLIST" || { echo "launchd refused the service"; exit 1; }
for _ in $(seq 50); do [ -S "$SOCK" ] && break; sleep 0.1; done
[ -S "$SOCK" ] || { echo "the agent did not start; its log:"; tail -5 "$DATA/agent.log"; exit 1; }

echo
echo "The local agent runs as $U and listens on $SOCK."
echo "Programs of $WHO may use it; they cannot read $DATA:"
sudo -H -u "$WHO" /bin/ls "$DATA" >/dev/null 2>&1 && echo "  WARNING: $WHO can list $DATA" || echo "  ok: $WHO cannot list $DATA"
sudo -H -u "$WHO" "$BIN/secondkey" agent-info >/dev/null 2>&1 && echo "  ok: $WHO can talk to the agent" || echo "  WARNING: $WHO cannot talk to the agent"
echo
echo "Add this to the broker's policy file (or replace the agent's old entry):"
echo
sudo -H -u "$WHO" "$BIN/secondkey" agent-info 2>/dev/null
echo
echo "Then, as $WHO:  $BIN/secondkey key create NAME   and   $BIN/secondkey status"
echo
echo "The agent unlocks a key only on an approval signed by a passkey on its own list, which the"
echo "broker cannot change. The list is empty until you fill it:"
echo "  on the broker:  secondkey admin approver export > passkeys.json"
echo "  bring the file here, then:  sudo $BIN/secondkey trust add < passkeys.json"
echo "and compare each code it shows with the Passkeys page of the approval site."
