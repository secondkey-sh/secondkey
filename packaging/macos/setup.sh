#!/bin/bash
# Guided set-up of SecondKey on one Mac: the broker and the local agent as system services, your
# passkey, and a first enclave key.
#
# Either install the package (packaging/macos/build-pkg.sh makes it) and run
#   sudo /Library/SecondKey/setup.sh
# or build as yourself in the repository and run this file from there:
#   go build -o bin/secondkey ./cmd/secondkey
#   swiftc -O helper/enclave/main.swift -o bin/secondkey-enclave
#
#   sudo packaging/macos/setup.sh               the guided set-up; safe to run again
#        [--key NAME] [--servers "web1=203.0.113.10 nas=192.168.1.20:2222"] [--users root]
#        [--notify ntfy|telegram|none] [--approver NAME] [--install|--no-install]
#        [--ssh-config|--no-ssh-config] [--local-only] [--name NAME-OF-THIS-MAC]
#                                               answers given here are not asked (add-key takes them too)
#   sudo packaging/macos/setup.sh add-key       another SSH key, named by you, with its servers
#   sudo packaging/macos/setup.sh remove-key NAME   the key off its servers, out of the chip and the policy
#   sudo packaging/macos/setup.sh add-passkey   a link (and its QR code) to enrol another passkey;
#                                               add-phone is the same
#   sudo packaging/macos/setup.sh notify [ntfy|telegram|none]   change how you are told that a request
#                                               waits; tests it
#   sudo packaging/macos/setup.sh status        what is installed and running
#   sudo packaging/macos/setup.sh service start|stop|restart [signer|web|agent|all]
#                                               stopping the agent locks every key
#   sudo packaging/macos/setup.sh remove        stop the services, remove the programs; keys,
#                                               passkeys and the policy stay
#   sudo packaging/macos/setup.sh purge         remove everything on this Mac, the enclave keys
#                                               included; asks you to type purge first
#
# Three hidden accounts are created, none of which can log in:
#   _secondkey          the local agent: enrolment key, wrapped SSH keys, its half of each
#                       password, and the whole password in memory while unlocked
#   _secondkey_signer   the signer: the broker's half of each password, passkey public keys,
#                       policy, audit log
#   _secondkey_web      the front end: the pages and the agent API; holds nothing secret
# They are separate so that a fault in one does not hand over what the others hold, and so that
# none of it is readable by your own programs.
#
# Files: /Library/SecondKey (programs, policy, sockets), /var/db/secondkey (agent),
# /var/db/secondkey-signer (signer), /Library/LaunchDaemons/dev.secondkey.*.plist,
# /usr/local/bin/secondkey (a link). With Tailscale ready, the approval site is on your tailnet and
# a passkey on your iPhone approves. Without it, or with --local-only, the site is on localhost and
# a passkey in Safari on this Mac approves: no phone and no Tailscale are needed.
set -uo pipefail
# sudo passes on your PATH and may pass on your HOME. Both lead to files any program of yours can
# write: a program called sed in a folder of yours, a start-up file for python or curl. Root uses
# the system's programs and its own home only. Your PATH is kept for what runs as you (as_user).
USER_PATH=$PATH
PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME=/var/root TMPDIR=/private/var/tmp
export PATH HOME TMPDIR
[ "$(uname)" = Darwin ] || { echo "this sets up a Mac"; exit 1; }
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }

AGENT_U=_secondkey
SIGNER_U=_secondkey_signer
WEB_U=_secondkey_web
LIB=/Library/SecondKey
BIN=$LIB/bin
ETC=$LIB/etc
RUN=$LIB/run
SRUN=$RUN/signer
AGENT_HOME=/var/db/secondkey
SIGNER_STATE=/var/db/secondkey-signer
POLICY=$ETC/policy.toml
SK=$BIN/secondkey
SELF=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
# The programs to install: beside this script when it was put there by the installer package,
# otherwise the repository's bin directory.
if [ -x "$(dirname "$SELF")/bin/secondkey" ]; then SRC=$(dirname "$SELF")/bin; else SRC=$(cd "$(dirname "$0")/../.." && pwd)/bin; fi
WHO=${SUDO_USER:-}
# The service accounts cannot read the directory this was started from (your home, usually), and
# some programs refuse to start in a directory they cannot read.
cd /
export SECONDKEY_POLICY=$POLICY SECONDKEY_STATE=$SIGNER_STATE SECONDKEY_RUN=$SRUN

# Colour only at a terminal (the input is one even when the output goes through tee), and not
# with NO_COLOR set.
if [ -t 0 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != dumb ]; then
  C_B=$'\033[1m' C_D=$'\033[2m' C_G=$'\033[32m' C_Y=$'\033[33m' C_R=$'\033[31m' C_C=$'\033[36m' C_0=$'\033[0m'
else
  C_B= C_D= C_G= C_Y= C_R= C_C= C_0=
fi
STEP=0 STEPS=7
step() { STEP=$((STEP+1)); printf '\n%s%s[%d/%d]%s %s%s%s\n' "$C_B" "$C_C" "$STEP" "$STEPS" "$C_0" "$C_B" "$1" "$C_0"; }
bold() { printf '\n%s%s%s\n' "$C_B" "$1" "$C_0"; }
sub()  { printf '\n  %s%s%s\n' "$C_B" "$1" "$C_0"; }
say()  { printf '  %s\n' "$1"; }
ok()   { printf '  %s✓%s %s\n' "$C_G" "$C_0" "$1"; }
warn() { printf '  %s!%s %s\n' "$C_Y" "$C_0" "$1"; }
die()  { printf '\n  %s✗ %s%s\n' "$C_R" "$1" "$C_0" >&2; exit 1; }
# phone: a heading for what the person does on the iPhone; here: for what they do on this Mac
phone() { printf '\n  %s%s▸ On your iPhone%s\n' "$C_B" "$C_Y" "$C_0"; }
here() { printf '\n  %s%s▸ On this Mac%s\n' "$C_B" "$C_Y" "$C_0"; }
# ask VAR "question" "default": asks on the terminal, keeps the default on Enter
ask() {
  local answer
  if eval "[ -n \"\${$1:-}\" ]"; then return 0; fi
  if [ -n "$3" ]; then read -r -p "  ${C_B}?${C_0} $2 ${C_D}[$3]${C_0}: " answer </dev/tty; else read -r -p "  ${C_B}?${C_0} $2: " answer </dev/tty; fi
  eval "$1=\${answer:-\$3}"
}
# as_user COMMAND...: runs it as you, with your home and your PATH: your ssh may need a program of
# yours, for a jump host say. Nothing of yours runs as root.
as_user() { sudo -H -u "$WHO" /usr/bin/env PATH="$USER_PATH" "$@"; }
# tailscale_bin: where tailscale is, on your PATH or in its app. Found here, run only with as_user.
tailscale_bin() { (PATH=$USER_PATH; command -v tailscale) 2>/dev/null || { [ -x /Applications/Tailscale.app/Contents/MacOS/Tailscale ] && echo /Applications/Tailscale.app/Contents/MacOS/Tailscale; }; }
plist_of() { echo "/Library/LaunchDaemons/dev.secondkey.$1.plist"; }

stop_service() { launchctl bootout system "$(plist_of "$1")" 2>/dev/null; }

# service NAME USER PROGRAM-ARGS...: writes the launch job and starts it
service() {
  local name=$1 usr=$2 p; shift 2
  p=$(plist_of "$name")
  stop_service "$name"
  {
    cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.secondkey.$name</string>
  <key>UserName</key><string>$usr</string>
  <key>ProgramArguments</key>
  <array>
EOF
    for a in "$@"; do echo "    <string>$a</string>"; done
    cat <<EOF
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>SECONDKEY_HOME</key><string>$AGENT_HOME</string>
    <key>SECONDKEY_POLICY</key><string>$POLICY</string>
    <key>SECONDKEY_STATE</key><string>$SIGNER_STATE</string>
    <key>SECONDKEY_RUN</key><string>$SRUN</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ProcessType</key><string>Background</string>
  <key>StandardOutPath</key><string>/var/log/secondkey-$name.log</string>
  <key>StandardErrorPath</key><string>/var/log/secondkey-$name.log</string>
</dict>
</plist>
EOF
  } > "$p"
  chown root:wheel "$p"; chmod 644 "$p"
  : > "/var/log/secondkey-$name.log"; chown "$usr" "/var/log/secondkey-$name.log"; chmod 640 "/var/log/secondkey-$name.log"
  launchctl bootstrap system "$p" || die "launchd refused the $name service"
}

account() { # NAME "Real name" HOME
  dscl . -read "/Users/$1" >/dev/null 2>&1 && return 0
  local id=
  for i in $(seq 450 499); do
    if ! dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx "$i" &&
       ! dscl . -list /Groups PrimaryGroupID | awk '{print $2}' | grep -qx "$i"; then id=$i; break; fi
  done
  [ -n "$id" ] || die "no free account id between 450 and 499"
  dscl . -create "/Groups/$1"
  dscl . -create "/Groups/$1" PrimaryGroupID "$id"
  dscl . -create "/Groups/$1" Password '*'
  dscl . -create "/Users/$1"
  dscl . -create "/Users/$1" UniqueID "$id"
  dscl . -create "/Users/$1" PrimaryGroupID "$id"
  dscl . -create "/Users/$1" UserShell /usr/bin/false
  dscl . -create "/Users/$1" NFSHomeDirectory "$3"
  dscl . -create "/Users/$1" RealName "$2"
  dscl . -create "/Users/$1" Password '*'
  dscl . -create "/Users/$1" IsHidden 1
  ok "created the hidden account $1"
}

public_url() { sed -n 's/^public_url *= *"\(.*\)"/\1/p' "$POLICY" 2>/dev/null | head -1; }
# site_local: whether the approval site is on this Mac only (localhost), where no phone reaches
# it: you approve in Safari on this Mac. PUBLIC during the set-up, else the policy's address.
site_local() {
  case "${PUBLIC:-$(public_url)}" in http://localhost:*|http://127.0.0.1:*) return 0 ;; esac
  return 1
}
approver_name() { awk '/^\[\[approver\]\]/{f=1;next} f&&/^name/{gsub(/[" ]/,"",$0);sub(/^name=/,"");print;exit}' "$POLICY" 2>/dev/null; }

add_phone() {
  local name=${1:-$(approver_name)}
  [ -n "$name" ] || die "no approver is named in $POLICY"
  [ "$CMD" = setup ] || bold "A passkey"
  if site_local; then
    say "The passkey is what approves, as $name. It is made in Safari on this Mac and asks for"
    say "Touch ID each time. More can be added later: sudo $SELF add-passkey"
    here
    say "Open the link under the QR code below in Safari, and create the passkey. The code itself"
    say "is for a phone, which cannot open this Mac's own address."
  else
    say "The passkey on your phone is what approves, as $name. Use the phone you carry: it asks"
    say "for Face ID each time. More can be added later: sudo $SELF add-passkey"
    phone
    say "Scan the QR code below with the Camera app, open the link, and create the passkey."
    say "The link under the code also opens in Safari on this Mac, if you would rather make it there."
  fi
  echo
  # The same command puts the passkey on the Mac's own list, once you have compared its code.
  "$SK" admin approver add "$name" </dev/tty || die "the passkey was not enrolled; run: sudo $SELF add-passkey"
  [ -s "$AGENT_HOME/approvers.json" ] || warn "the Mac does not accept the passkey yet, so no key unlocks. Run: sudo secondkey trust add"
}

# accept_passkeys: the local agent unlocks only on an approval signed by a passkey on its own
# list ($AGENT_HOME/approvers.json), which the broker cannot change. A set-up from before that
# has no list. Only a person can vouch for a passkey, so this asks, one code at a time.
accept_passkeys() {
  [ -s "$AGENT_HOME/approvers.json" ] && return 0
  say "New in this version: the Mac keeps its own list of the passkeys it unlocks for, so that"
  say "nothing but your passkey can unlock a key, not even the broker. The list is empty, and"
  say "until a passkey is on it no key unlocks."
  say "Open $(public_url) and go to Passkeys. Each passkey has a code there."
  echo
  "$SK" trust add "${1:-}" </dev/tty || warn "no passkey was accepted, so keys stay locked. When ready: sudo secondkey trust add"
}

# notify_usual: the answer proposed for notifications. On this Mac only it is none: the link in
# a notification leads to this Mac's own address, which a phone cannot open.
notify_usual() { if site_local; then echo none; else echo ntfy; fi; }

# notify_prompt: asks how you are told about a waiting request and sets NOTIFY_LINE (the
# [broker] line) and NOTIFY_BLOCK (the [notify.*] section). Used by the set-up and by `notify`.
notify_prompt() {
  local NOTIFY=${1:-} TG_TOKEN TG_CHAT TOPIC
  say "A notification tells you a request is waiting. It carries a link and nothing else."
  if site_local; then
    say "On this Mac only, the menu bar shows a waiting request (a lock with a clock), and the link"
    say "in a notification opens on this Mac, not on a phone: none is the usual answer here."
  fi
  say "ntfy needs no account: you install the free ntfy app and subscribe to a topic name that"
  say "this makes up. Telegram needs a bot of your own (@BotFather) and your chat id."
  [ -n "$NOTIFY" ] || ask NOTIFY "Notifications: ntfy, telegram, or none" "$(notify_usual)"
  NOTIFY_LINE= NOTIFY_BLOCK=
  case "$NOTIFY" in
  telegram)
    printf '  Telegram bot token (from @BotFather; not shown as you type): '
    read -r -s TG_TOKEN </dev/tty; echo
    ask TG_CHAT "Your Telegram chat id (a number)" ""
    [ -n "$TG_TOKEN" ] && [ -n "$TG_CHAT" ] || die "the token and the chat id are both needed"
    NOTIFY_LINE='notify      = ["telegram"]'
    NOTIFY_BLOCK=$(printf '[notify.telegram]\ntoken   = "%s"\nchat_id = "%s"\n' "$TG_TOKEN" "$TG_CHAT")
    unset TG_TOKEN ;;
  ntfy)
    # A topic kept from before (notify none keeps it) needs nothing new in the ntfy app.
    local OLD KEEP=
    OLD=$(ntfy_topic)
    if [ -n "$OLD" ]; then
      ask KEEP "Use the ntfy topic you had, ${OLD##*/}? The ntfy app needs no change (y/n)" "y"
      case "$KEEP" in y|Y|yes) TOPIC=$OLD ;; esac
    fi
    NOTIFY_LINE='notify      = ["ntfy"]'
    if [ -n "$TOPIC" ]; then
      NOTIFY_BLOCK=$(printf '[notify.ntfy]\nurl = "%s"\n' "$TOPIC")
      ok "using the topic ${TOPIC##*/}"
      return 0
    fi
    TOPIC="https://ntfy.sh/secondkey-$(LC_ALL=C tr -dc 'a-z0-9' </dev/urandom | head -c 24)"
    NOTIFY_BLOCK=$(printf '[notify.ntfy]\nurl = "%s"\n' "$TOPIC")
    phone
    say "No account or login is needed; the topic name is the only secret."
    say "  1. Install the free app \"ntfy\" from the App Store and open it."
    say "     When it asks, allow notifications."
    say "  2. Tap + (top right). Under Topic name, enter this name. Copy it here and paste it on"
    say "     the phone with Universal Clipboard, or type it:"
    echo; say "       ${C_B}${TOPIC##*/}${C_0}"; echo
    say "  3. Leave \"Use another server\" off, and tap Subscribe."
    pause "Press Enter when the topic is in the ntfy app" ;;
  none|"") ;;
  *) die "answer ntfy, telegram or none" ;;
  esac
}

# read_policy: the policy's text, read by the signer's account, whose file it is.
read_policy() { sudo -u "$SIGNER_U" /bin/cat "$POLICY"; }

# put_policy: checks the policy on standard input and puts it in place; what is wrong with it is
# in OUT, which is why it is never called at the end of a pipe. All of it runs as the signer's
# account: the folder is that account's, so a link put there must not lead root to write another
# file, or to give one away.
put_policy() {
  OUT=$(sudo -u "$SIGNER_U" /bin/sh -c '
    umask 077
    rm -f "$1.new" && cat > "$1.new" && "$2" admin check-policy --policy "$1.new" && mv -f "$1.new" "$1" && exit 0
    rm -f "$1.new"; exit 1' sh "$POLICY" "$SK" 2>&1)
}

# ntfy_topic: the ntfy topic address in the policy, if there is one, whether in use or not.
ntfy_topic() {
  awk '/^\[/{f=($0 ~ /^\[notify\.ntfy\]/)} f&&/^url *=/{v=$0; sub(/^url *= *"/,"",v); sub(/".*$/,"",v); print v; exit}' "$POLICY" 2>/dev/null
}

# notify_switch: replaces the notification settings in the policy and tests them. Only the
# chosen kind's own section is replaced; the others stay, so "none" keeps the ntfy topic for
# a later "ntfy" to use again.
notify_switch() {
  [ -f "$POLICY" ] || die "no policy at $POLICY: run the guided set-up first"
  [ "$CMD" = setup ] || bold "Notifications"
  notify_prompt "${1:-}"
  local old new
  old=$(read_policy) || die "could not read the policy"
  # The settings may hold a secret, so they go in by standard input, after the policy.
  new=$(printf '%s\0%s\n%s\n' "$old" "$NOTIFY_LINE" "$NOTIFY_BLOCK" | /usr/bin/python3 -I -c '
import re, sys
src, _, notify = sys.stdin.read().partition("\0")
src = src.split("\n")
line, _, block = notify.partition("\n")
kind = re.match(r"\s*\[(notify\.[a-z]+)\]", block.strip())
kind = kind.group(1) if kind else None
out, skip, in_broker, placed = [], False, False, False
for l in src:
    h = re.match(r"\s*\[+([^\]]+)\]+", l)
    if h:
        skip = h.group(1).strip() == kind
        in_broker = h.group(1).strip() == "broker"
    if skip:
        continue
    if in_broker and re.match(r"\s*notify\s*=", l):
        continue
    out.append(l)
    if in_broker and not placed and h:
        placed = True
        if line.strip():
            out.append(line)
text = "\n".join(out).rstrip("\n") + "\n"
if block.strip():
    text += "\n" + block.strip() + "\n"
sys.stdout.write(text)
') || die "could not rewrite the policy"
  put_policy < <(printf '%s\n' "$new") || die "the policy was not accepted, and was left as it was: $OUT"
  "$SK" admin reload || die "the signer did not reload the policy"
  ok "notifications: $(printf '%s' "$NOTIFY_LINE" | sed -n 's/.*\["\([a-z]*\)"\].*/\1/p' | grep . || echo none)"
  if [ -z "$NOTIFY_LINE" ] && [ -n "$(ntfy_topic)" ]; then
    say "The ntfy topic is kept: sudo $SELF notify ntfy  turns it on again, with nothing new in the ntfy app."
  fi
  [ -z "$NOTIFY_LINE" ] || notify_check
}

# pause TEXT: waits for Enter at the terminal
pause() { local _; read -r -p "  ${C_B}?${C_0} $1 " _ </dev/tty; }

# notify_check: sends a test notification and asks whether it arrived, until it does or the
# person moves on. A request nobody hears of waits until it times out.
notify_check() {
  local got
  while :; do
    say "Sending a test notification..."
    "$SK" admin notify-test >/dev/null 2>&1 || say "it did not go out: is this Mac online?"
    got=; ask got "Did it arrive on your phone? (y = yes, n = send again, s = skip)" "y"
    case "$got" in
      y|Y|yes) ok "notifications work"; return 0 ;;
      s|S|skip) warn "skipped. Test: sudo secondkey admin notify-test    Set up again: sudo $SELF notify"; return 0 ;;
    esac
    warn "Check on the phone. For ntfy: the topic name in the ntfy app matches the one above exactly;"
    say "Settings > Notifications > ntfy > Allow Notifications is on; no Focus mode hides it."
  done
}

NAME_RE='^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'
H_NAMES=() H_ADDRS=() H_PORTS=()

# policy_has_key NAME: whether the policy already declares a key of that name
policy_has_key() {
  awk -v k="$1" '/^\[/{s=($0=="[[key]]")} s&&/^name *=/{v=$0; sub(/^name *= *"/,"",v); sub(/".*$/,"",v); if(v==k) f=1} END{exit !f}' "$POLICY" 2>/dev/null
}
# host_field NAME FIELD: a field of the [[host]] of that name in the policy; empty if there is none
host_field() {
  awk -v n="$1" -v f="$2" '
    /^\[/ {inh=($0=="[[host]]"); cur=""}
    inh && /^name *=/ {v=$0; sub(/^name *= *"/,"",v); sub(/".*$/,"",v); cur=v}
    inh && cur==n && $0 ~ "^" f " *=" {v=$0; sub(/^[a-z_]+ *= */,"",v); gsub(/"/,"",v); print v; exit}' "$POLICY" 2>/dev/null
}

# ask_key: asks for the name of a new key and sets KEY
ask_key() {
  say "Name the key. You ask for it by this name (secondkey unlock NAME), and the approval page"
  say "shows it. For example: home, work, prod. Letters, digits, dot, dash and underscore."
  while :; do
    ask KEY "Key name" ""
    if ! printf '%s' "$KEY" | grep -Eq "$NAME_RE"; then [ -n "$PRESET_KEY" ] && die "bad key name: $KEY"; say "that name will not do; try another"; KEY=; continue; fi
    if policy_has_key "$KEY"; then [ -n "$PRESET_KEY" ] && die "there is already a key called $KEY"; say "there is already a key called $KEY; pick another name"; KEY=; continue; fi
    break
  done
}

# ask_servers [optional]: asks which servers the key KEY is for and as which users. Sets HOSTS,
# USERS and H_NAMES/H_ADDRS/H_PORTS. `secondkey admin key add` checks them again and writes them.
ask_servers() {
  local h n rest addr port old
  say "Which servers is the key for? Write each as name=address or name=address:port, with"
  say "spaces between, for example:  web1=203.0.113.10 nas=192.168.1.20:2222"
  say "The name is yours to choose. The approval page shows it, and  ssh NAME  goes through the key."
  say "A server SecondKey knows already can be given by its name alone."
  [ "${1:-}" = optional ] && say "Enter skips this, and the set-up finishes without a key (add one later: sudo $SELF add-key)."
  while :; do
    ask HOSTS "Servers" ""
    [ -n "$HOSTS" ] || [ "${1:-}" = optional ] || { say "a key needs at least one server"; continue; }
    break
  done
  [ -n "$HOSTS" ] || return 0
  ask USERS "Log in to those servers as which users (comma separated)" "root"
  USERS=$(printf '%s' "$USERS" | tr -d ' ')
  H_NAMES=() H_ADDRS=() H_PORTS=()
  for h in $(printf '%s' "$HOSTS" | tr ',' ' '); do
    n=${h%%=*}; rest=; [ "$n" != "$h" ] && rest=${h#*=}
    printf '%s' "$n" | grep -Eq "$NAME_RE" || die "bad server name: $n"
    old=$(host_field "$n" address)
    if [ -n "$old" ]; then
      addr=$old port=$(host_field "$n" port); port=${port:-22}
      [ -n "$rest" ] || say "$n is already known ($addr); the key is added to it"
    else
      [ -n "$rest" ] || die "write each new server as name=address or name=address:port (got: $h)"
      addr=$rest port=22
      case "$rest" in *:*) addr=${rest%:*}; port=${rest##*:} ;; esac
    fi
    H_NAMES+=("$n"); H_ADDRS+=("$addr"); H_PORTS+=("$port")
  done
  rename_clashes
}

# rename_clashes: a server named like an entry in your ~/.ssh/config would mix with it: SecondKey's
# entry comes first and wins for most settings, but ssh adds up IdentityFile lines, so a locked
# key falls through to that entry's keys. Offers to rename yours to NAME-old, which keeps working.
rename_clashes() {
  local home cfg n new RN
  home=$(user_home); cfg=$home/.ssh/config
  [ -n "$home" ] && as_user /bin/test -f "$cfg" || return 0
  for n in "${H_NAMES[@]}"; do
    as_user /usr/bin/awk -v n="$n" 'tolower($1)=="host"{for(i=2;i<=NF;i++) if($i==n) f=1} END{exit !f}' "$cfg" 2>/dev/null || continue
    new=$n-old
    warn "Your ~/.ssh/config has an entry called $n already. With SecondKey's $n first, the two would"
    say "  mix: with the key locked, ssh would go on to that entry's keys and a password prompt."
    if [ -L "$cfg" ]; then say "  ~/.ssh/config is a link, so rename that entry yourself, for example to $new."; continue; fi
    RN=; ask RN "Rename your entry to $new? It keeps working under that name (y/n)" "y"
    case "$RN" in y|Y|yes) ;; *) warn "left as it is; pick another server name to keep them apart"; continue ;; esac
    if as_user /bin/cp -p "$cfg" "$cfg.before-rename" &&
       as_user /usr/bin/awk -v n="$n" -v r="$new" 'tolower($1)=="host"{for(i=2;i<=NF;i++) if($i==n) $i=r} {print}' "$cfg.before-rename" |
       as_user /usr/bin/tee "$cfg.new" >/dev/null && as_user /bin/chmod 600 "$cfg.new" && as_user /bin/mv "$cfg.new" "$cfg"; then
      ok "renamed to $new: ssh $new works as before (old file: ~/.ssh/config.before-rename)"
    else
      warn "could not rename it; rename the entry $n yourself, for example to $new"
    fi
  done
}

# mac_name: this Mac's network name, lower case, for the policy and the approval pages
mac_name() {
  local n
  n=$(scutil --get LocalHostName 2>/dev/null)
  [ -n "$n" ] || n=$(scutil --get ComputerName 2>/dev/null)
  n=$(printf '%s' "$n" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9.-' '-' | sed -e 's/--*/-/g' -e 's/^-//' -e 's/-$//' | cut -c1-63)
  printf '%s' "${n:-mac}"
}

# declare_key: puts the key KEY with its servers into the policy and reloads the signer.
declare_key() {
  "$SK" admin key add "$KEY" --servers "$HOSTS" --users "$USERS" | sed 's/^/  /' || die "the key was not added"
}

# key_finish KEY: has the local agent make the key, waits for the approver to confirm it, and
# puts it on the servers just asked for.
key_finish() {
  local KEY=$1 LIST CODE OUT
  LIST=$(as_user "$SK" key list 2>&1)
  printf '%s' "$LIST" | grep -q "^key $KEY " || { echo "$LIST"; die "the local agent does not see the key at the broker"; }
  if printf '%s' "$LIST" | grep -q "^key $KEY .*not created yet"; then
    OUT=$(as_user "$SK" key create "$KEY" 2>&1 >/dev/null) ||
      { printf '%s' "$OUT" | grep -q 'already exists' && as_user "$SK" key rotate "$KEY" >/dev/null 2>&1; } || { echo "$OUT"; die "the key could not be created"; }
    ok "the local agent made the key in this Mac's Secure Enclave; it cannot be copied off this Mac"
  fi
  LIST=$(as_user "$SK" key list 2>&1)
  if printf '%s' "$LIST" | grep -q "^key $KEY .*waiting for an approver"; then
    CODE=$(printf '%s' "$LIST" | sed -n "s/^key $KEY .* code \([0-9a-f-]*\) .*/\1/p" | head -1)
    say "A new key can do nothing until you confirm it."
    if site_local; then
      here
      say "Open the link below in Safari and sign in with your passkey. Check that the key shows"
      say "this same short code, and click Confirm:"
      echo; say "    ${C_B}$CODE${C_0}"; echo
      say "$PUBLIC/"
    else
      phone
      say "Scan the QR code with the Camera app. Check that the key shows this same short code,"
      say "and tap Confirm:"
      echo; say "    ${C_B}$CODE${C_0}"; echo
      "$SK" qr "$PUBLIC/"
      say "$PUBLIC/"
      say "Or open that link in Safari on this Mac, sign in with your passkey, and confirm there."
    fi
    printf '\n  waiting for you to confirm with your passkey (Ctrl-C to do it later)...'
    for _ in $(seq 300); do as_user "$SK" key list 2>/dev/null | grep -q "^key $KEY  locked" && break; sleep 2; done
    echo
    as_user "$SK" key list 2>/dev/null | grep -q "^key $KEY  locked" && ok "confirmed" || warn "not confirmed yet; it stays waiting on the first page"
  fi
  install_key "$KEY"
  if [ ${#H_NAMES[@]} -gt 0 ]; then
    say "Checking that the servers accept the key (no unlock needed):"
    as_user "$SK" key check "$KEY" 2>&1 | sed 's/^/    /'
  fi
  ssh_config_include
}

# ssh_config_include: makes plain  ssh NAME  go through the key, with one Include line at the top
# of your ~/.ssh/config, and points out entries there that reach the same servers another way.
ssh_config_include() {
  local home cfg i a matches
  home=$(dscl . -read "/Users/$WHO" NFSHomeDirectory 2>/dev/null | awk '{print $2}')
  [ -n "$home" ] || return 0
  cfg="$home/.ssh/config"
  if as_user grep -qs '^Include ~/.secondkey/ssh_config' "$cfg"; then
    ok "~/.ssh/config already sends these servers through SecondKey"
  else
    ask SSHCFG "Make plain  ssh NAME  use the key? This adds one line at the top of ~/.ssh/config (y/n)" "y"
    if [ -L "$cfg" ] && { [ "$SSHCFG" = y ] || [ "$SSHCFG" = yes ]; }; then
      # Writing through a link (a dotfiles manager's) would replace it with a file.
      warn "~/.ssh/config is a link, so it was left as it is. Add this line at its top yourself:"
      say "  Include ~/.secondkey/ssh_config"
    elif [ "$SSHCFG" = y ] || [ "$SSHCFG" = yes ]; then
      as_user /bin/sh -c 'mkdir -p ~/.ssh && chmod 700 ~/.ssh; f=~/.ssh/config
        [ -f "$f" ] && cp -p "$f" "$f.before-secondkey"
        { printf "# SecondKey: servers reached with a key in this Mac'"'"'s chip. First, so its settings win.\nInclude ~/.secondkey/ssh_config\n\n"
          [ -f "$f" ] && cat "$f"; } > "$f.new" && chmod 600 "$f.new" && mv "$f.new" "$f"' &&
        ok "added; the old file is kept as ~/.ssh/config.before-secondkey"
    else
      say "left as it is; use  ssh -F ~/.secondkey/ssh_config NAME"
    fi
  fi
  i=0
  while [ $i -lt ${#H_ADDRS[@]} ]; do
    a=${H_ADDRS[$i]}
    matches=$(as_user awk -v a="$a" 'tolower($1)=="host"{h=$2} tolower($1)=="hostname" && $2==a {print h}' "$cfg" 2>/dev/null | sort -u | tr '\n' ' ')
    if [ -n "$matches" ]; then
      warn "~/.ssh/config also reaches $a as: $matches"
      say "  Those entries use your other keys and bypass SecondKey. Once  secondkey key check $KEY"
      say "  says the server accepts the key, delete them and use  ssh ${H_NAMES[$i]}."
    fi
    i=$((i+1))
  done
}

# install_key KEY: puts the key's line in authorized_keys on the servers in H_NAMES, over ssh as
# you, or prints the command when that cannot be done from here.
install_key() {
  local KEY=$1 login remote i n addr port cmd err alias done_n=0
  sub "Put the key \"$KEY\" on its servers"
  say "This adds one line to ~/.ssh/authorized_keys of each login user. Nothing else changes."
  if [ ${#H_NAMES[@]} -eq 0 ]; then
    say "Run this in your own terminal, without sudo:  secondkey key install $KEY"
    return 0
  fi
  # root can write every user's authorized_keys; one other user can write its own; several need sudo
  case ",$USERS," in
    *,root,*) login=root remote=sh ;;
    *) case "$USERS" in *,*) login=${USERS%%,*} remote="sudo -n sh" ;; *) login=$USERS remote=sh ;; esac ;;
  esac
  ask GO "Do it now, over ssh as $WHO with your usual key? (y/n)" "y"
  err=$(mktemp)
  i=0
  while [ $i -lt ${#H_NAMES[@]} ]; do
    n=${H_NAMES[$i]} addr=${H_ADDRS[$i]} port=${H_PORTS[$i]}; i=$((i+1))
    # Your ~/.ssh/config may reach the server under another name (a jump host, 1Password): then
    # the command goes through that name.
    alias=$(as_user awk -v a="$addr" 'tolower($1)=="host"{h=$2} tolower($1)=="hostname" && $2==a {print h; exit}' "$(dscl . -read "/Users/$WHO" NFSHomeDirectory 2>/dev/null | awk '{print $2}')/.ssh/config" 2>/dev/null)
    cmd="secondkey key install $KEY $n${alias:+ --via $alias}"
    if [ "$GO" = y ] || [ "$GO" = Y ] || [ "$GO" = yes ]; then
      if "$SK" admin host-setup --key "$KEY" "$n" 2>"$err" |
         as_user env ${SSH_AUTH_SOCK:+SSH_AUTH_SOCK="$SSH_AUTH_SOCK"} ssh -o BatchMode=yes -o ConnectTimeout=10 \
           -o StrictHostKeyChecking=accept-new -p "$port" "$login@$addr" "$remote" >/dev/null 2>>"$err"; then
        ok "$n: done"; done_n=$((done_n+1)); continue
      fi
      warn "$n: could not do it from here ($(tail -1 "$err" | tr -d '\r'))"
    fi
    warn "$n: run this in your own terminal, without sudo. It uses your usual ssh, so 1Password"
    say "  and the names in ~/.ssh/config work; it checks the server afterwards:"
    say "    ${C_B}$cmd${C_0}"
  done
  rm -f "$err"
  [ $done_n -eq ${#H_NAMES[@]} ] && ok "the key is on all its servers; the Servers page shows the same"
  return 0
}

# agent_name_for_marks: this Mac's agent name, as its keys' lines on the servers end with it.
agent_name_for_marks() {
  awk '/^\[/{a=($0=="[[agent]]")} a&&/^name *=/{n=$0; sub(/^name *= *"/,"",n); sub(/".*$/,"",n); print n; exit}' "$POLICY" 2>/dev/null || printf 'AGENT'
}

# remove_key: takes a key away everywhere: its line on the servers, the key in the chip, and its
# place in the policy.
remove_key() {
  local GO2 info users
  [ -n "$WHO" ] && [ "$WHO" != root ] || die "run this with sudo from your own account, not as root itself"
  [ -S "$SRUN/signer.sock" ] || die "the signer is not running; see: sudo $SELF status"
  bold "Remove a key"
  if [ -z "$KEY" ]; then
    "$SK" admin key list | sed 's/^/  /'
    ask KEY "Which key" ""
  fi
  policy_has_key "$KEY" || die "there is no key called $KEY"
  info=$("$SK" admin key list --json | /usr/bin/python3 -I -c '
import json, sys
k = [k for k in json.load(sys.stdin) if k["name"] == sys.argv[1]][0]
print(",".join(k["users"]))
for h in k["hosts"]:
    print(h["name"], h["address"], h["port"])' "$KEY") || die "could not read the key's servers"
  users=$(printf '%s\n' "$info" | head -1)
  say "The key $KEY stops working, and its line is taken off: $(printf '%s\n' "$info" | sed 1d | awk '{printf "%s%s", (NR>1?", ":""), $1}')"
  ask GO2 "Remove it? (y/n)" "n"
  [ "$GO2" = y ] || [ "$GO2" = yes ] || { say "nothing changed"; return 0; }

  # `secondkey key delete`, as you: takes this Mac's line off the servers with your own ssh. It
  # refuses when your own ssh cannot log in to a server, since SecondKey may be your only way in;
  # only then is --force offered. --prepare leaves its last step, the deleting, to this script,
  # which is root already: the local agent does that for nobody else. The policy entry goes only
  # once the key is gone, or when the local agent confirms it was never made.
  local out list
  list=$(as_user "$SK" key list 2>&1) || die "the local agent did not answer, so the key stays in the policy: $list"
  if printf '%s\n' "$list" | grep -q "^key $KEY  declared in the policy, not created yet"; then
    say "the key was never made on this Mac, so no server has its line"
  elif out=$(as_user env ${SSH_AUTH_SOCK:+SSH_AUTH_SOCK="$SSH_AUTH_SOCK"} "$SK" key delete "$KEY" --prepare 2>&1); then
    printf '%s\n' "$out" | sed 's/^/  /'
  else
    printf '%s\n' "$out" | sed 's/^/  /'
    printf '%s' "$out" | grep -q -- '--force' || die "the key was not deleted, so it stays in the policy"
    warn "Deleting it anyway may lock you out of those servers."
    ask GO2 "Delete it anyway? (y/n)" "n"
    [ "$GO2" = y ] || [ "$GO2" = yes ] || { say "nothing changed"; return 0; }
    as_user env ${SSH_AUTH_SOCK:+SSH_AUTH_SOCK="$SSH_AUTH_SOCK"} "$SK" key delete "$KEY" --prepare --force 2>&1 | sed 's/^/  /'
    [ "${PIPESTATUS[0]}" = 0 ] || die "the key was not deleted, so it stays in the policy"
  fi
  if ! printf '%s\n' "$list" | grep -q "^key $KEY  declared in the policy, not created yet"; then
    "$SK" agent-admin delete "$KEY" 2>&1 | sed 's/^/  /'
    [ "${PIPESTATUS[0]}" = 0 ] || die "the key was not deleted, so it stays in the policy. If its line is off the servers already, secondkey key install $KEY puts it back"
  fi
  "$SK" admin key remove "$KEY" | sed 's/^/  /' || die "the key is gone from the chip, but not from the policy; run: sudo secondkey admin key remove $KEY"
}

# add_key: a further key, with its servers, from the first question to the servers.
add_key() {
  [ -n "$WHO" ] && [ "$WHO" != root ] || die "run this with sudo from your own account, not as root itself"
  [ -f "$POLICY" ] || die "no policy at $POLICY: run the guided set-up first"
  [ -S "$SRUN/signer.sock" ] || die "the signer is not running; see: sudo $SELF status"
  PUBLIC=$(public_url)
  bold "Add a key"
  ask_key
  ask_servers
  declare_key
  key_finish "$KEY"
  bold "Done"
  local via="ssh -F ~/.secondkey/ssh_config"
  grep -qs '^Include ~/.secondkey/ssh_config' "$(user_home)/.ssh/config" && via="ssh"
  say "Connect:  secondkey ssh ${H_NAMES[0]}     asks for an unlock for that server if needed; you approve"
  say "Or:       secondkey unlock $KEY --for 1h --reason \"what for\", then  $via ${H_NAMES[0]}"
}

# ---------------------------------------------------------------- purge
# purge runs as root and deletes, so it touches only what the set-up made, checked one by one:
# fixed paths, never a variable that could be empty or point elsewhere; the hidden accounts only
# if they still look as the set-up made them; your own files only as you, never as root.

# user_home: your home directory, from the directory service, not from the environment
user_home() { dscl . -read "/Users/$WHO" NFSHomeDirectory 2>/dev/null | awk '{print $2}'; }

# ours ACCOUNT: whether the hidden account is one the set-up made: a hidden id from 450 to 499,
# no shell, and a real name that starts with SecondKey
ours() {
  local id shell real
  id=$(dscl . -read "/Users/$1" UniqueID 2>/dev/null | awk '{print $2}')
  shell=$(dscl . -read "/Users/$1" UserShell 2>/dev/null | awk '{print $2}')
  real=$(dscl . -read "/Users/$1" RealName 2>/dev/null | sed -e 's/^RealName: *//' -e 's/^ *//' | grep -v '^$' | head -1)
  [ -n "$id" ] && [ "$id" -ge 450 ] && [ "$id" -le 499 ] && [ "$shell" = /usr/bin/false ] && [ "${real#SecondKey}" != "$real" ]
}

purge_confirm() {
  bold "Remove SecondKey from this Mac"
  say "This deletes, for good:"
  say "  - the SSH keys in this Mac's chip. They cannot be made again: servers that accept only"
  say "    them are no longer reachable through SecondKey"
  say "  - the services, the programs in /Library/SecondKey, the SecondKey app, the policy, the passkeys' records"
  say "    and the audit log (/var/db/secondkey, /var/db/secondkey-signer, /var/log/secondkey-*)"
  say "  - the hidden accounts _secondkey, _secondkey_signer and _secondkey_web"
  if [ -n "$WHO" ] && [ "$WHO" != root ]; then
    say "  - as $WHO: ~/.secondkey, the approval site's address on your tailnet if it has one, the SecondKey"
    say "    lines at the top of ~/.ssh/config (the file is backed up first), and the secondkey"
    say "    MCP server in Claude Code and Codex"
  fi
  say "Nothing else is touched: not your other SSH keys, not the rest of ~/.ssh/config, not"
  say "the servers, not your phone."
  [ -r /dev/tty ] || die "purge asks for confirmation at a terminal; run it in one"
  local yes; read -r -p "  Type purge to go on, anything else stops: " yes </dev/tty
  [ "$yes" = purge ] || { say "stopped; nothing was removed"; exit 1; }
}

purge_all() {
  local PUB SERVERS PORT TS home u p cfg found= kept=
  # What is needed after the files are gone: the address the pages had, and the servers.
  PUB=$(public_url)
  SERVERS=$(awk '/^\[/{h=($0=="[[host]]")} h&&/^name *=/{n=$0; sub(/^name *= *"/,"",n); sub(/".*$/,"",n)} h&&/^address *=/{a=$0; sub(/^address *= *"/,"",a); sub(/".*$/,"",a); printf "%s%s (%s)", (c++?", ":""), n, a}' "$POLICY" 2>/dev/null)
  MARK_AGENT=$(agent_name_for_marks)
  for p in /Library/LaunchDaemons/dev.secondkey.*.plist; do [ -f "$p" ] && { launchctl bootout system "$p" 2>/dev/null; rm -f "$p"; }; done
  pkill -x SecondKey 2>/dev/null || true
  rm -rf /Library/SecondKey /var/db/secondkey /var/db/secondkey-signer /Applications/SecondKey.app
  rm -f /var/log/secondkey-signer.log /var/log/secondkey-web.log /var/log/secondkey-agent.log
  ok "services, programs, keys, policy, passkey records and audit log removed"
  for u in _secondkey _secondkey_signer _secondkey_web; do
    dscl . -read "/Users/$u" >/dev/null 2>&1 || continue
    if ours "$u"; then
      dscl . -delete "/Users/$u" 2>/dev/null
      dscl . -read "/Groups/$u" >/dev/null 2>&1 && dscl . -delete "/Groups/$u" 2>/dev/null
    else
      warn "left the account $u: it does not look like the one the set-up made"; kept=1
    fi
  done
  [ -n "$kept" ] || ok "hidden accounts removed"
  pkgutil --forget dev.secondkey.pkg >/dev/null 2>&1

  if [ -z "$WHO" ] || [ "$WHO" = root ]; then
    warn "run as root, not with sudo from your account: your own files were left as they are"
  else
    home=$(user_home)
    # ~/.secondkey, as you: a link there is removed, not followed.
    if [ -n "$home" ] && [ -e "$home/.secondkey" ]; then
      as_user /bin/rm -rf -- "$home/.secondkey" && ok "~/.secondkey removed"
    fi
    # The approval site's address on the tailnet, only if it still points at SecondKey's port.
    TS=$(tailscale_bin)
    case "$PUB" in https://*:[0-9]*)
      PORT=${PUB##*:}
      if [ -n "$TS" ] && as_user "$TS" serve status 2>/dev/null | grep -q "127.0.0.1:$PORT"; then
        as_user "$TS" serve --https="$PORT" off >/dev/null 2>&1 && ok "the approval site is off the tailnet"
      fi ;;
    esac
    # The SecondKey lines at the top of ~/.ssh/config, as you, after a backup. A link (a dotfiles
    # manager's) is left alone: writing through it would replace it with a file.
    cfg=$home/.ssh/config
    if [ -n "$home" ] && as_user /usr/bin/grep -q '^Include ~/.secondkey/ssh_config' "$cfg" 2>/dev/null; then
      if [ -L "$cfg" ]; then
        warn "~/.ssh/config is a link; remove its line  Include ~/.secondkey/ssh_config  yourself"
      elif as_user /bin/cp -p "$cfg" "$cfg.before-purge" &&
           as_user /usr/bin/awk '/^# SecondKey: servers reached with a key/{c=1; next} /^Include ~\/.secondkey\/ssh_config$/{c=1; next} c&&/^$/{c=0; next} {c=0; print}' "$cfg.before-purge" |
           as_user /usr/bin/tee "$cfg.new" >/dev/null && as_user /bin/chmod 600 "$cfg.new" && as_user /bin/mv "$cfg.new" "$cfg"; then
        ok "SecondKey's lines removed from ~/.ssh/config (as it was: ~/.ssh/config.before-purge)"
      else
        warn "could not edit ~/.ssh/config; remove its line  Include ~/.secondkey/ssh_config  yourself"
      fi
    fi
    # The MCP server, by the programs' usual places, as you, with no shell start-up files run.
    found=
    for p in "$home/.local/bin/claude" "$home/.claude/local/claude" /opt/homebrew/bin/claude /usr/local/bin/claude; do
      [ -x "$p" ] || continue
      as_user "$p" mcp remove --scope user secondkey </dev/null >/dev/null 2>&1 && found="$found Claude Code"
      break
    done
    for p in /opt/homebrew/bin/codex /usr/local/bin/codex "$home/.local/bin/codex"; do
      [ -x "$p" ] || continue
      as_user "$p" mcp remove secondkey </dev/null >/dev/null 2>&1 && found="$found Codex"
      break
    done
    [ -n "$found" ] && ok "MCP server removed from:$found"
  fi

  bold "Done. Left for you"
  say "For a clean start:"
  say "  - the passkey: in Passwords, on the iPhone or on this Mac, wherever you made it, search"
  say "    for ${PUB:-the name of this Mac} and delete it"
  say "  - an ntfy topic, if you used one: in the ntfy app, swipe left on it"
  say "  - the SecondKey iPhone app, if you paired it: unpair this Mac in its Settings"
  [ -z "$found" ] && [ -n "$WHO" ] && say "If an AI agent still lists SecondKey tools:  claude mcp remove --scope user secondkey  (or codex mcp remove secondkey)"
  if [ -n "$SERVERS" ]; then
    say "On the servers $SERVERS, the key's line in ~/.ssh/authorized_keys"
    say "  is harmless now (its key is gone). It ends in  secondkey-key-NAME@${MARK_AGENT:-AGENT}.XXXXXX ;"
    say "  remove only those lines: other people's SecondKey keys on the same server end differently."
  fi
}

# Answers can be given as flags, so that a person (or an AI agent preparing the command for one)
# can run the set-up or add-key without typing them. Anything not given is asked.
CMD=setup
KEY= HOSTS= USERS= APPROVER= NOTIFY_ARG= GO= SSHCFG= PRESET_KEY= LOCAL_ONLY= MAC_NAME=
while [ $# -gt 0 ]; do
  case "$1" in
    --key) KEY=${2:-}; PRESET_KEY=1; shift 2 ;;
    --servers) HOSTS=${2:-}; shift 2 ;;
    --users) USERS=${2:-}; shift 2 ;;
    --approver) APPROVER=${2:-}; shift 2 ;;
    --notify) NOTIFY_ARG=${2:-}; shift 2 ;;
    --install) GO=y; shift ;;
    --no-install) GO=n; shift ;;
    --ssh-config) SSHCFG=y; shift ;;
    --no-ssh-config) SSHCFG=n; shift ;;
    --local-only) LOCAL_ONLY=y; shift ;;
    --name) MAC_NAME=${2:-}; shift 2 ;;
    -h|--help) CMD=help; shift ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) if [ "$CMD" = setup ]; then CMD=$1; elif [ -z "${ARG2:-}" ]; then ARG2=$1; else ARG3=$1; fi; shift ;;
  esac
done
ARG2=${ARG2:-} ARG3=${ARG3:-}

case "$CMD" in
add-phone|add-passkey) add_phone "$ARG2"; exit 0 ;;
notify) notify_switch "${ARG2:-$NOTIFY_ARG}"; exit 0 ;;
add-key) add_key; exit 0 ;;
remove-key) [ -n "$ARG2" ] && KEY=$ARG2; remove_key; exit 0 ;;
service)
  # Start, stop or restart the services. Stopping the agent locks every key: it forgets the
  # passwords. Stopping the signer or the front end stops approvals. A stopped service starts
  # again at the next start, or when the Mac starts.
  act=$ARG2 which=${ARG3:-all}
  case "$act" in start|stop|restart) ;; *) die "usage: sudo $SELF service start|stop|restart [signer|web|agent|all]" ;; esac
  case "$which" in
    all) list="signer web agent" ;;
    signer|web|agent) list=$which ;;
    *) die "there is no service called $which; the services are signer, web and agent" ;;
  esac
  # Stop the agent first and the signer last; start and restart the other way round, one at a
  # time: a signer that exits removes its socket, even one a newer signer has taken over.
  [ "$act" = stop ] && list=$(printf '%s\n' $list | tail -r | tr '\n' ' ')
  for s in $list; do
    p=$(plist_of "$s")
    [ -f "$p" ] || { say "$s: not installed on this Mac"; continue; }
    case "$act" in
      stop) stop_service "$s"; ok "$s: stopped" ;;
      start)
        launchctl print "system/dev.secondkey.$s" >/dev/null 2>&1 || launchctl bootstrap system "$p" || die "launchd refused to start $s"
        ok "$s: running" ;;
      restart)
        launchctl kickstart -k "system/dev.secondkey.$s" 2>/dev/null || launchctl bootstrap system "$p" || die "launchd refused to start $s"
        ok "$s: restarted"; sleep 1 ;;
    esac
  done
  exit 0 ;;
status)
  for s in signer web agent; do
    if launchctl print "system/dev.secondkey.$s" >/dev/null 2>&1; then say "$s: running"; else say "$s: not running"; fi
  done
  say "pages: $(public_url)"
  "$SK" admin approver list 2>/dev/null | sed 's/^/  approver /'
  "$SK" admin key list 2>/dev/null | sed 's/^/  key /'
  "$SK" trust list 2>/dev/null | sed 's/^/  /'
  exit 0 ;;
remove|purge)
  [ "$CMD" = remove ] || purge_confirm
  for s in agent web signer; do stop_service "$s"; rm -f "$(plist_of "$s")"; done
  # /usr/local/bin/secondkey only if it is our link, not a program of the same name.
  [ "$(readlink /usr/local/bin/secondkey 2>/dev/null)" = "$SK" ] && rm -f /usr/local/bin/secondkey
  rm -f "$BIN/secondkey" "$BIN/secondkey-enclave" "$RUN/agent.sock"
  if [ "$CMD" = remove ]; then
    ok "The services are stopped and the programs removed. The accounts, the policy, the passkeys"
    say "  and the keys were kept; run the set-up again to bring it back."
    exit 0
  fi
  purge_all
  exit 0 ;;
setup) ;;
*) sed -n '2,/^set -uo/p' "$SELF" | sed '$d' | sed 's/^# \{0,1\}//'; exit 2 ;;
esac

# ---------------------------------------------------------------- the guided set-up
[ -n "$WHO" ] && [ "$WHO" != root ] || die "run this with sudo from your own account, not as root itself"
[ -x "$SRC/secondkey" ] && [ -x "$SRC/secondkey-enclave" ] || die "the programs are missing: install the package, or build bin/secondkey and bin/secondkey-enclave (see the top of this script)"
printf '{"op":"available"}' | "$SRC/secondkey-enclave" >/dev/null 2>&1 || die "this Mac has no Secure Enclave, or the helper does not run"

printf '\n%s%sSecondKey set-up%s\n' "$C_B" "$C_C" "$C_0"
say "SSH keys in this Mac's chip that work only after you approve."
echo
say "This installs SecondKey's services under three hidden accounts, makes your passkey with"
say "you, and makes a first key. Your account ($WHO) is the one whose programs may use it."
say "To approve on your iPhone, have it at hand with Tailscale on, as on this Mac. Without"
say "Tailscale you approve on this Mac, with Touch ID, and need no phone. It takes about five"
say "minutes, and is safe to run again: it keeps what is done."

# ---- where the approval site is, which decides where you approve
step "Where you approve"
# ts_state: sets NAME to this Mac's tailnet name when Tailscale is connected and can give the
# approval site an HTTPS certificate; otherwise sets TS_WHY to missing, off or nohttps.
ts_state() {
  local out
  NAME= TS_WHY=
  TS=$(tailscale_bin)
  [ -n "$TS" ] || { TS_WHY=missing; return 0; }
  out=$(as_user "$TS" status --json 2>/dev/null | /usr/bin/python3 -I -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    print("off"); sys.exit()
name = (d.get("Self") or {}).get("DNSName", "").rstrip(".")
if d.get("BackendState") != "Running" or not name:
    print("off")
elif not d.get("CertDomains"):
    print("nohttps")
else:
    print("ok " + name)' 2>/dev/null)
  case "$out" in "ok "*) NAME=${out#ok } ;; nohttps) TS_WHY=nohttps ;; *) TS_WHY=off ;; esac
  return 0
}
# want_tailnet: waits until Tailscale is ready (returns 0), or the person picks this Mac only
# (returns 1). --local-only picks this Mac only whatever Tailscale's state, and asks nothing.
want_tailnet() {
  local c
  while :; do
    ts_state
    [ "$LOCAL_ONLY" = y ] && return 1
    [ -n "$NAME" ] && return 0
    case "$TS_WHY" in
      missing) warn "Tailscale is not installed on this Mac. A passkey on your iPhone needs it: the phone"
               say "  reaches the approval site through it. For that, install it on this Mac and on the"
               say "  iPhone (https://tailscale.com/download), sign in to the same account on both, and"
               say "  turn it on. Or approve on this Mac only, with no phone." ;;
      off)     warn "Tailscale is installed but not connected. A passkey on your iPhone needs it: open it"
               say "  on this Mac, sign in and turn it on. The iPhone needs Tailscale too, signed in to"
               say "  the same account. Or approve on this Mac only, with no phone." ;;
      nohttps) warn "Tailscale is on, but your tailnet gives no HTTPS certificates, which a passkey on the"
               say "  iPhone needs. Turn them on: https://login.tailscale.com/admin/dns, HTTPS Certificates,"
               say "  Enable HTTPS. Or approve on this Mac only, with no phone." ;;
    esac
    c=; ask c "r = check again, l = this Mac only (approve here with Touch ID), q = quit" "r"
    case "$c" in
      l|L) return 1 ;;
      q|Q) say "stopped; nothing was changed"; exit 1 ;;
    esac
  done
}
# passkeys_enrolled: how many passkeys the signer has on record
passkeys_enrolled() {
  /usr/bin/python3 -I -c 'import json,sys; print(sum(len(v or []) for v in json.load(open(sys.argv[1])).get("approvers", {}).values()))' "$SIGNER_STATE/state.json" 2>/dev/null || echo 0
}
EXISTING_URL=$(public_url)
if [ -n "$EXISTING_URL" ]; then
  PUBLIC=$EXISTING_URL
  PORT=$(printf '%s' "$PUBLIC" | sed -n 's/.*:\([0-9][0-9]*\)$/\1/p')
  case "$PUBLIC" in
  http://localhost:*)
    ts_state
    if [ -n "$NAME" ] && [ "$LOCAL_ONLY" != y ] && [ "$(passkeys_enrolled)" = 0 ]; then
      # Nothing is tied to the address yet, since passkeys are made for one address: move it.
      ok "Tailscale is on now. This set-up has no passkey yet, so it can move to the tailnet."
      MOVE=; ask MOVE "Move the approval site to https://$NAME:$PORT, to approve on the iPhone? (y/n)" "y"
      if [ "$MOVE" = y ] || [ "$MOVE" = yes ]; then
        sudo -u "$SIGNER_U" sed -i '' "s|^public_url *=.*|public_url  = \"https://$NAME:$PORT\"|" "$POLICY" || die "could not change the address in $POLICY"
        PUBLIC="https://$NAME:$PORT"
        ok "the approval site will be at $PUBLIC. It goes live in step 4."
      fi
    elif [ -n "$NAME" ] && [ "$LOCAL_ONLY" != y ]; then
      warn "This set-up approves on this Mac only ($PUBLIC), and its passkeys are made for"
      say "  that address. For a passkey on the iPhone, start over: sudo $SELF purge, then run"
      say "  this again. The SecondKey iPhone app needs no start over: Approvers in the SecondKey app."
    else
      ok "kept the address from the existing set-up: $PUBLIC (this Mac only)"
    fi ;;
  *)
    ok "kept the address from the existing set-up: $PUBLIC"
    [ "$LOCAL_ONLY" != y ] || warn "--local-only is for a new set-up. This one keeps its address: its passkeys are made for it."
    ts_state
    [ -n "$NAME" ] || warn "Tailscale is not connected now: a phone cannot reach the approval site until it is." ;;
  esac
else
  if want_tailnet; then TAILNET=y; else TAILNET=n; fi
  PORT=8443
  # Another program on that port, or another Tailscale address on it: take the next one.
  if lsof -nP -iTCP:$PORT -sTCP:LISTEN >/dev/null 2>&1 || { [ -n "$TS" ] && as_user "$TS" serve status 2>/dev/null | grep -q ":$PORT "; }; then PORT=9443; fi
  if [ "$TAILNET" = y ]; then
    PUBLIC="https://$NAME:$PORT"
    ok "Tailscale is on. The approval site will be at $PUBLIC"
    say "  reachable from your tailnet only. It goes live in step 4, once the services start."
  else
    NAME=
    PUBLIC="http://localhost:$PORT"
    ok "This Mac only: the approval site will be at $PUBLIC, and you approve in Safari on this"
    say "  Mac, with Touch ID. A QR code below is for a phone, which cannot open this address: open"
    say "  the link under it on this Mac. The SecondKey iPhone app can be added later with no"
    say "  start over (Approvers in the SecondKey app). A passkey on the iPhone needs a start over"
    say "  with Tailscale on: sudo $SELF purge, then run this again."
  fi
fi
[ -n "${PORT:-}" ] || die "could not work out the port from $PUBLIC"

# ---- accounts, programs, directories
step "Programs and hidden accounts"
account "$AGENT_U" "SecondKey local agent" "$AGENT_HOME"
account "$SIGNER_U" "SecondKey signer" "$SIGNER_STATE"
account "$WEB_U" "SecondKey front end" /var/empty
# The signer hands its socket to the front end's group, which it can do only as a member.
dscl . -read "/Groups/$WEB_U" GroupMembership 2>/dev/null | grep -qw "$SIGNER_U" || dscl . -append "/Groups/$WEB_U" GroupMembership "$SIGNER_U"
# Set-up stops the services while it replaces the programs. If it stops early for any reason, they
# are started again on the way out, so a failed run never leaves SecondKey off.
restore_services() {
  local s p
  for s in signer web agent; do
    p=$(plist_of "$s")
    [ -f "$p" ] && ! launchctl print "system/dev.secondkey.$s" >/dev/null 2>&1 && launchctl bootstrap system "$p" 2>/dev/null
  done
  return 0
}
trap restore_services EXIT
for s in agent web signer; do stop_service "$s"; done
install -d -o root -g wheel -m 755 "$LIB" "$BIN"
mkdir -p /usr/local/bin   # left as it is if it exists: other software may own it
# From the installer package the programs are already in place.
[ "$SRC" = "$BIN" ] || install -o root -g wheel -m 755 "$SRC/secondkey" "$SRC/secondkey-enclave" "$BIN/"
ln -sf "$SK" /usr/local/bin/secondkey
install -d -o "$AGENT_U" -g "$AGENT_U" -m 755 "$RUN"
install -d -o "$SIGNER_U" -g "$WEB_U" -m 750 "$SRUN"
install -d -o "$SIGNER_U" -g "$SIGNER_U" -m 700 "$ETC" "$SIGNER_STATE"
install -d -o "$AGENT_U" -g "$AGENT_U" -m 700 "$AGENT_HOME"
ok "programs are in $BIN, owned by root; secondkey is on your path"
[ -f "$SIGNER_STATE/ca_key" ] || sudo -u "$SIGNER_U" env SECONDKEY_STATE="$SIGNER_STATE" "$SK" admin init >/dev/null || die "could not prepare the signer"

# ---- the local agent's identity
# The Mac's name on the approval pages and in the policy: its network name (System Settings >
# General > Sharing > Local hostname), which macOS gives out without asking, or --name. A Mac
# that has a name already keeps it: keys and records are filed under it.
LOCAL="http://127.0.0.1:$PORT"
if [ -f "$AGENT_HOME/enrol_key" ]; then
  AGENT_NAME=$(sed -n 's/^agent *= *"\(.*\)"/\1/p' "$AGENT_HOME/config.toml" 2>/dev/null | head -1)
  AGENT_NAME=${AGENT_NAME:-mac}
  [ -z "$MAC_NAME" ] || [ "$MAC_NAME" = "$AGENT_NAME" ] || warn "this Mac keeps the name $AGENT_NAME; another name needs a fresh start (sudo $SELF purge)"
  if ! grep -q "^broker *= *\"$LOCAL\"" "$AGENT_HOME/config.toml"; then
    # The agent was installed against another broker. Point it here, and forget that broker's key.
    sudo -u "$AGENT_U" sed -i '' -e "s|^broker *=.*|broker = \"$LOCAL\"|" -e '/^signer_box/d' "$AGENT_HOME/config.toml" || die "could not change the broker in $AGENT_HOME/config.toml"
    warn "the local agent was using another broker; it now uses this one"
  fi
else
  AGENT_NAME=${MAC_NAME:-$(mac_name)}
  # Settings that outlived the agent's files name the agent already: the keys are filed under it.
  OLD=$(awk '/^\[\[agent\]\]/{f=1;next} f&&/^name/{gsub(/[" ]/,"",$0);sub(/^name=/,"");print;exit}' "$POLICY" 2>/dev/null)
  [ -z "$OLD" ] || AGENT_NAME=$OLD
  printf '%s' "$AGENT_NAME" | grep -Eq "$NAME_RE" || die "bad name for this Mac: $AGENT_NAME (letters, digits, dot, dash and underscore)"
  ok "this Mac is called $AGENT_NAME on the approval pages (another name: --name NAME)"
  sudo -u "$AGENT_U" env SECONDKEY_HOME="$AGENT_HOME" "$SK" agent-init --broker "$LOCAL" --name "$AGENT_NAME" >/dev/null 2>&1 || die "could not create the agent's enrolment key"
  printf 'socket = "%s"\nallow_users = ["%s"]\n' "$RUN/agent.sock" "$WHO" | sudo -u "$AGENT_U" tee -a "$AGENT_HOME/config.toml" >/dev/null
fi
AGENT_PUB=$(sudo -u "$AGENT_U" ssh-keygen -y -f "$AGENT_HOME/enrol_key") || die "could not read the agent's public key"

# ---- the policy
step "Your key and servers"
if [ -f "$POLICY" ]; then
  ok "kept the existing settings ($POLICY)"
  # A key named on the command line that the policy lacks is added, as add-key would.
  if [ -n "$KEY" ] && ! policy_has_key "$KEY"; then
    printf '%s' "$KEY" | grep -Eq "$NAME_RE" || die "bad key name: $KEY"
    ask_servers
  fi
  # Keep this Mac's agent's public key in step with the key the local agent holds.
  WAS=$(read_policy) || die "could not read the policy"
  NEW=$(printf '%s\n' "$WAS" | /usr/bin/python3 -I -c '
import re, sys
pub, name = sys.argv[1], sys.argv[2]
sys.stdout.write(re.sub(r"(\[\[agent\]\]\nname\s*=\s*\"" + re.escape(name) + r"\"\npubkey\s*=\s*)\"[^\"]*\"", lambda m: m.group(1) + "\"" + pub + "\"", sys.stdin.read()))
' "$AGENT_PUB" "$AGENT_NAME") || die "could not update the agent's key in the policy"
  [ "$NEW" = "$WAS" ] || put_policy < <(printf '%s\n' "$NEW") || die "could not update the agent's key in the policy: $OUT"
else
  say "A few questions. Enter keeps the answer in brackets."
  echo
  # The approver is the person who approves, under your macOS name; each device of theirs becomes
  # a passkey under it. --approver NAME picks another name.
  APPROVER=${APPROVER:-$WHO}
  printf '%s' "$APPROVER" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' || die "the name may have letters, digits, dot, dash and underscore"
  ask_key
  ask_servers optional
  [ -n "$HOSTS" ] || KEY=
  # Notifications are set up in their own step, once the services run and a test can be sent.
  NOTIFY_LINE= NOTIFY_BLOCK=

  put_policy <<EOF || die "the policy was not accepted: $OUT"
# SecondKey policy for this Mac. After a change: sudo secondkey admin reload
# The format is described in docs/spec-v1.md (section 5) and docs/enclave-keys.md.

[broker]
public_url  = "$PUBLIC"
$NOTIFY_LINE

[audit]
local_only = true

$NOTIFY_BLOCK

[[approver]]
name = "$APPROVER"

# This computer's local agent. Its keys cannot leave this computer's chip, so the servers'
# lines for them accept the key from any address: only this computer can use it.
[[agent]]
name             = "$AGENT_NAME"
pubkey           = "$AGENT_PUB"
EOF
  ok "settings written to $POLICY"
fi
APPROVER=$(approver_name)
[ -n "$KEY" ] || KEY=$(awk '/^\[\[key\]\]/{f=1;next} f&&/^name/{gsub(/[" ]/,"",$0);sub(/^name=/,"");print;exit}' "$POLICY")

# ---- services
step "Start the services"
service signer "$SIGNER_U" "$SK" signer --frontend-group "$WEB_U"
for _ in $(seq 50); do [ -S "$SRUN/signer.sock" ] && break; sleep 0.1; done
[ -S "$SRUN/signer.sock" ] || { tail -5 /var/log/secondkey-signer.log; die "the signer did not start"; }
service web "$WEB_U" "$SK" serve --listen "127.0.0.1:$PORT" --socket "$SRUN/signer.sock"
for _ in $(seq 50); do curl -q -fs "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && break; sleep 0.1; done
curl -q -fs "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 || { tail -5 /var/log/secondkey-web.log; die "the front end did not start"; }
rm -f "$RUN/agent.sock"
service agent "$AGENT_U" "$SK" agent
for _ in $(seq 50); do [ -S "$RUN/agent.sock" ] && break; sleep 0.1; done
[ -S "$RUN/agent.sock" ] || { tail -5 /var/log/secondkey-agent.log; die "the local agent did not start"; }
ok "signer, front end and local agent are running, and start again after a restart"
trap - EXIT
if as_user ls "$AGENT_HOME" >/dev/null 2>&1 || as_user ls "$SIGNER_STATE" >/dev/null 2>&1 || as_user cat "$POLICY" >/dev/null 2>&1; then
  die "your account can read the services' files; something is wrong with the permissions"
fi
ok "checked: your account cannot read the agent's files, the signer's files or the settings"
as_user "$SK" agent-info >/dev/null 2>&1 || die "your account cannot talk to the local agent"
if [ -n "$NAME" ] && [ "${PUBLIC#https://}" != "$PUBLIC" ]; then
  if as_user "$TS" serve --bg --https="$PORT" "http://127.0.0.1:$PORT" >/dev/null 2>&1; then
    ok "the approval site is live on your tailnet: $PUBLIC"
  else
    warn "Tailscale did not publish the approval site. Run this in your own terminal, then go on:"
    say "    $TS serve --bg --https=$PORT http://127.0.0.1:$PORT"
    pause "Press Enter when it is done"
  fi
fi

# ---- notifications: set up here, once the services run and a test can be sent
step "Notifications"
if grep -q '^notify *=' "$POLICY" && { [ -z "$NOTIFY_ARG" ] || grep -q "^notify *= *\[\"$NOTIFY_ARG\"\]" "$POLICY"; }; then
  ok "set up already. Test: sudo secondkey admin notify-test    Change: sudo $SELF notify"
else
  notify_switch "$NOTIFY_ARG"
fi

# ---- the passkey
step "Your passkey"
if "$SK" admin approver list | grep -q "^$APPROVER  no passkey"; then
  add_phone "$APPROVER"
else
  ok "$APPROVER already has a passkey. Add another with: sudo $SELF add-passkey"
  accept_passkeys "$APPROVER"
fi

# ---- the first key
if [ -n "$KEY" ]; then
  step "The key \"$KEY\""
  [ ${#H_NAMES[@]} -eq 0 ] || policy_has_key "$KEY" || declare_key
  key_finish "$KEY"
else
  step "A key"
  warn "no key yet. Add one with: sudo $SELF add-key"
fi

# The summary: ssh NAME works as is when ~/.ssh/config includes SecondKey's file.
SSHCMD="ssh -F ~/.secondkey/ssh_config ${H_NAMES[0]:-SERVER}"
grep -qs '^Include ~/.secondkey/ssh_config' "$(user_home)/.ssh/config" && SSHCMD="ssh ${H_NAMES[0]:-SERVER}"
printf '\n%s%s✓ SecondKey is set up%s\n\n' "$C_B" "$C_G" "$C_0"
row() { printf '  %s%-14s%s %s\n' "$C_D" "$1" "$C_0" "$2"; }
row "Approval site" "$PUBLIC"
if [ -n "$KEY" ]; then
  row "Connect" "secondkey ssh ${H_NAMES[0]:-SERVER}   asks for an unlock for that server if needed; you approve"
  row "Unlock" "secondkey unlock $KEY --for 1h --reason \"what for\"   then you approve, and: $SSHCMD"
  row "Lock" "secondkey lock $KEY"
  row "Status" "secondkey status"
fi
row "AI agent" "claude mcp add --scope user secondkey -- secondkey mcp   (or: codex mcp add ...)"
row "Approve" "$(if site_local; then echo "at the approval site in Safari on this Mac, with your passkey"; else echo "at the approval site on your iPhone, or in Safari on this Mac, with your passkey"; fi)"
row "More" "sudo $SELF add-key | remove-key KEY | notify | add-passkey | purge"
row "Logs" "/var/log/secondkey-signer.log, -web.log, -agent.log"
