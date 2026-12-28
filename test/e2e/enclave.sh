#!/usr/bin/env bash
# End-to-end test of enclave keys on this Mac, with no containers: the real Secure Enclave, a broker
# (signer and front end) running locally, a throwaway sshd on 127.0.0.1 as the host, and a
# software passkey for the approvals.
#
# The local agent runs with its own home (agent-home: enrolment key, wrapped keys) and the
# commands and ssh run with another (home: only public keys and ssh_config), as they do when the
# agent is installed as a service under its own account. Here both are this user, so the test
# needs no root; that the two accounts cannot reach each other's files is the operating system's
# doing, checked once as root when the design was tested (docs/enclave-keys-prototype.md, S4).
#
# It touches nothing outside test/e2e/.tmp-enclave: its own homes, its own sshd with its own
# authorized_keys file, and one extra key blob wrapped by the chip (deleted with the directory).
# Usage: test/e2e/enclave.sh        (KEEP=1 leaves everything running afterwards)
#
# To look at the pages by hand or take screenshots: STOP_AT=servers UNLOCK_FOR=9m stops after the
# Servers checks with the key unlocked and everything left running. POLICY_EXTRA adds policy text.
# `bin/testkey --url URL --key .tmp-enclave/testkey.json cookie` prints a sign-in cookie for a
# test browser.
set -uo pipefail
cd "$(dirname "$0")"
[ "$(uname)" = Darwin ] || { echo "enclave keys need a Mac with a Secure Enclave"; exit 1; }

# SK_WORK: another work directory, for a checkout whose path is too long for a Unix socket
# (about 100 bytes on macOS), such as a git worktree.
W=${SK_WORK:-$PWD/.tmp-enclave}
PORT=${SK_PORT:-8446}
SSHD_PORT=${SK_SSHD_PORT:-2299}
URL=http://localhost:$PORT
BIN=$PWD/../../bin
SK=$BIN/secondkey
ME=$(id -un)
pass=0
fail=0

export SECONDKEY_POLICY=$W/policy.toml SECONDKEY_STATE=$W/state SECONDKEY_RUN=$W/run
export SECONDKEY_HOME=$W/home SECONDKEY_ENCLAVE_HELPER=$BIN/secondkey-enclave
export SECONDKEY_AGENT_SOCK=$W/run/agent.sock
# What stands in for AWS in the section on AWS keys (fake_sts.py). The local agent takes such an
# address only on this machine.
STS_PORT=${SK_STS_PORT:-8467}
export SECONDKEY_TEST_AWS_STS=http://127.0.0.1:$STS_PORT
# What stands in for Microsoft's sign-in in the section on Azure keys (fake_entra.py), taken the
# same way.
ENTRA_PORT=${SK_ENTRA_PORT:-8469}
export SECONDKEY_TEST_AZURE_LOGIN=http://127.0.0.1:$ENTRA_PORT
# And for DigitalOcean's API in the section on DigitalOcean keys (fake_do.py).
DO_PORT=${SK_DO_PORT:-8470}
export SECONDKEY_TEST_DIGITALOCEAN_API=http://127.0.0.1:$DO_PORT
# What stands in for the relay and for Apple in the section on the iPhone: the relay's own code,
# run here in Node (relay/test/serve.mjs), which writes each notification it would have sent to a
# file. Without Node the relay is off and no phone is woken. The real relay is never called.
RELAY_PORT=${SK_RELAY_PORT:-8468}
RELAY=off
AH=$W/agent-home   # the local agent's own home
PIDS=()

cleanup() {
  if [ "${KEEP:-0}" = 1 ]; then echo; echo "left running; work directory $W"; return; fi
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done
  for f in "$W"/sshd/pid*; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; done
  wait 2>/dev/null
  rm -rf "$W"
}
trap cleanup EXIT

ok()   { echo "  ok    $1"; pass=$((pass + 1)); }
bad()  { echo "  FAIL  $1"; fail=$((fail + 1)); }
section() { echo; echo "$1"; }
works()   { local d=$1; shift; if "$@" >"$W/out" 2>&1 </dev/null; then ok "$d"; else bad "$d"; sed 's/^/          /' "$W/out"; fi; }
refused() { local d=$1; shift; if "$@" >"$W/out" 2>&1 </dev/null; then bad "$d (it succeeded)"; sed 's/^/          /' "$W/out"; else ok "$d"; fi; }
says() {
  local d=$1 text=$2; shift 2
  "$@" >"$W/out" 2>&1 </dev/null
  if grep -qF -- "$text" "$W/out"; then ok "$d"; else bad "$d (no '$text' in the output)"; sed 's/^/          /' "$W/out"; fi
}
prints() {
  local d=$1 want=$2; shift 2
  local got; got=$("$@" 2>"$W/err" </dev/null)
  if [ "$got" = "$want" ]; then ok "$d"; else bad "$d (got '$got', want '$want')"; sed 's/^/          /' "$W/err"; fi
}
# until_ok SECONDS CMD...  retries until the command succeeds
until_ok() { local n=$(( $1 * 5 )); shift; for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 0.2; done; return 1; }
until_fails() { local n=$(( $1 * 5 )); shift; for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 || return 0; sleep 0.2; done; return 1; }

# The software passkey can derive a secret, as a current passkey can, so keys' passwords are kept
# only as copies locked to it. TK_NOBOX=1 runs the whole test the older way, where the signer
# keeps the passwords.
tk() { "$BIN/testkey" ${TK_NOBOX:+--no-box} --url "$URL" --key "$W/testkey.json" "$@"; }
SSH=(ssh -F "$W/home/ssh_config" -o BatchMode=yes -o ConnectTimeout=5)
login() { "${SSH[@]}" box "$@"; }
# denied: the host was reached and refused the key (not merely a failed connection)
denied() { local out; out=$("${SSH[@]}" box true 2>&1); grep -q 'Permission denied' <<<"$out"; }
locked() { local out; out=$(identities); grep -q 'is locked' <<<"$out" && ! grep -q 'secondkey-key-' <<<"$out"; }
# page PATH: a signed-in page as text
page() { tk get "$1" | python3 -c 'import html,sys; sys.stdout.write(html.unescape(sys.stdin.read()))'; }
# chip WHAT: does the chip sign with the key's password made from WHAT? "broker" is the signer's
# stored half alone; "both" is that half with the agent's. The password goes on the helper's
# standard input, never in an argument.
chip() {
  python3 - "$1" "$W/state/state.json" "$AH/keys/fleet.blob" "$AH/keys/fleet.half" <<'PY' | "$SECONDKEY_ENCLAVE_HELPER" | grep -q '"signature"'
import base64, json, os, sys
what, state, blob, half = sys.argv[1:]
p = base64.b64decode(json.load(open(state))['keys']['fleet'].get('secret', ''))
if what == 'both':
    p = bytes(a ^ b for a, b in zip(p, open(half, 'rb').read()))
print(json.dumps({'op': 'sign', 'blob': base64.b64encode(open(blob, 'rb').read()).decode(),
                  'password': base64.b64encode(p).decode(), 'data': base64.b64encode(os.urandom(16)).decode()}))
PY
}
state_key() { state_key_named fleet "$1"; }
state_key_named() { python3 -c "import json; k=json.load(open('$W/state/state.json'))['keys']['$1']; $2"; }
pending_id() { "$SK" admin pending --json | sed -n 's/.*"id": "\([0-9a-f]*\)".*/\1/p' | head -1; }
identities() { SSH_AUTH_SOCK=$SECONDKEY_AGENT_SOCK ssh-add -l 2>&1; }
start_agent() {
  SECONDKEY_HOME=$AH "$SK" agent >>"$W/agent.log" 2>&1 & AGENT_PID=$!
  PIDS+=($AGENT_PID)
  until_ok 5 test -S "$SECONDKEY_AGENT_SOCK" || { echo "the local agent did not start"; cat "$W/agent.log"; exit 1; }
}
# unlock ARGS...  starts `secondkey unlock` in the background and sets ID once it is pending
unlock() {
  "$SK" unlock "$@" >"$W/unlock.out" 2>&1 &
  REQ_PID=$!
  ID=
  for _ in $(seq 50); do ID=$(pending_id); [ -n "$ID" ] && return 0; sleep 0.2; done
  echo "the unlock request never became pending:"; cat "$W/unlock.out"; return 1
}

echo "Building..."
rm -rf "$W"; mkdir -p "$W/state" "$W/run" "$W/sshd" "$BIN"
chmod 700 "$W" "$W/state"
(cd ../.. && go build -o bin/secondkey ./cmd/secondkey && go build -o bin/testkey ./test/e2e/testkey && go build -o bin/testphone ./test/e2e/testphone &&
  swiftc -O helper/enclave/main.swift -o bin/secondkey-enclave) || exit 1

if command -v node >/dev/null; then
  node ../../relay/test/serve.mjs "$RELAY_PORT" "$W/apple.jsonl" >"$W/relay.log" 2>&1 & PIDS+=($!)
  RELAY=http://127.0.0.1:$RELAY_PORT
fi

"$SK" admin init >/dev/null || exit 1
PUB=$(SECONDKEY_HOME=$AH "$SK" agent-init --broker "$URL" --name mac 2>/dev/null | sed -n 's/^pubkey *= *"\(.*\)"/\1/p')
[ -n "$PUB" ] || { echo "agent-init printed no public key"; exit 1; }
printf 'socket = "%s"\nallow_users = ["%s"]\n' "$SECONDKEY_AGENT_SOCK" "$ME" >> "$AH/config.toml"
# Where this test's hosts keep their log of logins: one file per sshd, named by its port.
printf 'log_command = "cat %s/sshd/auth.${SSH_CONNECTION##* }.log"\n' "$W" >> "$AH/config.toml"
mkdir -p "$W/home"

policy() { # [extra text]
  cat > "$W/policy.toml" <<EOF
[broker]
public_url  = "$URL"
pending_ttl = "60s"
relay       = "$RELAY"

[audit]
local_only = true

[[approver]]
name = "tester"

[[agent]]
name             = "mac"
pubkey           = "$PUB"
source_addresses = ["127.0.0.1"]
# This script asks more often in one hour than the usual limit of 30 allows.
max_per_hour     = 80

[[host]]
name    = "box"
address = "127.0.0.1"
port    = ${BOX_PORT:-$SSHD_PORT}

[[host]]
name    = "box2"
address = "127.0.0.1"
port    = ${BOX2_PORT:-$((SSHD_PORT + 1))}

[[key]]
name    = "fleet"
agent   = "mac"
hosts   = "box,box2"
users   = ["$ME"]
max_ttl = "10m"
${1:-}
${POLICY_EXTRA:-}
EOF
}
policy
start_signer() {
  "$SK" signer >>"$W/signer.log" 2>&1 & SIGNER_PID=$!
  PIDS+=($SIGNER_PID)
  until_ok 5 test -S "$W/run/signer.sock" || { echo "the signer did not start"; cat "$W/signer.log"; exit 1; }
}
start_signer
"$SK" serve --listen "127.0.0.1:$PORT" >"$W/serve.log" 2>&1 & PIDS+=($!)
until_ok 5 curl -fs "$URL/healthz" || { echo "the front end did not start"; cat "$W/serve.log"; exit 1; }

LINK=$("$SK" admin approver add tester --no-wait | sed -n 's/^ *\(http[^ ]*\)$/\1/p')
CODE=$(tk enrol "$LINK") || { echo "passkey enrolment failed"; exit 1; }
"$SK" admin approver confirm tester "$CODE" >/dev/null || exit 1
PKCODE=$CODE
tk get / >/dev/null || exit 1   # the first sign-in: a passkey that can hold passwords says so here

# The host: a throwaway sshd as this user, with its own host key and authorized_keys file.
ssh-keygen -q -t ed25519 -N '' -f "$W/sshd/hostkey"
: > "$W/sshd/authorized_keys"; chmod 600 "$W/sshd/authorized_keys"
cat > "$W/sshd/config" <<EOF
Port $SSHD_PORT
ListenAddress 127.0.0.1
HostKey $W/sshd/hostkey
PidFile $W/sshd/pid
AuthorizedKeysFile $W/sshd/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
LogLevel VERBOSE
Subsystem sftp /usr/libexec/sftp-server
PerSourcePenalties no
MaxStartups 100
EOF
# Each sshd writes what it logs twice: as it is, and with a date and time in front of each line,
# the way a real host's log has it, for the local agent to read back.
stamp() { while IFS= read -r l; do printf '%s box sshd[1]: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%S+0000)" "$l"; done; }
/usr/sbin/sshd -D -e -f "$W/sshd/config" 2>&1 | tee "$W/sshd/log" | stamp >> "$W/sshd/auth.$SSHD_PORT.log" & PIDS+=($!)
until_ok 5 nc -z 127.0.0.1 "$SSHD_PORT" || { echo "sshd did not start"; cat "$W/sshd/log"; exit 1; }
# A second host with its own host key and the same authorized_keys, to tell the two apart.
ssh-keygen -q -t ed25519 -N '' -f "$W/sshd/hostkey2"
sed -e "s|^Port .*|Port $((SSHD_PORT + 1))|" -e "s|hostkey\$|hostkey2|" -e "s|sshd/pid|sshd/pid2|" "$W/sshd/config" > "$W/sshd/config2"
/usr/sbin/sshd -D -e -f "$W/sshd/config2" 2>&1 | tee "$W/sshd/log2" | stamp >> "$W/sshd/auth.$((SSHD_PORT + 1)).log" & PIDS+=($!)
until_ok 5 nc -z 127.0.0.1 "$((SSHD_PORT + 1))" || { echo "the second sshd did not start"; cat "$W/sshd/log2"; exit 1; }

start_agent
says    "agent-info prints the agent's public key"         "$PUB" "$SK" agent-info
refused "the commands' home holds no enrolment key"        test -e "$W/home/enrol_key"

section "Creating a key"
says    "before creation the key is declared but missing"  "not created yet" "$SK" key list
says    "an undeclared key cannot be created"              "no key \"crown\" is declared" "$SK" key create crown
works   "key create makes the key in the Secure Enclave"   "$SK" key create fleet
FLEET_MADE=$(date +%s) # a new key is announced once a minute at most (see the iPhone section)
FP=$("$SK" key list | sed -n 's/.*\(SHA256:[^ ]*\).*/\1/p' | head -1)
says    "the key waits for an approver"                    "waiting for an approver" "$SK" key list
works   "the wrapped key is in the agent's home"            test -s "$AH/keys/fleet.blob"
refused "and not in the commands' home"                    test -e "$W/home/keys/fleet.blob"
works   "the agent keeps its half of the password beside it" test -s "$AH/keys/fleet.half"
works   "the broker holds the other half"                  state_key "assert k['split'] and k['secret']"
refused "the chip refuses the broker's half alone"         chip broker
works   "and accepts the two halves together"              chip both
SECRET_HEX=$(state_key "import base64; print(base64.b64decode(k['secret']).hex())")
refused "the broker's half is nowhere in the agent's home"  sh -c "grep -rqa -e '$SECRET_HEX' '$W/home' '$AH' || xxd -p -c 100000 '$AH/keys/fleet.blob' | grep -q '$SECRET_HEX' || xxd -p -c 100 '$AH/keys/fleet.half' | grep -q '$SECRET_HEX'"
says    "the signer's box key was pinned in the config"    "signer_box" cat "$AH/config.toml"
says    "pinning kept the rest of the agent's config"     "allow_users" cat "$AH/config.toml"
says    "an unconfirmed key cannot be unlocked"            "waiting for an approver to confirm" "$SK" unlock fleet --for 1m
says    "the first page shows the new key's fingerprint"   "$FP" page /
CODE=$("$SK" key list | sed -n 's/.* code \([0-9a-f-]*\) .*/\1/p' | head -1)
says    "and the same short code the Mac shows"            "<p class=\"code\">$CODE</p>" page /
works   "the approver confirms the key with a passkey"     tk confirm fleet
says    "the key is ready and locked"                      "key fleet  locked" "$SK" key list
works   "admin key times gives the key a usual unlock"     "$SK" admin key times fleet --default-ttl 7m
says    "the key list says it"                             "10m per unlock, 7m when nobody asks for a time" "$SK" key list
says    "key times shows it"                               "7m when nobody asks" "$SK" key times fleet
refused "a usual unlock longer than the longest is refused" "$SK" admin key times fleet --default-ttl 20m
refused "a longest unlock of more than a day is refused"   "$SK" admin key times fleet --max-ttl 25h
works   "the usual unlock is taken out again"              "$SK" admin key times fleet --default-ttl 0
refused "and the policy names none"                        grep -q default_ttl "$W/policy.toml"
works   "admin key open-only makes the key open only from the pages" "$SK" admin key open-only fleet on
says    "key open-only shows it"                           "unlocked only from the approval pages" "$SK" key open-only fleet
says    "the Mac can no longer ask for an unlock"          "only unlocked under a grant the approver opens" "$SK" unlock fleet --for 1m
says    "key open-only asks for an administrator to change it" "admin key open-only fleet off" "$SK" key open-only fleet off
works   "admin key open-only lets the Mac ask again"       "$SK" admin key open-only fleet off
refused "and the policy names it no more"                  grep -q open_only "$W/policy.toml"
works   "admin key until-locked lets an unlock for one app stay until it is locked" "$SK" admin key until-locked fleet on
says    "key until-locked shows it"                        "stays until you lock it" "$SK" key until-locked fleet
says    "key times says the key's own times wait until it is off" "until-locked fleet off" "$SK" key times fleet
says    "an unlock for any program is a week at most for such a key" "allows at most 168h" "$SK" unlock fleet --scope any --for 200h
says    "key until-locked asks for an administrator to change it" "admin key until-locked fleet off" "$SK" key until-locked fleet off
works   "admin key until-locked makes each unlock end on time again" "$SK" admin key until-locked fleet off
refused "and the policy names until_locked no more"        grep -q until_locked "$W/policy.toml"
says    "admin key users gives the key another user, and says to install it" "secondkey key install fleet" "$SK" admin key users fleet "$ME,deploy"
says    "key users shows both"                             "as deploy, $ME" "$SK" key users fleet
refused "a user name that is none is refused"              "$SK" admin key users fleet "Deploy!"
says    "git alone is refused for a key of servers"        "secondkey git add" "$SK" admin key users fleet git
says    "key users asks for an administrator to change them" "admin key users fleet $ME" "$SK" key users fleet "$ME"
works   "admin key users takes the user away again"        "$SK" admin key users fleet "$ME"
says    "and the key logs in as one user"                  "as $ME" "$SK" key users fleet
says    "the Mac says where the two halves are"            "halves: here and with the broker" "$SK" key list
if [ -z "${TK_NOBOX:-}" ]; then
  works   "the approver hands the broker's half to the passkey" tk handover fleet
  works   "the broker has its half only as a copy locked to the passkey" state_key "assert not k.get('secret') and len(k.get('wrapped', {})) == 1"
  says    "the first page says where the password is kept"   "kept only with your passkeys" page /
  says    "and so does the Mac"                              "halves: here and only with your passkeys" "$SK" key list
  says    "the Passkeys page says the passkey holds a copy"  "holds a copy for fleet" page /passkeys
else
  says    "a passkey that cannot hold a password cannot take the half" "cannot hold a password" tk handover fleet
  says    "the first page says the password is in two halves" "The Mac keeps one. The other is kept by the approval service" page /
fi
refused "a second create does not replace the key"         "$SK" key create fleet

"$SK" admin key line fleet >> "$W/sshd/authorized_keys"
says    "the host line starts with the key's options"      'restrict,pty ecdsa-sha2-nistp256' cat "$W/sshd/authorized_keys"
refused "and names no addresses, though the agent has some" grep -q 'from=' "$W/sshd/authorized_keys"
says    "the line ends with a mark naming the key and this Mac" "secondkey-key-fleet@" "$SK" admin key line fleet
says    "host-setup prints a script for the key"           "authorized_keys" "$SK" admin host-setup --key fleet box
# key install runs the person's own ssh. A stand-in ssh records what it was given, so that
# nothing is written to this Mac's real ~/.ssh.
mkdir -p "$W/fakessh"
cat > "$W/fakessh/ssh" <<EOF
#!/bin/sh
# ssh -G: say the settings come from SecondKey (its agent) when the name is "shadowed".
if [ "\$1" = -G ]; then [ "\$2" = shadowed ] && echo "identityagent \$SECONDKEY_AGENT_SOCK"; exit 0; fi
# FAKESSH_FAIL: the person's own ssh cannot log in.
[ -n "\$FAKESSH_FAIL" ] && { echo "Permission denied (publickey)." >&2; exit 255; }
printf '%s\n' "\$@" > "$W/ssh.args"
prev=; for a in "\$@"; do [ "\$prev" = -F ] && cat "\$a" > "$W/ssh.cfg"; prev=\$a; done
cat > "$W/ssh.script"
# As the real command does first: say which address the server sees this Mac come from.
echo "secondkey-seen-from 127.0.0.1"
EOF
chmod +x "$W/fakessh/ssh"
says    "key install puts the key on its server, which then accepts it" "box: done; it accepts the key" env PATH="$W/fakessh:$PATH" "$SK" key install fleet box --via myalias
says    "it went over ssh to the name given with --via"    "myalias" cat "$W/ssh.args"
says    "with the broker's line for the key"               "$("$SK" admin key line fleet)" cat "$W/ssh.script"
# A name that SecondKey's ssh_config also uses goes through ~/.ssh/config without SecondKey.
mkdir -p "$W/fakehome/.ssh"
# It includes the commands' home of this test, as the set-up's line includes ~/.secondkey.
printf '# SecondKey: servers reached with a key in this Mac\x27s chip. First, so its settings win.\nInclude %s/ssh_config\n\nHost shadowed\n  HostName 127.0.0.1\n' "$W/home" > "$W/fakehome/.ssh/config"
says    "a --via name SecondKey also uses is noticed"      "is also a SecondKey name" env HOME="$W/fakehome" PATH="$W/fakessh:$PATH" "$SK" key install fleet box --via shadowed
says    "and ssh is given the person's config without SecondKey" "Host shadowed" cat "$W/ssh.cfg"
refused "which has no Include of SecondKey's file"         grep -qF "$W/home/ssh_config" "$W/ssh.cfg"
refused "and the copy is gone afterwards"                  sh -c "ls -A '$W/fakehome/.ssh' | grep -q secondkey-install"
says    "key install --help prints the usage"              "install NAME [SERVER]" "$SK" key install --help
says    "the generated ssh_config allows no password logins" "PasswordAuthentication no" cat "$W/home/ssh_config"
# A server's name that means another place to the person is left out until they say yes.
mkdir -p "$W/heldhome/.ssh"
printf 'Include %s/.secondkey/ssh_config\n\nHost box\n  HostName 198.51.100.20\n' "$W/heldhome" > "$W/heldhome/.ssh/config"
held() { env HOME="$W/heldhome" SECONDKEY_HOME="$W/heldhome/.secondkey" "$SK" "$@"; }
says    "a name you use for another place is not taken over" "your own ssh config has it at 198.51.100.20:22" held key list
refused "ssh is not sent to it"                            grep -q "^Host box$" "$W/heldhome/.secondkey/ssh_config"
says    "secondkey ssh says why"                           "secondkey servers use box" held ssh box true
refused "a yes to another address is refused"              held servers use box --at 203.0.113.9:22
works   "a yes to the address shown lets it in"            held servers use box --at "127.0.0.1:$SSHD_PORT"
works   "and ssh then goes through SecondKey"              grep -q "^Host box$" "$W/heldhome/.secondkey/ssh_config"
says    "--via needs one server named"                     "--via is for one server" "$SK" key install fleet --via myalias
says    "a server the key is not for is refused"           'not for a server called "nope"' "$SK" key install fleet nope

section "Locked: the key is on the machine and cannot be used"
says    "the local agent lists the key only as locked"     "key fleet is locked; run: secondkey unlock fleet" identities
refused "and offers no usable key"                         grep -q secondkey-key- <(identities)
works   "ssh to the host is refused"                       denied
says    "status says locked"                               "key fleet  locked" "$SK" status

section "The Mac's own list of passkeys"
# The local agent unlocks only on a signature from a passkey on its own list. `trust add` asks a
# person to compare codes, so the test writes the list as that command would.
trust() { SECONDKEY_HOME=$AH "$SK" trust "$@"; }
accept_passkeys() { "$SK" admin approver export tester > "$AH/approvers.json.new" && chmod 600 "$AH/approvers.json.new" && mv "$AH/approvers.json.new" "$AH/approvers.json"; }
says    "at first the Mac accepts no passkey"              "accepts no passkey yet" trust list
unlock fleet --for 20s --reason "before the Mac accepts a passkey" || exit 1
works   "the approver approves with the passkey"           tk approve "$ID"
wait "$REQ_PID"
says    "with no list of its own the Mac does not unlock"  "trust add" cat "$W/unlock.out"
works   "ssh is still refused"                             denied
if until_ok 5 grep -q '"reason":"no-list"' "$W/state/audit.log"; then ok "the audit log says the Mac refused, and why"; else bad "no unlock_refused in the audit log"; tail -3 "$W/agent.log"; fi
refused "the broker no longer shows the key unlocked"      sh -c "'$SK' admin grants --json | grep -q '\"key\": \"fleet\"'"
says    "trust add wants a person at a terminal"           "person at the terminal" sh -c "'$SK' admin approver export tester | SECONDKEY_HOME='$AH' '$SK' trust add"
says    "the console prints the passkeys for a Mac to accept" "$PKCODE" "$SK" admin approver export tester
works   "the Mac accepts the passkey"                      accept_passkeys
says    "trust list shows its code"                        "$PKCODE" trust list
says    "status says whose approvals this Mac unlocks on"  "tester $PKCODE" "$SK" status
if until_ok 10 sh -c "'$BIN/testkey' --url '$URL' --key '$W/testkey.json' get /passkeys | grep -q 'This Mac accepts'"; then ok "the Passkeys page says the Mac accepts it"; else bad "the Passkeys page does not show the Mac's list"; fi

section "Unlocking with a passkey approval"
cp "$AH/keys/fleet.half" "$W/half.before"
unlock fleet --for "${UNLOCK_FOR:-25s}" --reason "testing the enclave key" || exit 1
says    "the first page shows it as a key request"         "Unlock request" page "/?r=$ID"
says    "it offers to allow fewer servers"                 "Untick servers to allow fewer" page /
says    "it says only the program that asked may use the key" "and the programs it starts can use the key" page "/?r=$ID"
says    "the key's agent is shown as online"               "mac is online" page /
works   "ssh is still refused while the request waits"     denied
works   "the approver approves with the passkey"           tk approve "$ID"
wait "$REQ_PID"; GRANT=$ID
says    "unlock reports the key unlocked"                  "is unlocked for" cat "$W/unlock.out"
prints  "plain ssh logs in with no further prompt"         "$ME" login id -un
# A program that left its parent belongs to launchd, not to the program the unlock is for.
rm -f "$W/orphan.out"; ( ( sleep 0.5; "${SSH[@]}" box true >"$W/orphan.out" 2>&1 ) & )
if until_ok 10 grep -q 'Permission denied' "$W/orphan.out"; then ok "a program outside the one that asked cannot use the key"; else bad "a program outside the session logged in"; cat "$W/orphan.out"; fi
says    "the agent says why it would not sign for it"      "the login comes from a program outside" cat "$W/agent.log"
# The server would turn an unknown user away before ssh asked the agent, so ask the agent directly.
works   "the agent signs a login as the key's user"        python3 ./agent_sign.py login "$ME"
refused "and refuses a login as a user the approval does not name" python3 ./agent_sign.py login someoneelse
says    "the agent says why it would not sign"             "the unlock is not for logging in as someoneelse" cat "$W/agent.log"
refused "it signs nothing that is not an SSH login"        python3 ./agent_sign.py other
works   "scp works"                                        scp -F "$W/home/ssh_config" -o BatchMode=yes "$W/policy.toml" "box:$W/copied"
works   "the file arrived"                                 cmp "$W/policy.toml" "$W/copied"
says    "the agent offers exactly this key"                "$FP" identities
says    "status shows the time left"                       "unlocked for another" "$SK" status
says    "the first page shows the key unlocked, with one button" "Lock Now<span" page /
says    "an old link to the Grants page still lands"       "Lock Now<span" page /grants
until_ok 5 grep -q key_signature "$W/state/audit.log"
says    "the audit log has the logins, with the host"      '"host":"box"' grep key_signature "$W/state/audit.log"
says    "the audit log records the release of the secret"  "secret_released" cat "$W/state/audit.log"
if until_ok 10 grep -q key_halves_changed "$W/state/audit.log"; then ok "while unlocked, the agent picked new halves"; else bad "no new halves after the unlock"; tail -3 "$W/agent.log"; fi
refused "the agent's half on disk changed with them"       cmp -s "$W/half.before" "$AH/keys/fleet.half"
says    "sshd saw a plain ECDSA key, no certificate"       "Accepted publickey for $ME from 127.0.0.1 port" grep "ECDSA $FP" "$W/sshd/log"

section "Servers"
says    "the Servers page lists the key's host"            "<b class=\"mono\">box</b>" page /hosts
works   "the approver asks for a check"                    tk check
if until_ok 20 sh -c "'$BIN/testkey' --url '$URL' --key '$W/testkey.json' get /hosts | grep -q 'c-installed'"; then ok "the agent asked the host without unlocking anything; it has the key"; else bad "no check result came back"; tail -3 "$W/agent.log"; fi
works   "the approver adds a server on the page"           tk --keyname fleet addhosts "spare 127.0.0.1:1"
says    "it is listed, to be checked"                      "<b class=\"mono\">spare</b>" page /hosts
tk check >/dev/null
if until_ok 20 sh -c "'$BIN/testkey' --url '$URL' --key '$W/testkey.json' get /hosts | grep -q 'c-unreachable'"; then ok "a server that is not there is reported unreachable"; else bad "the missing server was not reported"; fi
works   "and removes it again"                             tk --keyname fleet rmhost spare

if [ "${STOP_AT:-}" = servers ]; then KEEP=1; echo; echo "$pass passed, $fail failed so far; stopped for a look at $URL"; exit; fi

section "The grant ends"
if until_ok 40 denied; then ok "ssh is refused once the 25 s are over"; else bad "ssh still works after the grant's end"; fi
if until_ok 5 locked; then ok "the agent offers no key again"; else bad "the agent still offers the key"; fi
says    "the agent logged that it forgot the secret"       "forgot the unlock secret of key fleet" cat "$W/agent.log"
says    "status says locked"                               "key fleet  locked" "$SK" status
says    "ssh with the locked key says how to unlock it"    "the key fleet is locked. To unlock it for box and connect" login true
says    "and names the one command for it"                 "secondkey ssh box" login true

section "secondkey ssh: unlock and connect in one step"
says    "with no terminal, it wants a reason"              "needs a reason" "$SK" ssh box true
"$SK" ssh --reason "one step" -o BatchMode=yes -o ConnectTimeout=5 box id -un >"$W/sshwrap.out" 2>"$W/sshwrap.err" </dev/null &
WRAP_PID=$!
ID=; for _ in $(seq 50); do ID=$(pending_id); [ -n "$ID" ] && break; sleep 0.2; done
if [ -n "$ID" ]; then ok "a locked key makes it ask for an unlock"; else bad "no request was made"; cat "$W/sshwrap.err"; fi
says    "for the one server named"                         'on <b class="mono">box</b>' page /
says    "it says what it asked for, within the key's limit" "Asking to unlock it for box only, for 10m" cat "$W/sshwrap.err"
tk approve "$ID" >/dev/null; wait "$WRAP_PID"
prints  "after the approval it connects, with ssh's own options" "$ME" cat "$W/sshwrap.out"
says    "status names the limit"                           "only for box" "$SK" status
prints  "unlocked, it connects at once"                    "$ME" "$SK" ssh -o BatchMode=yes box id -un
refused "and asks nothing more"                            test -n "$(pending_id)"
"$SK" ssh --reason "the other server" -o BatchMode=yes box2 true >/dev/null 2>"$W/sshwrap.err" </dev/null &
WRAP_PID=$!
ID=; for _ in $(seq 50); do ID=$(pending_id); [ -n "$ID" ] && break; sleep 0.2; done
if [ -n "$ID" ]; then ok "a server outside the unlock gets an unlock of its own asked for"; else bad "no request for box2"; cat "$W/sshwrap.err"; fi
tk deny "$ID" >/dev/null; wait "$WRAP_PID"
prints  "the unlock for box still works"                   "$ME" "$SK" ssh -o BatchMode=yes box id -un
says    "a server no key reaches is named"                 'no SecondKey key reaches nowhere' "$SK" ssh nowhere true
says    "lock all locks every unlocked key"                "fleet: locked" "$SK" lock all
works   "and ssh is refused"                               denied
says    "with nothing unlocked, lock all says so"          "No key is unlocked" "$SK" lock all
says    "a key that is not unlocked points to lock all"    "secondkey lock all" "$SK" lock fleet

section "An unlock is for one program, and ends when it quits"
# The asker here is a shell whose parent has quit, so the shell itself is the program the unlock
# is for, and the test can end it.
rm -f "$W/anchor.pid"
( ( exec sh -c "echo \$\$ >'$W/anchor.pid'; '$SK' unlock fleet --for 2m --reason 'for one program' >'$W/unlock.out' 2>&1; sleep 60" ) & )
ID=; for _ in $(seq 50); do ID=$(pending_id); [ -n "$ID" ] && break; sleep 0.2; done
APID=$(cat "$W/anchor.pid" 2>/dev/null)
# /bin/sh on macOS runs bash, whose name the agent reads.
says    "the page names that program"                      "bash (process $APID)" page "/?r=$ID"
says    "the audit log has it"                             "\"program\":\"bash (process $APID)\"" cat "$W/state/audit.log"
works   "the approver approves"                            tk approve "$ID"
if until_ok 10 grep -q "is unlocked for" "$W/unlock.out"; then ok "it is unlocked"; else bad "the unlock did not finish"; cat "$W/unlock.out"; fi
says    "status says for which program, and that it is not this one" "for bash (process $APID) (not this program)" "$SK" status
works   "ssh from here is refused"                         denied
"$SK" ssh --reason "a second program" -o BatchMode=yes box id -un >"$W/sshwrap.out" 2>"$W/sshwrap.err" </dev/null &
WRAP_PID=$!
ID=; for _ in $(seq 50); do ID=$(pending_id); [ -n "$ID" ] && break; sleep 0.2; done
if [ -n "$ID" ]; then ok "secondkey ssh from here asks for an unlock of its own"; else bad "no second request"; cat "$W/sshwrap.err"; fi
tk approve "$ID" >/dev/null; wait "$WRAP_PID"
prints  "approved, it connects while the first unlock stays" "$ME" cat "$W/sshwrap.out"
says    "status lists the other program's unlock too"      "also unlocked for bash (process $APID)" "$SK" status
says    "the key's card on the phone names both programs"  "Unlocked 2 times, each for one program" page /
SLEEPER=$(pgrep -P "$APID" sleep); kill "$APID" 2>/dev/null; [ -n "$SLEEPER" ] && kill "$SLEEPER" 2>/dev/null
if until_ok 5 grep -q "bash (process $APID) has quit" "$W/agent.log"; then ok "when the program quits, its unlock ends"; else bad "the unlock stayed after its program quit"; tail -3 "$W/agent.log"; fi
prints  "the other program's unlock goes on"               "$ME" login id -un
refused "status no longer lists the one that ended"        sh -c "'$SK' status | grep -q 'also unlocked'"
says    "lock locks the key for every program"             "fleet: locked" "$SK" lock fleet
if until_ok 10 sh -c "! '$SK' admin grants --json | grep -q '\"key\": \"fleet\"'"; then ok "and the broker no longer shows it unlocked"; else bad "the broker still shows the key unlocked"; fi

# What the app's Connect runs: the unlock is for the one command, which becomes ssh.
"$SK" ssh --scope process --reason "one connection" -o BatchMode=yes -o ConnectTimeout=5 box id -un >"$W/sshwrap.out" 2>"$W/sshwrap.err" </dev/null &
WRAP_PID=$!
ID=; for _ in $(seq 50); do ID=$(pending_id); [ -n "$ID" ] && break; sleep 0.2; done
says    "ssh --scope process asks for that one command"    "secondkey (process $WRAP_PID)" page "/?r=$ID"
tk approve "$ID" >/dev/null; wait "$WRAP_PID"
prints  "approved, it connects"                            "$ME" cat "$W/sshwrap.out"
if until_ok 5 grep -q "secondkey (process $WRAP_PID).* has quit" "$W/agent.log"; then ok "the unlock ends with the connection"; else bad "the unlock outlived its connection"; tail -3 "$W/agent.log"; fi
refused "status shows the key locked again"                sh -c "'$SK' status | grep -q 'unlocked for another'"

section "An unlock for one server only"
N2=$(grep -c 'Accepted publickey' "$W/sshd/log2" || true)
unlock fleet --hosts box --for 2m --reason "only box" || exit 1
says    "the request names the one server"                 'on <b class="mono">box</b>' page /
tk approve "$ID" >/dev/null; wait "$REQ_PID"
prints  "ssh to the server it is for works"                "$ME" login id -un
says    "ssh to the key's other server is refused"         "Permission denied" "${SSH[@]}" box2 true
says    "the agent says why it would not sign"             "box2 is not one of the servers this unlock is for" cat "$W/agent.log"
says    "status names the limit"                           "only for box" "$SK" status
says    "the first page names the limit"                   "1 of its 2 servers" page /
prints  "nothing logged in on the other server meanwhile"  "$N2" sh -c "grep -c 'Accepted publickey' '$W/sshd/log2' || true"
works   "locked again"                                     "$SK" lock fleet

section "A key that logs in as different users on its servers"
# The second server is for another user. No such account exists on it: what is tested is the
# Mac refusing to sign a login there as the first server's user, which the server would accept.
sed -i '' 's|^hosts   = "box,box2"$|hosts   = "box,sk-other@box2"|' "$W/policy.toml"
works   "the policy names a user with a server"            "$SK" admin reload
says    "the Mac lists who it logs in as on each server"   "opens box as $ME; box2 as sk-other" "$SK" key list
says    "ssh is told the user of each server"              "User sk-other" sed -n '/^Host box2$/,/^$/p' "$W/home/ssh_config"
unlock fleet --for 2m --reason "users by server" || exit 1
says    "the request names the user beside each server"    '<span class="as">as sk-other</span>' page /
says    "and does not say one user for all"                "as the user named for each" page /
tk approve "$ID" >/dev/null; wait "$REQ_PID"
prints  "ssh to the first server works as its user"        "$ME" login id -un
says    "a login to the other server as that user is refused" "Permission denied" "${SSH[@]}" -l "$ME" box2 true
says    "the agent says why it would not sign"             "the unlock is not for logging in to box2 as $ME" cat "$W/agent.log"
says    "the first page says who the key is for on each"   "box as $ME; box2 as sk-other" page /
works   "locked again"                                     "$SK" lock fleet
sed -i '' 's|^hosts   = "box,sk-other@box2"$|hosts   = "box,box2"|' "$W/policy.toml"
works   "the policy is as it was"                          "$SK" admin reload
says    "and the Mac lists one user for both again"        "opens box, box2 as $ME" "$SK" key list

section "A broker that passes one server off as another"
# The agent learnt which host key is which server's when it first saw them. A broker that now
# gives box the address of box2 must not make an unlock for box work on box2.
says    "the Mac knows its servers by their host keys"     "box2" trust hosts
BOX_PORT=$((SSHD_PORT + 1)) BOX2_PORT=$SSHD_PORT policy
"$SK" admin reload >/dev/null
N2=$(grep -c 'Accepted publickey' "$W/sshd/log2" || true)
unlock fleet --hosts box --for 1m --reason "box only, after the names were swapped" || exit 1
tk approve "$ID" >/dev/null; wait "$REQ_PID"
"$SK" status >/dev/null
says    "the name box now leads to the other server"       "Port $((SSHD_PORT + 1))" sed -n '/^Host box$/,/^$/p' "$W/home/ssh_config"
# ssh would stop at its own known_hosts; that is switched off here to reach the agent's check.
says    "an unlock for box does not sign a login there"    "Permission denied" "${SSH[@]}" -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no box true
says    "the agent still knows that server as box2"        "box2 is not one of the servers this unlock is for" cat "$W/agent.log"
prints  "nothing logged in on it"                          "$N2" sh -c "grep -c 'Accepted publickey' '$W/sshd/log2' || true"
"$SK" lock fleet >/dev/null
policy
"$SK" admin reload >/dev/null
"$SK" status >/dev/null
unlock fleet --hosts box --for 1m --reason "box only, with the names back" || exit 1
tk approve "$ID" >/dev/null; wait "$REQ_PID"
prints  "with the addresses back, box works as before"     "$ME" login id -un
works   "trust host forgets a server's host key"           trust host box2
says    "and says so when there is none to forget"         "no host key is remembered for nosuch" trust host nosuch
refused "the server is no longer on the list"              sh -c "SECONDKEY_HOME='$AH' '$SK' trust hosts | grep -q box2"
"${SSH[@]}" box2 true >/dev/null 2>&1   # refused, the unlock is for box; but the agent looks at box2 again
if until_ok 15 sh -c "SECONDKEY_HOME='$AH' '$SK' trust hosts | grep -q box2"; then ok "at the next login to it the agent remembers the key box2 shows"; else bad "box2 was not remembered again"; tail -3 "$W/agent.log"; fi
"$SK" lock fleet >/dev/null

section "From an AI agent, over MCP"
mcp() { MCP_CMD="$SK mcp" python3 ./mcp_call.py "$@"; }
says    "scopes lists the key and that it is locked"       'enclave key "fleet"' mcp scopes
says    "a locked key's host cannot be used"               "is locked" mcp ssh_run '{"host":"box","command":"id -un"}'
says    "request_access with a key asks the approver"      "waiting for a human" mcp request_access '{"key":"fleet","hosts":["box"],"duration":"2m","reason":"mcp test","wait_seconds":1}'
ID=$(pending_id)
tk approve "$ID" >/dev/null
says    "wait_for_request reports the unlock"              "Granted ($ID): key \"fleet\" is unlocked" mcp wait_for_request "{\"id\":\"$ID\"}"
says    "status shows the key unlocked, and for which host" "UNLOCKED" mcp status
prints  "ssh_run runs a command on the key's host"         "$ME" sh -c "MCP_CMD='$SK mcp' python3 ./mcp_call.py ssh_run '{\"host\":\"box\",\"command\":\"id -un\"}' | head -1"
says    "ssh_run on a host outside the unlock is refused"  "Permission denied" mcp ssh_run '{"host":"box2","command":"id -un"}'
says    "give_back_access locks the key again"             "locked again" mcp give_back_access "{\"id\":\"$ID\"}"
works   "ssh is refused afterwards"                        denied

section "Logins that no unlock accounts for"
TKBIN="'$BIN/testkey' --url '$URL' --key '$W/testkey.json'"
if until_ok 20 grep -q '"log_read"' "$W/state/state.json"; then ok "the agent read the servers' own logs while the key was unlocked"; else bad "no server log was read"; tail -3 "$W/agent.log"; fi
says    "the Servers page says when"                       "log read" page /hosts
refused "the logins made while unlocked raised nothing"    sh -c "$TKBIN get / | grep -q '>Alerts</h2>'"
# Something that kept the password uses the key while it is locked. The server's log shows it.
FUT=$(date -u -v+5M +%Y-%m-%dT%H:%M:%S+0000)
printf '%s box sshd[1]: Accepted publickey for %s from 127.0.0.1 port 5 ssh2: ECDSA %s\n' "$FUT" "$ME" "$FP" >> "$W/sshd/auth.$SSHD_PORT.log"
unlock fleet --for 1m --reason "reading the logs again" || exit 1
tk approve "$ID" >/dev/null; wait "$REQ_PID"
if until_ok 20 sh -c "$TKBIN get / | grep -q 'while it was locked'"; then ok "at the next unlock the login without one is on the first page"; else bad "the login was not reported"; tail -5 "$W/agent.log"; fi
says    "it is in the audit log"                           "login_without_unlock" cat "$W/state/audit.log"
FID=$(tk get / | sed -n 's/.*card alert" data-card data-id="\([0-9a-f]*\)".*/\1/p' | head -1)
works   "the approver dismisses it with a passkey"         tk dismiss "$FID"
refused "it is no longer shown"                            sh -c "$TKBIN get / | grep -q '>Alerts</h2>'"
"$SK" lock fleet >/dev/null

section "Notifications to the home-screen app"
says    "the Notifications page offers them, with the site's push key" 'data-push-key="B' page /notifications
says    "the service worker that shows them is served"     "showNotification" curl -fs "$URL/sw.js"
says    "a device is added only for a push service of a known browser" "not a push service" tk addpush '{"endpoint":"https://127.0.0.1/x","keys":{"p256dh":"BAAA","auth":"x"}}'

section "Adding a passkey from the pages"
refused "a signature alone does not add a passkey"         tk addpasskey
"$SK" admin approver code tester --no-wait | sed -n 's/^  \([0-9A-Z]\{4\}-[0-9A-Z]\{4\}\)$/\1/p' > "$W/code"
works   "the Mac gives a one-time code"                    test -s "$W/code"
LINK2=$(tk --code-file "$W/code" addpasskey 2>"$W/err")
if [ -n "$LINK2" ]; then ok "with the Mac's code, the signature gives a link"; else bad "no link with the Mac's code"; cat "$W/err"; fi
tk2() { "$BIN/testkey" ${TK_NOBOX:+--no-box} --url "$URL" --key "$W/testkey2.json" "$@"; }
works   "the link enrols a second passkey"                 tk2 enrol "$LINK2"
refused "the code does not work twice"                     tk --code-file "$W/code" addpasskey
works   "the second passkey signs in"                      tk2 get /
if [ -z "${TK_NOBOX:-}" ]; then
  says    "it has no copy of the half yet, and is offered one" "Let This Passkey Hold a Copy" tk2 get /
  works   "it asks for a copy"                             tk2 hold fleet
  unlock fleet --for 1m --reason "a copy for the second passkey" || exit 1
  tk approve "$ID" >/dev/null; wait "$REQ_PID"
  if until_ok 10 state_key "assert len(k['wrapped']) == 2"; then ok "the agent locked its new half to both passkeys"; else bad "the second passkey got no copy"; tail -3 "$W/agent.log"; fi
  "$SK" lock fleet >/dev/null
fi
unlock fleet --for 1m --reason "approved by a passkey the Mac does not accept" || exit 1
works   "the second passkey approves an unlock"            tk2 approve "$ID"
wait "$REQ_PID"
says    "the Mac refuses it: that passkey is not on its list" "signed by a passkey this Mac does not accept" cat "$W/unlock.out"
works   "and ssh is refused"                               denied
says    "the Passkeys page says the Mac does not accept it yet" "Not yet accepted by the Mac" page /passkeys
works   "the Mac accepts the second passkey"               accept_passkeys
unlock fleet --for 1m --reason "approved by the second passkey" || exit 1
works   "the second passkey approves again"                tk2 approve "$ID"
wait "$REQ_PID"
prints  "and now ssh works"                                "$ME" login id -un
"$SK" lock fleet >/dev/null

section "A grant the approver opens from the phone"
works   "the approver unlocks the key from their side"     tk --keyname fleet --for 2m --note "morning work" open
if until_ok 15 login true; then ok "the agent picked it up; ssh works with no request made"; else bad "the opened grant was not picked up"; cat "$W/agent.log"; fi
CHILD=$("$SK" status | sed -n 's/.*(grant \([0-9a-f]*\)).*/\1/p' | head -1)
OPEN=$("$SK" admin grants --json | python3 -c "import json,sys; print([g['id'] for g in json.load(sys.stdin) if g.get('open')][0])")
works   "the approver revokes it with a passkey"           tk revoke "$OPEN"
if until_ok 15 denied; then ok "ssh is refused within seconds of the revoke"; else bad "ssh still works after the revoke"; fi
until_ok 5 locked
says    "the agent forgot the secret because of the revoke" "no longer lists the grant" cat "$W/agent.log"

section "An agent that stops, or starts again"
# The approver's own unlock from above is still live at the broker; end it, so only the
# unlocks made here decide what the page shows.
OPEN=$("$SK" admin grants --json | python3 -c "import json,sys; print(next((g['id'] for g in json.load(sys.stdin) if g.get('open')), ''))")
[ -n "$OPEN" ] && tk revoke "$OPEN" >/dev/null
shown_unlocked() { page / | grep -q 'Lock Now<span'; }
shown_locked() { ! shown_unlocked; }
unlock fleet --for 2m --reason "held when the agent stops" || exit 1
tk approve "$ID" >/dev/null; wait "$REQ_PID"
works   "the page shows the key unlocked"                  shown_unlocked
kill "$AGENT_PID"; wait "$AGENT_PID" 2>/dev/null
if until_ok 5 shown_locked; then ok "an agent that stops gives the unlock back: the page shows the key locked"; else bad "the page still shows the key unlocked after the agent stopped"; fi
start_agent
unlock fleet --for 2m --reason "held when the agent is killed" || exit 1
tk approve "$ID" >/dev/null; wait "$REQ_PID"
kill -9 "$AGENT_PID"; wait "$AGENT_PID" 2>/dev/null
works   "an agent that is killed tells nobody: the page still shows the key unlocked" shown_unlocked
rm -f "$SECONDKEY_AGENT_SOCK"
start_agent
if until_ok 20 shown_locked; then ok "the agent that starts next gives it back within seconds"; else bad "the page still shows the key unlocked, and nothing holds it"; tail -5 "$W/agent.log"; fi
says    "and its log says why"                             "this agent does not hold it" cat "$W/agent.log"

section "An iPhone that approves with Face ID"
# The app is closed, so a software phone stands in for it: it speaks what the app speaks, with
# keys in a file where the app's are in the phone's chip behind Face ID.
tp() { "$BIN/testphone" --phone "$W/testphone.json" "$@"; }
accept_all() { "$SK" admin approver export > "$AH/approvers.json.new" && chmod 600 "$AH/approvers.json.new" && mv "$AH/approvers.json.new" "$AH/approvers.json"; }
says    "the console shows a pairing code to scan"         "scan this code within ten minutes" "$SK" admin phone add ipad
works   "a code nobody scanned is taken back"              "$SK" admin phone remove ipad
PLINK=$("$SK" admin phone add iphone --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["link"])')
PHCODE=$(tp pair "$PLINK" 2>"$W/err")
if [ -n "$PHCODE" ]; then ok "the phone that scans it pairs, and shows a code"; else bad "the phone did not pair"; cat "$W/err"; fi
refused "the pairing code works once"                      "$BIN/testphone" --phone "$W/testphone2.json" pair "$PLINK"
says    "the console lists the phone with the same code"   "$PHCODE  waits for a passkey" "$SK" admin phone list
says    "the phone is told that no passkey allowed it yet" "waits for a passkey" tp status
says    "the Passkeys page asks to allow it, with its code" "data-act=\"allow_phone\" data-code=\"$PHCODE\"" tk get /passkeys
unlock fleet --for 1m --reason "before a passkey allowed the phone" || exit 1
prints  "until then the phone is told of no request"       "" tp list
refused "and approves none"                                tp approve "$ID"
prints  "a phone no passkey allowed reads no key and no Activity" "read" sh -c "'$BIN/testphone' --phone '$W/testphone.json' keys && '$BIN/testphone' --phone '$W/testphone.json' activity && echo read"
says    "nor locks a key"                                  "no passkey has allowed this phone" tp --agent mac lock fleet
refused "the page cannot allow it under another code"      tk --code 0000-0000 allowphone iphone
refused "nor under the first three groups of its code"     tk --code "${PHCODE%-*-*}" allowphone iphone
works   "the approver allows the phone with the passkey"   tk --code "$PHCODE" allowphone iphone
says    "now the phone is told of the request, as asked"   "$ID key fleet on box,box2 as $ME for 1m0s, asked by mac: before a passkey allowed the phone" tp list
says    "the console says who allowed it"                  "allowed by tester" "$SK" admin phone list
if [ -z "${TK_NOBOX:-}" ]; then
  says    "a key kept only with passkeys is not ready for it yet" "not ready" tp list
  refused "so the phone cannot approve this one"           tp approve "$ID"
fi
works   "the Mac accepts the phone, by its code"           accept_all
says    "trust list shows the phone's code"                "$PHCODE" trust list
says    "status says Face ID on the phone unlocks here"    "Face ID on iphone $PHCODE" "$SK" status
works   "a passkey approves this one"                      tk approve "$ID"
wait "$REQ_PID"
if [ -z "${TK_NOBOX:-}" ]; then
  if until_ok 10 state_key "assert 'iphone' in k['phone_copies']"; then ok "while unlocked, the agent locked a copy of the new half to the phone"; else bad "no copy for the phone"; tail -3 "$W/agent.log"; fi
  says    "the audit log says the phone got a copy"        '"phones":["iphone"]' cat "$W/state/audit.log"
fi
"$SK" lock fleet >/dev/null
# The app asks to be told when a request waits: it says where Apple reaches this phone.
works   "the app says where Apple reaches the phone"       tp push "$(printf 'ab%.0s' $(seq 32))"
says    "the console says the phone is told of requests"   "told when a request waits" "$SK" admin phone list
unlock fleet --for 1m --reason "approved with Face ID" || exit 1
says    "the next request is ready for the phone"          "approved with Face ID (ready)" tp list
if [ "$RELAY" != off ]; then
  if until_ok 5 grep -qF '"body":"A request is waiting for your approval."' "$W/apple.jsonl"; then ok "the relay has Apple tell the phone that a request waits"
  else bad "no notification reached the stand-in for Apple"; tail -3 "$W/serve.log" "$W/relay.log"; fi
  # Not the key, the reason, the phone's name, the user or the request's id. (The servers are
  # box and box2, which Apple's own "sandbox" would match.)
  if grep -qE "fleet|approved with|iphone|$ME|$ID" "$W/apple.jsonl"; then bad "the notification says something of the request"; cat "$W/apple.jsonl"
  else ok "in the relay's fixed words, with nothing of the request"; fi
  says  "notify lists the app on the phone"                "the SecondKey app on iphone" "$SK" notify
fi
refused "Face ID's signature to deny does not approve"     tp forge "$ID"
works   "ssh is still refused"                             denied
works   "the phone approves with Face ID"                  tp approve "$ID"
wait "$REQ_PID"
says    "unlock reports the key unlocked"                  "is unlocked for" cat "$W/unlock.out"
prints  "and ssh logs in"                                  "$ME" login id -un
says    "the audit log says Face ID on the phone approved" '"approver":"Face ID on iphone"' cat "$W/state/audit.log"
says    "with the phone's code and its signature"          "\"face_id\":\"$PHCODE\"" cat "$W/state/audit.log"
says    "the first page says who approved"                 "Face ID on iphone" page /
says    "the phone reads the keys, and sees fleet unlocked by its Face ID until a time" "; unlocked by Face ID on iphone until " tp keys fleet
says    "the phone reads Activity, and finds the unlock it approved" "$ID key fleet on box,box2 by mac: live, decided by Face ID on iphone (approved with Face ID)" tp activity
# A lock from the phone is a tap, with no Face ID: the broker ends the unlock, and the Mac's agent
# locks the key at its next sync with the broker, every five seconds.
LOCK_AT=$(date +%s)
says    "the phone locks fleet with a tap, no Face ID"     "locked fleet on mac: 1 unlocks ended" tp lock fleet
if until_ok 10 locked; then ok "the Mac locks the key within ten seconds ($(( $(date +%s) - LOCK_AT ))s)"; else bad "the Mac still holds the key ten seconds after the phone locked it"; tail -3 "$W/agent.log"; fi
works   "a login with that key is then refused"            denied
says    "the agent's log says the broker no longer lists it" "the broker no longer lists the grant" cat "$W/agent.log"
says    "the audit log names the phone that locked it"     '"face_id":false,"grants":["'"$ID"'"],"key":"fleet","phone":"iphone"' cat "$W/state/audit.log"
says    "and the unlock as ended by a tap on it"           '"by":"a tap on iphone","grant":"'"$ID"'","phone":"iphone"' cat "$W/state/audit.log"
says    "the Activity page says who locked it"             "revoked by a tap on iphone" page /activity
says    "and then sees it locked"                          "fleet on mac: ready, this phone can approve it on box,box2 as $ME; locked" tp keys fleet
if [ "$RELAY" != off ]; then
  # Once nothing waits, the app's notification is replaced, quietly, under the same collapse id.
  if until_ok 10 grep -qF '"body":"The request was answered, withdrawn or expired.","collapse":"request","level":"passive"' "$W/apple.jsonl"; then ok "once no unlock waits, the relay quietly takes the phone's notification back"
  else bad "the notification of the unlock was not taken back"; tail -3 "$W/apple.jsonl" "$W/serve.log"; fi
  # A new key that waits to be confirmed is announced too, once a minute at most: the minute
  # since fleet was made must be over, or this one would not be.
  wait_s=$(( FLEET_MADE + 61 - $(date +%s) )); if [ "$wait_s" -gt 0 ]; then sleep "$wait_s"; fi
  works "a key that signs files goes in the policy"        "$SK" admin key add notekey --sign e2e-note
  works "the agent makes it, and it waits to be confirmed" "$SK" key create notekey
  NOTECODE=$(sed -n '/code to compare/{n;n;s/^ *//p;}' "$W/out")
  says  "the phone's list says a key waits"                "1 key waits to be confirmed" tp list
  if until_ok 5 grep -qF '"body":"A new key is waiting to be confirmed. Compare its code at the Mac."' "$W/apple.jsonl"; then ok "the relay has Apple tell the phone that a new key waits"
  else bad "no notification of the new key reached the stand-in for Apple"; tail -3 "$W/serve.log" "$W/relay.log"; fi
  if grep -qF -e notekey -e e2e-note -e "${NOTECODE:-notekey}" "$W/apple.jsonl"; then bad "the notification says something of the key"; cat "$W/apple.jsonl"
  else ok "in the relay's fixed words, with nothing of the key"; fi
  works "the key is deleted"                               "$SK" key delete notekey
  works "and taken out of the policy"                      "$SK" admin key remove notekey
  if until_ok 10 grep -qF '"body":"The new key was confirmed or deleted.","collapse":"key","level":"passive"' "$W/apple.jsonl"; then ok "once no key waits, the new key's notification is taken back too"
  else bad "the notification of the new key was not taken back"; tail -3 "$W/apple.jsonl" "$W/serve.log"; fi
  # A login with the key while it was locked, in the server's own log, found at the next unlock.
  FUT=$(date -u -v+5M +%Y-%m-%dT%H:%M:%S+0000)
  printf '%s box sshd[2]: Accepted publickey for %s from 127.0.0.1 port 6 ssh2: ECDSA %s\n' "$FUT" "$ME" "$FP" >> "$W/sshd/auth.$SSHD_PORT.log"
  unlock fleet --for 1m --reason "reading the logs for the phone" || exit 1
  tk approve "$ID" >/dev/null; wait "$REQ_PID"
  if until_ok 40 grep -qF '"body":"A key was used when it was not unlocked. Open SecondKey to see."' "$W/apple.jsonl"; then ok "a login without an unlock reaches the phone in the relay's words"
  else bad "no notification of the login without an unlock reached the stand-in for Apple"; tail -3 "$W/serve.log" "$W/agent.log"; fi
  # (Not "box" alone: Apple's own "sandbox" has it.)
  if grep -F '"collapse":"finding"' "$W/apple.jsonl" | grep -qE "fleet|$ME|127\.0\.0\.1|\"box|box2"; then bad "the notification says something of the login"; cat "$W/apple.jsonl"
  else ok "with nothing of the login"; fi
  says  "the phone's list says one stands, and nothing of it" "1 login without an unlock" tp list
  FID=$(tk get / | sed -n 's/.*card alert" data-card data-id="\([0-9a-f]*\)".*/\1/p' | head -1)
  works "the approver dismisses it with a passkey"         tk dismiss "$FID"
  refused "then the phone's list no longer counts it"      sh -c "'$BIN/testphone' --phone '$W/testphone.json' list | grep -q 'without an unlock'"
  refused "news is not taken back"                         grep -qF '"collapse":"finding","level":"passive"' "$W/apple.jsonl"
  "$SK" lock fleet >/dev/null
  # A phone that cannot reach the Mac's own address, as one with no Tailscale: every call of
  # tpr goes to the relay, which runs here in Node, and the address it has for the Mac is dead.
  tpr() { "$BIN/testphone" --phone "$W/testphone.json" --relay --url http://127.0.0.1:9 "$@"; }
  says  "the phone is told of the way through the relay"   "relay $RELAY mailbox" tp status
  if until_ok 10 tpr status; then ok "through the relay alone, the phone reaches the Mac"; else bad "no call got through the relay"; tpr status; tail -3 "$W/serve.log" "$W/relay.log"; fi
  refused "the Mac's own address is indeed dead for it"    "$BIN/testphone" --phone "$W/testphone.json" --url http://127.0.0.1:9 status
  if until_ok 10 sh -c "'$SK' admin phone list | grep -qF 'Through the relay: connected'"; then ok "the console says the relay is connected"; else bad "the console does not say the relay is connected"; "$SK" admin phone list; fi
  unlock fleet --for 1m --reason "approved through the relay" || exit 1
  says  "the phone is told of a request there"             "approved through the relay (ready)" tpr list
  works "and approves it with Face ID there"               tpr approve "$ID"
  wait "$REQ_PID"
  says  "unlock reports the key unlocked"                  "is unlocked for" cat "$W/unlock.out"
  prints "and ssh logs in"                                 "$ME" login id -un
  says  "through the relay, the phone reads the key unlocked, with its time" "; unlocked by Face ID on iphone until " tpr keys fleet
  says  "and the Activity of that key, with the unlock it approved" "$ID key fleet on box,box2 by mac: live, decided by Face ID on iphone (approved through the relay)" tpr --key fleet activity
  says  "through the relay, the phone locks it with a tap" "locked fleet on mac: 1 unlocks ended" tpr lock fleet
  if until_ok 10 locked; then ok "and the Mac locks the key within ten seconds"; else bad "the Mac still holds the key after the phone locked it through the relay"; tail -3 "$W/agent.log"; fi
  works "a login with it is refused"                       denied
  if grep -qE "fleet|approved through|iphone|$ME" "$W/relay.log"; then bad "the relay wrote something of a call"; cat "$W/relay.log"; else ok "the relay learnt nothing of the request it carried"; fi
  says  "the console turns the way through the relay off"  "no longer connects to the relay" "$SK" admin phone reach off
  if until_fails 10 tpr status; then ok "then the relay carries nothing to this Mac"; else bad "a call still got through the relay"; fi
  says  "the phone still reaches the Mac at its own address, and is told the other way is gone" "no relay" tp status
  says  "the console says it is off"                       "Through the relay: off" "$SK" admin phone list
  says  "and on again"                                     "reaches this Mac through the relay" "$SK" admin phone reach on
  says  "the phone is told of it again"                    "relay $RELAY mailbox" tp status
  if until_ok 10 tpr status; then ok "and reaches the Mac through the relay again"; else bad "no call got through the relay after it was turned on again"; tail -3 "$W/serve.log"; fi
fi
if [ -z "${TK_NOBOX:-}" ]; then
  # More phones. A key kept only with passkeys gets a phone's copy only while the agent has its
  # half: at once if the key is unlocked when the phone comes, else at its next unlock, which
  # `secondkey phone ready` asks for, key by key.
  pair_phone() { # NAME FILE: pairs, has the passkey allow it and the Mac accept it
    local link code
    link=$("$SK" admin phone add "$1" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["link"])')
    code=$("$BIN/testphone" --phone "$2" pair "$link" 2>"$W/err") && tk --code "$code" allowphone "$1" >/dev/null && accept_all
  }
  unlock fleet --for 2m --reason "unlocked while a phone is added" || exit 1
  tk approve "$ID" >/dev/null; wait "$REQ_PID"
  works "a second phone is paired, allowed and accepted while the key is unlocked" pair_phone ipad "$W/testphone-ipad.json"
  if until_ok 20 state_key "assert 'ipad' in k['phone_copies']"; then ok "the unlocked key gets that phone's copy at once, with no new approval"; else bad "no copy for a phone added while the key was unlocked"; tail -3 "$W/agent.log"; fi
  "$SK" lock fleet >/dev/null
  works "a third phone is paired, allowed and accepted while the key is locked" pair_phone iphone2 "$W/testphone-iphone2.json"
  says  "the console says which key it cannot approve yet" "It cannot approve 1 key yet: fleet" "$SK" admin phone list
  says  "status says so at the key, and how to change it" "the iPhone iphone2 cannot approve it yet" "$SK" status
  "$SK" phone ready >"$W/ready.out" 2>&1 & READY_PID=$!
  ID=; for _ in $(seq 50); do ID=$(pending_id); [ -n "$ID" ] && break; sleep 0.2; done
  says  "secondkey phone ready asks an unlock of that key, for a minute, and says what for" "secondkey phone ready" "$SK" admin pending
  says  "the phone it is for cannot approve that one, and is told where the passkey step works" "needs the Mac's network" "$BIN/testphone" --phone "$W/testphone-iphone2.json" approve "$ID"
  works "a passkey approves it" tk approve "$ID"
  wait "$READY_PID"
  prints "the command ends well" "0" echo $?
  says  "and says the phone can approve the key now" "done: the iPhone can approve it now" cat "$W/ready.out"
  works "the phone holds its copy" state_key "assert 'iphone2' in k['phone_copies']"
  works "and the key is locked again" denied
  says  "a second run finds nothing to do" "Nothing to do" "$SK" phone ready
  "$SK" admin phone remove ipad >/dev/null; "$SK" admin phone remove iphone2 >/dev/null; accept_all
fi
# Fewer servers with Face ID: the Mac reads them from the text the phone signed, as from a passkey.
approved_hosts() { python3 -c "import json
for l in open('$W/state/audit.log'):
    e = json.loads(l)['entry']
    if e['event'] == 'approved' and e['data'].get('request') == '$1': print(','.join(e['data'].get('hosts', [])))"; }
unlock fleet --for 1m --reason "Face ID on one server" || exit 1
refused "the phone cannot approve a server that was not asked" tp --hosts box,vm9 approve "$ID"
works   "the phone approves with Face ID for box only"     tp --hosts box approve "$ID"
wait "$REQ_PID"
prints  "ssh to the server the phone approved works"       "$ME" login id -un
says    "ssh to the key's other server is refused"         "Permission denied" "${SSH[@]}" box2 true
prints  "the audit log names only the server granted"      "box" approved_hosts "$ID"
says    "status names the limit"                           "only for box" "$SK" status
says    "Activity says the phone gave it for box only"     "Approved for box only, of 2 servers asked" page /activity
"$SK" lock fleet >/dev/null
# For any program, so that no other request here is one that was denied before.
unlock fleet --scope any --for 1m --reason "denied with Face ID" || exit 1
works   "the phone denies with Face ID"                    tp deny "$ID"
wait "$REQ_PID"
prints  "a denied unlock exits with status 3"              "3" echo $?
works   "and the key stays locked"                         denied
works   "the app turns its notifications off"              tp push off
says    "and the console says the phone is not told"       "not told of requests" "$SK" admin phone list
# The Mac takes nobody's word: a phone the broker has, and this Mac's list has not, unlocks nothing.
works   "the phone is taken off the Mac's own list"        accept_passkeys
unlock fleet --for 1m --reason "a phone this Mac does not accept" || exit 1
works   "the broker takes the phone's approval"            tp approve "$ID"
wait "$REQ_PID"
says    "the Mac refuses it: the phone is not on its list" "Face ID on an iPhone, that this Mac does not accept" cat "$W/unlock.out"
works   "and ssh is refused"                               denied
if until_ok 5 grep -q '"reason":"unknown"' "$W/state/audit.log"; then ok "the audit log says the Mac refused, and why"; else bad "no unlock_refused for the phone in the audit log"; tail -3 "$W/agent.log"; fi
says    "the console takes the phone away"                 "approves nothing at this broker any more" "$SK" admin phone remove iphone
refused "after that its calls are refused"                 tp status
says    "and no phone is paired"                           "No phone is paired" "$SK" admin phone list

section "Deny, lock and limits"
unlock fleet --reason "to be denied" || exit 1
tk deny "$ID" >/dev/null; wait "$REQ_PID"
prints  "a denied unlock exits with status 3"              "3" echo $?
works   "a denied key stays locked"                        denied
says    "an identical request is refused for an hour"      "denied in the last hour" "$SK" unlock fleet --reason "to be denied"
says    "an unlock longer than the policy allows is refused" "at most 10m" "$SK" unlock fleet --for 1h
tk --keyname fleet --for 5m open >/dev/null
until_ok 15 login true
works   "unlocked again through an opened grant"           login true
works   "secondkey lock forgets the secret at once"        "$SK" lock fleet
works   "ssh is refused right after lock"                  denied
sleep 12
works   "a locked opened grant is not picked up again"     denied

section "Things that must not work"
says    "release takes only a grant's id"                  "is not a grant id" env SECONDKEY_HOME="$AH" "$SK" release ..
says    "and not a path to the keys"                       "is not a grant id" env SECONDKEY_HOME="$AH" "$SK" release ../keys
works   "the wrapped key is still there"                   test -s "$AH/keys/fleet.blob"
OTHER=$(python3 -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())")
cp "$AH/config.toml" "$W/config.bak"
kill "$AGENT_PID"; wait "$AGENT_PID" 2>/dev/null
sed -i '' "s|^signer_box.*|signer_box = \"$OTHER\"|" "$AH/config.toml"
start_agent
says    "a broker box key other than the pinned one is refused" "not the one pinned" env PATH="$W/fakessh:$PATH" "$SK" key rotate fleet
kill "$AGENT_PID"; wait "$AGENT_PID" 2>/dev/null
cp "$W/config.bak" "$AH/config.toml"
start_agent
policy '
[[rule]]
agent   = "mac"
hosts   = "box"
user    = "root"
modes   = ["key"]
max_ttl = "5m"'
says    "the validator refuses key as a rule mode"         "every unlock needs an approval" "$SK" admin check-policy
policy
says    "the signer reloads the policy on request"         "policy reloaded" "$SK" admin reload
policy '
[[key]]
name    = "spare"
agent   = "mac"
hosts   = "box"
users   = ["'"$ME"'"]
max_ttl = "10m"'
"$SK" admin reload >/dev/null
says    "a key declared and never made offers removal"     'data-act="remove_key" data-id="spare"' page /
works   "the approver removes it with a passkey"           tk rmkey spare
refused "it is gone from the policy file"                  grep -q '"spare"' "$W/policy.toml"
says    "a key made on the Mac is not removed from the pages" "removed there" tk rmkey fleet
policy
"$SK" admin reload >/dev/null
says    "allow-from adds an address for certificates"      "now also allow 192.0.2.7" "$SK" admin agent allow-from 192.0.2.7
refused "and the key's line still names none"              sh -c '"$1" admin key line fleet | grep -q from=' _ "$SK"
says    "an address the list has already changes nothing"  "nothing to change" "$SK" admin agent allow-from 192.0.2.7
says    "what is not an address is refused"                "is not an IP address" "$SK" admin agent allow-from example.com
policy
"$SK" admin reload >/dev/null
says    "enrolment shows a QR code and the link"           "/enrol/" "$SK" admin approver add tester --no-wait
works   "the audit log chain is intact"                    "$SK" admin log verify

section "Keys from before the split"
# An older SecondKey kept the whole password: with the signer, or locked the first way to a
# passkey. Turn this key back into each, restart the signer, and unlock: it must still work, and
# be split at that unlock, with nothing changed on the server.
legacy() {
  "$SK" lock fleet >/dev/null 2>&1
  # An unlock opened from the page earlier would answer the next request at once; end it.
  for g in $("$SK" admin grants --json | python3 -c "import json,sys; print(' '.join(g['id'] for g in json.load(sys.stdin) if g.get('open')))"); do "$SK" admin revoke "$g" >/dev/null; done
  kill "$SIGNER_PID"; wait "$SIGNER_PID" 2>/dev/null
  works "the key is turned back into how $1 kept it"       tk legacy "$2" fleet "$W/state" "$AH"
  start_signer
}
convert() { # what the key is now, which form of password the broker holds
  unlock fleet --hosts box --for 1m --reason "unlock after the upgrade" || exit 1  # not the request denied above
  works   "$1 still unlocks"                               tk approve "$ID"
  wait "$REQ_PID"
  local before=$fail
  prints  "and ssh logs in"                                "$ME" login id -un
  [ "$fail" -gt "$before" ] && tail -25 "$W/agent.log" | sed 's/^/          /'
  if until_ok 10 test -s "$AH/keys/fleet.half"; then ok "at that unlock the agent split the password and kept its half"; else bad "the key was not split"; tail -3 "$W/agent.log"; fi
  until_ok 10 state_key "assert k.get('split')"
  works   "the broker now holds only a half"               state_key "assert k.get('split') $2"
  "$SK" lock fleet >/dev/null
}
if [ -z "${TK_NOBOX:-}" ]; then
  legacy "a SecondKey that handed it to a passkey" passkeys
  works   "it has only a first-way copy and no half on the Mac" state_key "assert not k.get('split') and not k.get('secret') and len(k['wrapped']) == 1"
  convert "a key handed to a passkey the first way" "and not k.get('secret') and len(k['wrapped']) == 2"
fi
legacy "a SecondKey whose signer kept it" signer
refused "the Mac has no half of it"                        test -e "$AH/keys/fleet.half"
works   "the broker's copy opens the chip alone, as before"   chip broker
convert "a key the signer kept whole" "and k.get('secret')"
refused "the broker's half alone no longer opens the chip"  chip broker
works   "with the agent's half it does"                      chip both

section "Taking a key off its servers, and not locking yourself out"
says    "uninstall goes to the server with your own ssh"   "box: ssh" env PATH="$W/fakessh:$PATH" "$SK" key uninstall fleet box --via myalias
says    "on a fresh connection, never a shared one"        "ControlPath=none" cat "$W/ssh.args"
says    "with a script that removes this Mac's line only"  "SECONDKEY_MARK='$("$SK" admin key line fleet | awk '{print $NF}')'" cat "$W/ssh.script"
says    "delete refuses when your own ssh cannot log in"   "was not deleted" env PATH="$W/fakessh:$PATH" FAKESSH_FAIL=1 "$SK" key delete fleet
works   "and the key is still there"                       test -s "$AH/keys/fleet.blob"
says    "rotate refuses when your own ssh cannot log in"   "was not rotated" env PATH="$W/fakessh:$PATH" FAKESSH_FAIL=1 "$SK" key rotate fleet
says    "and says how to go on"                            "secondkey key rotate fleet --force" env PATH="$W/fakessh:$PATH" FAKESSH_FAIL=1 "$SK" key rotate fleet
says    "--force is only for delete and rotate"            "usage: secondkey key" "$SK" key check fleet --force

section "Rotation"
works   "key rotate makes a new key"                       env PATH="$W/fakessh:$PATH" "$SK" key rotate fleet
FP2=$("$SK" key list | sed -n 's/.*\(SHA256:[^ ]*\).*/\1/p' | head -1)
if [ -n "$FP2" ] && [ "$FP2" != "$FP" ]; then ok "the fingerprint changed"; else bad "the fingerprint did not change"; fi
says    "the new key waits for confirmation again"         "waiting for an approver" "$SK" key list
says    "the administrator's step is for root alone"       "an administrator's step" "$SK" agent-admin delete fleet
works   "delete removes it here and on the broker"         "$SK" key delete fleet
refused "the wrapped key is gone"                          test -e "$AH/keys/fleet.blob"
refused "ssh no longer knows the key's hosts"              grep -q "Host box" "$W/home/ssh_config"

section "Bringing servers in from an ssh config"
# A config of the person's, in the test's folder, and a home of its own, so that nothing of this
# Mac's ~/.ssh is read or changed. 198.51.100.7 is an address no machine has.
mkdir -p "$W/importhome/.ssh"
cat > "$W/import.conf" <<EOF
Host imp1 imp1-alt
  HostName 198.51.100.7
  User $(id -un)
Host imp-jumped
  HostName 198.51.100.8
  ProxyJump imp1
EOF
says    "import lists the servers of an ssh config"        '"alias": "imp1"' "$SK" import --list --config "$W/import.conf"
says    "with a key proposed for each"                     '"suggest": "imp1"' "$SK" import --list --config "$W/import.conf"
says    "and says which sit behind a jump host"            '"jump": "proxyjump imp1"' "$SK" import --list --config "$W/import.conf"
says    "--fast reads the text alone, to the same result"  '"address": "198.51.100.7"' "$SK" import --list --fast --config "$W/import.conf"
refused "--only asks ssh about the chosen entries only"    grep -q imp-jumped <("$SK" import --list --only imp1 --config "$W/import.conf")
printf '{"keys": [{"name": "imp", "users": ["%s"], "servers": [{"name": "imp1", "address": "198.51.100.7", "port": 22, "rename": true, "file": "%s"}]}]}\n' \
  "$(id -un)" "$W/import.conf" > "$W/import-plan.json"
sed 's/"imp"/"imp p"/' "$W/import-plan.json" > "$W/bad-plan.json"
says    "a plan with a bad name is refused"                "is not a key name" "$SK" admin key import "$W/bad-plan.json"
works   "admin key import puts the plan in the policy"     "$SK" admin key import "$W/import-plan.json"
says    "the broker lists the new key, not made yet"       "key imp  declared in the policy, not created yet" "$SK" key list
works   "import --keys has the agent make it"              "$SK" import --plan "$W/import-plan.json" --keys
if [ -z "${TK_NOBOX:-}" ]; then
  works   "the approver confirms it, keeping its half with the passkeys" tk -keep passkeys confirm imp
  works   "the broker has that half only as a copy locked to the passkey" state_key_named imp "assert not k.get('secret') and len(k.get('wrapped', {})) == 1"
  says    "and the Mac says so"                              "halves: here and only with your passkeys" sh -c "'$SK' key list | grep '^key imp '"
else
  says    "a passkey that cannot hold a password confirms nothing for the passkeys" "cannot hold a password" tk -keep passkeys confirm imp
  works   "the approver confirms it, keeping its half with the broker" tk -keep broker confirm imp
fi
says    "import --install puts it on through the person's own entry" "imp1 (key imp), through ssh imp1-old" \
                                                           env HOME="$W/importhome" PATH="$W/fakessh:$PATH" "$SK" import --plan "$W/import-plan.json" --install
says    "the entry is renamed, its other name kept"        "Host imp1-old imp1-alt" cat "$W/import.conf"
works   "with a copy of the config as it was"              sh -c "ls '$W'/import.conf.before-import-* >/dev/null"
says    "ssh went through the renamed entry"               "imp1-old" cat "$W/ssh.args"
says    "and ~/.ssh/config now sends SecondKey's servers through it" "Include $W/home/ssh_config" cat "$W/importhome/.ssh/config"
says    "servers shows the server with its key"            "imp1  198.51.100.7  key imp" "$SK" servers --config "$W/import.conf"
says    "and the person's renamed entry, file and line"    "import.conf:1 as imp1-old" "$SK" servers --config "$W/import.conf"
says    "a second run does not rename it again"            "through ssh imp1-old" \
                                                           env HOME="$W/importhome" PATH="$W/fakessh:$PATH" "$SK" import --plan "$W/import-plan.json" --install

# A server typed in by hand, added to the key that exists: no entry to rename or go through.
printf '{"keys": [{"name": "imp", "users": ["%s"], "servers": [{"name": "imp2", "address": "198.51.100.9", "port": 2200}]}]}\n' \
  "$(id -un)" > "$W/typed-plan.json"
works   "a typed-in server is added to an existing key"    "$SK" admin key import "$W/typed-plan.json"
says    "the key now opens both, with no new key to confirm" "key imp  locked, on 2 host(s)" "$SK" key list
says    "it is put on directly, not through an entry"      "imp2 (key imp):" \
                                                           env HOME="$W/importhome" PATH="$W/fakessh:$PATH" "$SK" import --plan "$W/typed-plan.json" --install
says    "logging in at its address and port"               "198.51.100.9" cat "$W/ssh.args"
says    "remove-server refuses when your own ssh cannot log in" "imp2 was not taken out of key imp" env PATH="$W/fakessh:$PATH" FAKESSH_FAIL=1 "$SK" key remove-server imp imp2
says    "and says how to go on"                            "secondkey key remove-server imp imp2 --force" env PATH="$W/fakessh:$PATH" FAKESSH_FAIL=1 "$SK" key remove-server imp imp2
works   "the server is still the key's"                    grep -q imp2 "$W/policy.toml"
says    "remove-server takes the key's line off first, then asks for an administrator" "admin key remove-server imp imp2" \
                                                           env HOME="$W/importhome" PATH="$W/fakessh:$PATH" "$SK" key remove-server imp imp2
says    "with the script that removes this Mac's line only" "SECONDKEY_MARK='$("$SK" admin key line imp | awk '{print $NF}')'" cat "$W/ssh.script"
says    "at the server's own address and port"             "198.51.100.9" cat "$W/ssh.args"
says    "admin key remove-server takes it out of the key and the policy" "and out of the policy" "$SK" admin key remove-server imp imp2
says    "the key opens one server now"                     "key imp  locked, on 1 host(s)" "$SK" key list
refused "the policy names it no more"                      grep -q imp2 "$W/policy.toml"
refused "nor does SecondKey's ssh_config"                  grep -q imp2 "$W/home/ssh_config"
says    "the last server is not taken out"                 "last server of key imp" "$SK" key remove-server imp imp1
says    "by root neither"                                  "last server of key imp" "$SK" admin key remove-server imp imp1
works   "the approver adds a server to the key on the page" tk --keyname imp addhosts "imp3 198.51.100.10"
says    "remove-server takes its line off and sends you to the page" "Take it out there" \
                                                           env HOME="$W/importhome" PATH="$W/fakessh:$PATH" "$SK" key remove-server imp imp3
says    "root cannot take out a server added on the pages" "removed there" "$SK" admin key remove-server imp imp3
works   "the approver takes it out on the page"            tk --keyname imp rmhost imp3

section "Giving a server a key of its own"
printf '{"keys": [{"name": "imp", "users": ["%s"], "servers": [{"name": "imp4", "address": "198.51.100.11", "port": 22}]}]}\n' \
  "$(id -un)" > "$W/move-plan.json"
works   "a second server for the key, to move"             "$SK" admin key import "$W/move-plan.json"
says    "move-server refuses when your own ssh cannot log in" "imp4 was not moved" env PATH="$W/fakessh:$PATH" FAKESSH_FAIL=1 "$SK" key move-server imp imp4
says    "and says how to go on"                            "secondkey key move-server imp imp4 --to imp4 --force" env PATH="$W/fakessh:$PATH" FAKESSH_FAIL=1 "$SK" key move-server imp imp4
says    "the server is still the key's"                    "key imp  locked, on 2 host(s)" "$SK" key list
says    "a server is not moved to the key it is on"        "already a server of key imp" "$SK" key move-server imp imp4 --to imp
says    "root refuses a key the policy lacks"              "no key called" "$SK" admin key move-server nosuch imp4 imp9
says    "move-server takes the old key's line off first, then asks for an administrator" "admin key move-server imp imp4 imp4" \
                                                           env HOME="$W/importhome" PATH="$W/fakessh:$PATH" "$SK" key move-server imp imp4
says    "with the script that removes the old key's line only" "SECONDKEY_MARK='$("$SK" admin key line imp | awk '{print $NF}')'" cat "$W/ssh.script"
says    "admin key move-server gives the server a new key, as the same users" "to a new key, imp4, with the same users" \
                                                           "$SK" admin key move-server imp imp4 imp4
says    "the old key opens one server now"                 "key imp  locked, on 1 host(s)" "$SK" key list
says    "the new key is declared, not made yet"            "key imp4  declared in the policy, not created yet" "$SK" key list
says    "run again, it makes the new key and asks for a confirmation" "Confirm key imp4 on the approval site" \
                                                           env HOME="$W/importhome" PATH="$W/fakessh:$PATH" "$SK" key move-server imp imp4
works   "the approver confirms it"                         tk -keep broker confirm imp4
says    "run again, it puts the new key on the server"     "imp4 now opens with key imp4, and no longer with imp" \
                                                           env HOME="$W/importhome" PATH="$W/fakessh:$PATH" "$SK" key move-server imp imp4
says    "with the new key's line"                          "$("$SK" admin key line imp4)" cat "$W/ssh.script"
says    "at the server's own address"                      "198.51.100.11" cat "$W/ssh.args"
says    "ssh's config offers the new key for the server"   "keys/imp4.pub" sh -c "sed -n '/^Host imp4\$/,/^Host /p' '$W/home/ssh_config'"
refused "and the old one no more"                           sh -c "sed -n '/^Host imp4\$/,/^Host /p' '$W/home/ssh_config' | grep -qF keys/imp.pub"
says    "a key's only server gets no new key: rotate replaces the key" "secondkey key rotate imp" "$SK" key move-server imp imp1
says    "by root neither"                                  "only server of key imp" "$SK" admin key move-server imp imp1 imp1
says    "a key's only server can go to a key that exists"  "admin key move-server imp4 imp4 imp" \
                                                           env HOME="$W/importhome" PATH="$W/fakessh:$PATH" "$SK" key move-server imp4 imp4 --to imp
says    "with the old key's line off it first"             "SECONDKEY_MARK='$("$SK" admin key line imp4 | awk '{print $NF}')'" cat "$W/ssh.script"
says    "root moves it, and the old key leaves the policy" "had no other server, so it is out of the policy" \
                                                           "$SK" admin key move-server imp4 imp4 imp
refused "the old key is not in the policy any more"         sh -c "'$SK' admin key list | grep -q '^imp4 '"
says    "run again, it puts the key on the server"         "imp4 now opens with key imp, and no longer with imp4" \
                                                           env HOME="$W/importhome" PATH="$W/fakessh:$PATH" "$SK" key move-server imp4 imp4 --to imp
says    "with that key's line"                             "$("$SK" admin key line imp)" cat "$W/ssh.script"
refused "and the old key is gone from this Mac"            sh -c "'$SK' key list | grep -q '^key imp4 '"
says    "the key opens both servers"                       "key imp  locked, on 2 host(s)" "$SK" key list

section "A name for this Mac"
says    "with no name, it says how it is shown"            "no name of its own" "$SK" name
says    "it is named"                                      "is now called Office Mac" "$SK" name Office Mac
says    "the name is kept, beside its name in the policy"  "Office Mac (" "$SK" name
refused "a name of two lines is refused"                   "$SK" name "$(printf 'two\nlines')"
says    "and the name stays"                               "Office Mac (" "$SK" name
works   "the name is taken away"                           "$SK" name --clear
says    "and it is shown by its name in the policy again"  "no name of its own" "$SK" name

section "A key for git asks for itself when it is used"
# gitbox is a port nothing listens on: the agent asks the broker before any server is reached,
# and agent_sign.py stands in for ssh after a git host said yes to the key.
printf '{"keys": [{"name": "gitkey", "users": ["git"], "servers": [{"name": "gitbox", "address": "127.0.0.1", "port": %d}]}]}\n' \
  "$((SSHD_PORT + 7))" > "$W/git-plan.json"
works   "a key for a git host goes in the policy"          "$SK" admin key import "$W/git-plan.json"
works   "the agent makes it"                               "$SK" import --plan "$W/git-plan.json" --keys
# A phone a passkey allowed before the key goes to the passkeys: the signer still holds the half
# at that moment, and locks a copy to the phone in the same step.
if [ -z "${TK_NOBOX:-}" ]; then
  cp "$AH/approvers.json" "$W/approvers.before-gitphone"
  works "a phone is paired, allowed and accepted before the key is confirmed" pair_phone gitphone "$W/testphone-git.json"
  says  "the phone's list says one key waits to be confirmed, and nothing of it" "1 key waits to be confirmed" "$BIN/testphone" --phone "$W/testphone-git.json" list
fi
if [ -z "${TK_NOBOX:-}" ]; then
  works "the approver confirms it, keeping its half with the passkeys" tk -keep passkeys confirm gitkey
  refused "once it is confirmed, the list says no key waits" sh -c "'$BIN/testphone' --phone '$W/testphone-git.json' list | grep -q 'to be confirmed'"
  works "a key confirmed for the passkeys gives the allowed phone its copy at once" state_key_named gitkey "assert 'gitphone' in k['phone_copies']"
  says  "and the audit log says so"                        '"phones":["gitphone"]' cat "$W/state/audit.log"
else
  works "the approver confirms it"                         tk confirm gitkey
fi
says    "the user of a key for git does not change"        "for git hosts" "$SK" key users gitkey root
says    "by root neither"                                  "for git hosts" "$SK" admin key users gitkey root
until_ok 10 sh -c "'$SK' key list | grep -q '^key gitkey  locked'"
says    "it is listed as locked, saying that using it asks" "key gitkey is locked; using it asks" identities
python3 ./agent_sign.py login git gitkey >"$W/git1.out" 2>&1 & G1=$!
python3 ./agent_sign.py login git gitkey >"$W/git2.out" 2>&1 & G2=$!
ID=; for _ in $(seq 50); do ID=$(pending_id); [ -n "$ID" ] && break; sleep 0.2; done
sleep 1
prints  "two logins at once with the key locked make one request" "1" sh -c "'$SK' admin pending --json | grep -c '\"key\": \"gitkey\"'"
says    "the request says the Mac asked, not an agent"     "This Mac asked by itself" "$SK" admin pending
says    "and is for the app the logins came from, or the program" '"scope": "' "$SK" admin pending --json
if [ -z "${TK_NOBOX:-}" ]; then
  # The key's first unlock ever: no passkey has approved one, and Face ID is enough.
  works "the phone approves the key's first unlock with Face ID" "$BIN/testphone" --phone "$W/testphone-git.json" approve "$ID"
else
  works "the approver approves it"                         tk approve "$ID"
fi
if wait "$G1" && wait "$G2"; then ok "both logins waited and were signed"; else bad "a login was not signed after the approval"; cat "$W/git1.out" "$W/git2.out"; fi
if [ -z "${TK_NOBOX:-}" ]; then
  "$SK" admin phone remove gitphone >/dev/null; mv "$W/approvers.before-gitphone" "$AH/approvers.json"
fi
works   "the next login is signed with no new request"     python3 ./agent_sign.py login git gitkey
prints  "and none waits"                                   "" pending_id
works   "the key is locked again"                          "$SK" lock gitkey
python3 ./agent_sign.py login git gitkey >"$W/git3.out" 2>&1 & G3=$!
ID=; for _ in $(seq 50); do ID=$(pending_id); [ -n "$ID" ] && break; sleep 0.2; done
works   "the approver denies the next request"              tk deny "$ID"
if wait "$G3"; then bad "a denied login was signed"; else ok "the login that waited is refused"; fi
refused "right after a denial a login is refused"          python3 ./agent_sign.py login git gitkey
prints  "without asking again"                             "" pending_id
says    "and the agent says how to ask now"                "secondkey unlock gitkey" cat "$W/agent.log"
refused "a server key is not asked for when used locked"   python3 ./agent_sign.py login git fleet
prints  "no request is made for it"                        "" pending_id

section "A key for an AWS account"
# fake_sts.py stands in for AWS. The access key is one of AWS's own documentation examples.
AWS_ID=AKIAEXAMPLEEXAMPLE00 AWS_SECRET='the/secret+access/key'
python3 ./fake_sts.py "$STS_PORT" "$W/sts.log" & PIDS+=($!)
until_ok 5 nc -z 127.0.0.1 "$STS_PORT" || echo "the stand-in for AWS did not start"
works   "a key for an AWS account goes in the policy"      "$SK" admin key add awskey --aws 111122223333
says    "the user of a key for AWS does not change"        "for AWS account" "$SK" key users awskey root
says    "by root neither"                                  "for an AWS account" "$SK" admin key users awskey root
refused "an account number that is none is not taken"      "$SK" admin key add awskey2 --aws 1234
says    "it is listed as for the account"                  "for AWS account 111122223333" "$SK" key list
refused "an access key of another account is not taken for it" sh -c "printf 'AKIAOTHERACCOUNT0000\\nx\\n' | '$SK' aws add awskey"
refused "nor one that AWS does not know"                   sh -c "printf 'AKIAUNKNOWNKEY000000\\nx\\n' | '$SK' aws add awskey"
printf '%s\n%s\n' "$AWS_ID" "$AWS_SECRET" | "$SK" aws add awskey --region eu-central-1 >"$W/aws-add.out" 2>&1 & ADD=$!
until_ok 10 sh -c "'$SK' key list | grep -q '^key awskey  waiting'"
works   "the approver confirms the key"                    tk confirm awskey
if wait "$ADD"; then ok "the access key is stored under it"; else bad "the access key was not stored"; sed 's/^/          /' "$W/aws-add.out"; fi
says    "AWS was asked whose access key it is, in the region named" "GetCallerIdentity $AWS_ID sts.eu-central-1.amazonaws.com" cat "$W/sts.log"
says    "the person is told which lines make aws ask SecondKey" "credential_process = " cat "$W/aws-add.out"
says    "and what it does not do"                          "a copy" cat "$W/aws-add.out"
refused "the secret is in no file of the agent's or the person's" grep -rqF -- "$AWS_SECRET" "$AH" "$W/home"
says    "key list says what the key keeps"                 "keeps the access key $AWS_ID of arn:aws:iam::111122223333:user/tester" "$SK" key list
refused "the key is not offered to ssh"                    sh -c "SSH_AUTH_SOCK='$SECONDKEY_AGENT_SOCK' ssh-add -l | grep -q awskey"
refused "ssh's configuration does not name the account"    grep -q 'aws-111122223333' "$W/home/ssh_config"
says    "nothing is installed on a server for it"          "not for servers" "$SK" key install awskey
says    "the first page says what it opens"                "Opens AWS account 111122223333" page /
unlock awskey --for 20m --reason "list the buckets"
says    "the request on the phone is for AWS credentials"  "<b>AWS credentials</b> for account <b>111122223333</b>" page /
works   "the approver approves with the passkey"           tk approve "$ID"
wait "$REQ_PID"
says    "unlocked, aws gets credentials that end by themselves" '"SessionToken":"a-session-token"' "$SK" aws credentials awskey
refused "and never the access key itself"                  grep -qF -- "$AWS_SECRET" "$W/out"
says    "AWS was asked for them to the unlock's end"       "GetSessionToken $AWS_ID sts.eu-central-1.amazonaws.com 1" cat "$W/sts.log"
works   "asked again, the program gets the same ones"      "$SK" aws credentials awskey
prints  "and AWS is asked once for the unlock"             "1" grep -c GetSessionToken "$W/sts.log"
until_ok 5 grep -q '"host":"aws-111122223333"' "$W/state/audit.log"
says    "the audit log says credentials were given, for which account" '"host":"aws-111122223333"' cat "$W/state/audit.log"
given2() { page / | grep -qF "credentials given 2 times"; }
until_ok 5 given2
says    "the key's card counts each time a program got them" "credentials given 2 times" page /
works   "the key is locked"                                "$SK" lock awskey
"$SK" aws credentials awskey >"$W/aws1.out" 2>&1 & A1=$!
ID=; for _ in $(seq 50); do ID=$(pending_id); [ -n "$ID" ] && break; sleep 0.2; done
says    "locked, aws asks for an unlock by itself"         "A program asked for AWS credentials" "$SK" admin pending
works   "the approver denies it"                           tk deny "$ID"
if wait "$A1"; then bad "credentials were handed out after a denial"; else ok "and nothing is handed out"; fi
prints  "AWS was not asked again"                          "1" grep -c GetSessionToken "$W/sts.log"
works   "the access key is forgotten on request"           "$SK" aws remove awskey
says    "and the key says it keeps none"                   "keeps no access key yet" "$SK" key list
refused "with none kept there is nothing to hand out"      "$SK" aws credentials awskey
works   "the key is deleted with no server to visit"       "$SK" key delete awskey
works   "and taken out of the policy"                      "$SK" admin key remove awskey
# The app's way: it asks the local agent whose the access key is, writes this plan, and has an
# administrator put it in the policy. The command takes the same road from there.
cat >"$W/aws-plan.json" <<'PLAN'
{"keys":[{"max_ttl":"1h","name":"awsapp","servers":[{"address":"sts.amazonaws.com","name":"aws-999900001111","port":443}],"users":["aws"]}]}
PLAN
works   "the plan the app writes for an AWS account goes in the policy" "$SK" admin key import "$W/aws-plan.json"
works   "and the local agent makes its key"                "$SK" import --plan "$W/aws-plan.json" --keys
says    "which is for that account, and keeps nothing yet" "for AWS account 999900001111" "$SK" key list
works   "the approver confirms it"                         tk confirm awsapp
works   "an access key of that account is stored under it" sh -c "printf 'AKIAOTHERACCOUNT0000\\nx\\n' | '$SK' aws add awsapp"
says    "key list says whose AWS said it is"               "keeps the access key AKIAOTHERACCOUNT0000 of arn:aws:iam::999900001111:user/tester" "$SK" key list
works   "it is deleted again"                              "$SK" key delete awsapp
works   "and taken out of the policy"                      "$SK" admin key remove awsapp

section "A key for an Azure tenant"
# fake_entra.py stands in for Microsoft. In $W/azbin, open stands in for the browser: it follows
# the sign-in link back to this Mac, as a browser does once a person has signed in. az stands in
# for the Azure CLI: it asks the address it is given for a token, as az does, and prints the answer.
AZ_TENANT=11111111-2222-3333-4444-555555555555 AZ_OTHER=99999999-0000-0000-0000-000000000000
python3 ./fake_entra.py "$ENTRA_PORT" "$W/entra.log" & PIDS+=($!)
until_ok 5 nc -z 127.0.0.1 "$ENTRA_PORT" || echo "the stand-in for Microsoft did not start"
mkdir -p "$W/azbin"
printf '#!/bin/sh\nexec /usr/bin/curl -s -L -o /dev/null "$1"\n' >"$W/azbin/open"
cat >"$W/azbin/az" <<'AZ'
#!/bin/sh
if [ "$1" = login ]; then printf '{"subscriptions":[{"id":"s"}]}' >"$AZURE_CONFIG_DIR/azureProfile.json"; exit 0; fi
/usr/bin/curl -s -H "X-IDENTITY-HEADER: $IDENTITY_HEADER" "$IDENTITY_ENDPOINT?api-version=2019-08-01&resource=https%3A%2F%2Fmanagement.core.windows.net%2F"
AZ
chmod +x "$W/azbin/open" "$W/azbin/az"
azure() { env PATH="$W/azbin:$PATH" "$SK" "$@"; }
works   "a key for an Azure tenant goes in the policy"     "$SK" admin key add azkey --azure "$AZ_TENANT"
says    "the user of a key for Azure does not change"      "for Azure tenant" "$SK" key users azkey root
says    "by root neither"                                  "for an Azure tenant" "$SK" admin key users azkey root
refused "a tenant id that is none is not taken"            "$SK" admin key add azkey2 --azure 1234
says    "it is listed as for the tenant"                   "for Azure tenant $AZ_TENANT" "$SK" key list
says    "a sign-in in another tenant is not taken for it"  "not for Azure tenant $AZ_OTHER" azure azure add azkey --tenant other.example
azure azure add azkey >"$W/azure-add.out" 2>&1 & ADD=$!
until_ok 10 sh -c "'$SK' key list | grep -q '^key azkey  waiting'"
works   "the approver confirms the key"                    tk confirm azkey
if wait "$ADD"; then ok "the sign-in is stored under it"; else bad "the sign-in was not stored"; sed 's/^/          /' "$W/azure-add.out"; fi
says    "the person signed in at Microsoft, as the Azure CLI" "authorize organizations 04b07795-8ddb-461a-bbee-02f9e1bf7b46" cat "$W/entra.log"
says    "the person is told whose sign-in it is"           "Signed in as tester@example.com, in Azure tenant $AZ_TENANT" cat "$W/azure-add.out"
says    "and how to run az"                                "secondkey az" cat "$W/azure-add.out"
says    "and what it does not do"                          "a copy" cat "$W/azure-add.out"
refused "the sign-in is in no file of the agent's or the person's" grep -rqF -- "a-sign-in-" "$AH" "$W/home"
says    "key list says what the key keeps"                 "keeps the sign-in of tester@example.com" "$SK" key list
refused "the key is not offered to ssh"                    sh -c "SSH_AUTH_SOCK='$SECONDKEY_AGENT_SOCK' ssh-add -l | grep -q azkey"
refused "ssh's configuration does not name the tenant"     grep -q "azure-$AZ_TENANT" "$W/home/ssh_config"
says    "the first page says what it opens"                "Opens Azure tenant $AZ_TENANT" page /
unlock azkey --for 20m --reason "list the resource groups"
says    "the request on the phone is for Azure tokens"     "<b>Azure tokens</b> for tenant <b>$AZ_TENANT</b>" page /
works   "the approver approves with the passkey"           tk approve "$ID"
wait "$REQ_PID"
says    "unlocked, az gets a token that ends by itself"    '"access_token":"a-token-3-for-https://management.core.windows.net/"' azure az group list
refused "and never the sign-in itself"                     grep -qF -- "a-sign-in-" "$W/out"
says    "az keeps a folder of its own for the key"         '"subscriptions"' cat "$W/home/azure/azkey/azureProfile.json"
says    "asked again, the program gets the same token"     '"access_token":"a-token-3-for-' azure azure run azkey -- az group list
prints  "and Microsoft is asked once for the unlock"       "1" grep -c '^refresh' "$W/entra.log"
says    "in the tenant the sign-in was stored for"         "refresh $AZ_TENANT https://management.core.windows.net//.default" cat "$W/entra.log"
until_ok 5 grep -q "\"host\":\"azure-$AZ_TENANT\"" "$W/state/audit.log"
says    "the audit log says a token was given, for which tenant" "\"host\":\"azure-$AZ_TENANT\"" cat "$W/state/audit.log"
works   "the key is locked"                                "$SK" lock azkey
azure az group list >"$W/az1.out" 2>&1 & A1=$!
ID=; for _ in $(seq 50); do ID=$(pending_id); [ -n "$ID" ] && break; sleep 0.2; done
says    "locked, az asks for an unlock by itself"          "A program asked for an Azure token" "$SK" admin pending
works   "the approver denies it"                           tk deny "$ID"
wait "$A1"
refused "and nothing is handed out"                        grep -q access_token "$W/az1.out"
says    "az is told why, in SecondKey's words"             "SecondKey: " cat "$W/az1.out"
prints  "Microsoft was not asked again"                    "1" grep -c '^refresh' "$W/entra.log"
works   "the sign-in is forgotten on request"              "$SK" azure remove azkey
says    "and the key says it keeps none"                   "keeps no sign-in yet" "$SK" key list
says    "with none kept there is nothing to hand out"      "keeps no sign-in" azure az group list
works   "the key is deleted with no server to visit"       "$SK" key delete azkey
works   "and taken out of the policy"                      "$SK" admin key remove azkey

section "A key for a DigitalOcean team"
# fake_do.py stands in for DigitalOcean. In $W/dobin, doctl stands in for the real one: it calls
# the address it is given with the token it is given, as doctl does, and prints the answer.
DO_TEAM=22222222-3333-4444-5555-666666666666 DO_OTHER=99999999-0000-0000-0000-000000000000
DO_TOKEN=dop_v1_$(printf 'ab%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32)
DO_TOKEN2=dop_v1_$(printf 'cd%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32)
python3 ./fake_do.py "$DO_PORT" "$W/do.log" & PIDS+=($!)
until_ok 5 nc -z 127.0.0.1 "$DO_PORT" || echo "the stand-in for DigitalOcean did not start"
mkdir -p "$W/dobin"
cat >"$W/dobin/doctl" <<'DOCTL'
#!/bin/sh
echo "token given: $DIGITALOCEAN_ACCESS_TOKEN"
if [ "$1" = create ]; then
  exec /usr/bin/curl -s -X POST -H "Authorization: Bearer $DIGITALOCEAN_ACCESS_TOKEN" -H "Content-Type: application/json" -d '{"name":"web2"}' "$DIGITALOCEAN_API_URL/v2/droplets"
fi
exec /usr/bin/curl -s -H "Authorization: Bearer $DIGITALOCEAN_ACCESS_TOKEN" "$DIGITALOCEAN_API_URL/v2/droplets?page=1"
DOCTL
chmod +x "$W/dobin/doctl"
ocean() { env PATH="$W/dobin:$PATH" "$SK" "$@"; }
works   "a key for a DigitalOcean team goes in the policy" "$SK" admin key add dokey --digitalocean "$DO_TEAM"
says    "the user of a key for DigitalOcean does not change" "for DigitalOcean team" "$SK" key users dokey root
says    "by root neither"                                  "for a DigitalOcean team" "$SK" admin key users dokey root
refused "a team id that is none is not taken"              "$SK" admin key add dokey2 --digitalocean 1234
says    "it is listed as for the team"                     "for DigitalOcean team $DO_TEAM" "$SK" key list
refused "a token of another team is not taken for it"      sh -c "printf '%s\n' '$DO_TOKEN2' | '$SK' digitalocean add dokey"
refused "nor one that DigitalOcean does not know"          sh -c "printf 'dop_v1_%064d\n' 0 | '$SK' digitalocean add dokey"
printf '%s\n' "$DO_TOKEN" | "$SK" digitalocean add dokey >"$W/do-add.out" 2>&1 & ADD=$!
until_ok 10 sh -c "'$SK' key list | grep -q '^key dokey  waiting'"
works   "the approver confirms the key"                    tk confirm dokey
if wait "$ADD"; then ok "the token is stored under it"; else bad "the token was not stored"; sed 's/^/          /' "$W/do-add.out"; fi
says    "the person is told whose token it is"             "This API token is tester@example.com, team Testers (DigitalOcean team $DO_TEAM)" cat "$W/do-add.out"
says    "and how to run doctl"                             "secondkey doctl" cat "$W/do-add.out"
says    "and what it does not do"                          "secrets of their own" cat "$W/do-add.out"
refused "the token is in no file of the agent's or the person's" grep -rqF -- "abababababab" "$AH" "$W/home"
says    "key list says what the key keeps"                 "keeps an API token of tester@example.com, team Testers" "$SK" key list
refused "the key is not offered to ssh"                    sh -c "SSH_AUTH_SOCK='$SECONDKEY_AGENT_SOCK' ssh-add -l | grep -q dokey"
refused "ssh's configuration does not name the team"       grep -q "digitalocean-$DO_TEAM" "$W/home/ssh_config"
says    "the first page says what it opens"                "Opens DigitalOcean team $DO_TEAM" page /
unlock dokey --for 20m --reason "list the droplets"
says    "the request on the phone is for DigitalOcean's API" "<b>DigitalOcean API</b> for team <b>$DO_TEAM</b>" page /
says    "and says the program gets no token"               "The program gets no token" page /
works   "the approver approves with the passkey"           tk approve "$ID"
wait "$REQ_PID"
says    "unlocked, doctl's call is answered by DigitalOcean" '"droplets": [{"id": 7, "name": "web"}]' ocean doctl compute droplet list
refused "and doctl was never given the token"              grep -qF -- "abababababab" "$W/out"
says    "the local agent made the call, with the token"    "GET /v2/droplets?page=1 known" cat "$W/do.log"
says    "a call that changes something goes through with its body" '"name": "web2"' ocean digitalocean run dokey -- doctl create
says    "as the program sent it"                           'POST /v2/droplets known {"name":"web2"}' cat "$W/do.log"
# With SK_REAL_DOCTL=/path/to/doctl the real program is tried too; it is not installed by this script.
if [ -n "${SK_REAL_DOCTL:-}" ]; then
  mkdir -p "$W/realdo"; ln -sf "$SK_REAL_DOCTL" "$W/realdo/doctl"
  says  "the real doctl lists the droplets through it"    '"name": "web"' env PATH="$W/realdo:$PATH" "$SK" doctl compute droplet list --output json
  says  "and asked DigitalOcean as doctl does"            "GET /v2/droplets?page=1&per_page=200 known" cat "$W/do.log"
  refused "doctl wrote the token nowhere"                 grep -rqF -- "abababababab" "$W/home"
fi
until_ok 5 grep -q "\"host\":\"digitalocean-$DO_TEAM\"" "$W/state/audit.log"
says    "the audit log says the key was in use, for which team" "\"host\":\"digitalocean-$DO_TEAM\"" cat "$W/state/audit.log"
prints  "once for the unlock, not once a call"             "1" grep -c "\"host\":\"digitalocean-$DO_TEAM\"" "$W/state/audit.log"
works   "the key is locked"                                "$SK" lock dokey
CALLS=$(grep -c . "$W/do.log")
ocean doctl compute droplet list >"$W/do1.out" 2>&1 & A1=$!
ID=; for _ in $(seq 50); do ID=$(pending_id); [ -n "$ID" ] && break; sleep 0.2; done
says    "locked, doctl asks for an unlock by itself"       "A program called DigitalOcean's API" "$SK" admin pending
works   "the approver denies it"                           tk deny "$ID"
wait "$A1"
refused "and nothing comes back"                           grep -q droplets "$W/do1.out"
says    "doctl is told why, in SecondKey's words"          "SecondKey: " cat "$W/do1.out"
prints  "after the lock DigitalOcean was not called again" "$CALLS" grep -c . "$W/do.log"
works   "the token is forgotten on request"                "$SK" digitalocean remove dokey
says    "and the key says it keeps none"                   "keeps no API token yet" "$SK" key list
says    "with none kept no call is made"                   "keeps no DigitalOcean API token" ocean doctl compute droplet list
works   "the key is deleted with no server to visit"       "$SK" key delete dokey
works   "and taken out of the policy"                      "$SK" admin key remove dokey

section "A key that signs files"
works   "a key that signs files goes in the policy"        "$SK" admin key add relkey --sign e2e-release
refused "a namespace with a space in it is not taken"      "$SK" admin key add relkey2 --sign "two words"
says    "the user of a key that signs does not change"     "signs files" "$SK" key users relkey root
says    "by root neither"                                  "signs files" "$SK" admin key users relkey root
"$SK" sign add relkey --as e2e-release >"$W/sign-add.out" 2>&1 & ADD=$!
until_ok 10 sh -c "'$SK' key list | grep -q '^key relkey  waiting'"
works   "the approver confirms the key"                    tk confirm relkey
if wait "$ADD"; then ok "the local agent made the key"; else bad "the key was not made"; sed 's/^/          /' "$W/sign-add.out"; fi
says    "the person is given the line for a signers file"  'e2e-release namespaces="e2e-release" ecdsa-sha2-nistp256 ' cat "$W/sign-add.out"
says    "and told what it does not do"                     "cannot be taken back" cat "$W/sign-add.out"
says    "it is listed as a key that signs"                 "signs files as e2e-release" "$SK" key list
refused "the key is not offered to ssh"                    sh -c "SSH_AUTH_SOCK='$SECONDKEY_AGENT_SOCK' ssh-add -l | grep -q relkey"
refused "ssh's configuration does not name it"             grep -q 'sign-e2e-release' "$W/home/ssh_config"
says    "nothing is installed on a server for it"          "is on no server" "$SK" key install relkey
says    "the first page says what it signs as"             "Signs files as e2e-release" page /
says    "a key for servers signs no file"                  "does not sign files" "$SK" sign file fleet "$W/sign-add.out"
printf 'a release\n' >"$W/rel.txt"; printf 'its notes\n' >"$W/rel2.txt"
says    "locked, a script must say why it signs"           "needs a reason" "$SK" sign file relkey "$W/rel.txt"
prints  "and nothing is asked without one"                 "" pending_id
"$SK" sign file relkey --for 5m --reason "sign the test release" "$W/rel.txt" >"$W/sign1.out" 2>&1 </dev/null & S1=$!
ID=; for _ in $(seq 50); do ID=$(pending_id); [ -n "$ID" ] && break; sleep 0.2; done
says    "the request on the phone is to sign files, any file" "<b>Sign files</b> as <b>e2e-release</b>: any file" page /
works   "the approver approves with the passkey"           tk approve "$ID"
if wait "$S1"; then ok "the file is signed once the key is unlocked"; else bad "the file was not signed"; sed 's/^/          /' "$W/sign1.out"; fi
"$SK" sign signers relkey --principal releases >"$W/signers" 2>"$W/err"
works   "OpenSSH takes the signature, with the key's line" sh -c "ssh-keygen -Y verify -f '$W/signers' -I releases -n e2e-release -s '$W/rel.txt.sig' <'$W/rel.txt'"
refused "it does not take it for a changed file"           sh -c "ssh-keygen -Y verify -f '$W/signers' -I releases -n e2e-release -s '$W/rel.txt.sig' <'$W/rel2.txt'"
refused "nor as another namespace"                         sh -c "ssh-keygen -Y verify -f '$W/signers' -I releases -n git -s '$W/rel.txt.sig' <'$W/rel.txt'"
works   "while it is unlocked a second file is signed"     "$SK" sign file relkey "$W/rel2.txt"
prints  "with nobody asked again"                          "" pending_id
works   "and that signature checks too"                    sh -c "ssh-keygen -Y verify -f '$W/signers' -I releases -n e2e-release -s '$W/rel2.txt.sig' <'$W/rel2.txt'"
until_ok 5 grep -q '"host":"sign-e2e-release"' "$W/state/audit.log"
says    "the audit log says a file was signed, and as what" '"host":"sign-e2e-release"' cat "$W/state/audit.log"
signed2() { page / | grep -qF "2 files signed so far"; }
until_ok 5 signed2
says    "the key's card counts the files signed"           "2 files signed so far" page /
says    "the activity page says files were signed, not logins" "Signed files" page /activity
works   "the key is locked"                                "$SK" lock relkey
says    "locked, nothing more is signed without asking"    "needs a reason" "$SK" sign file relkey "$W/rel2.txt"
works   "what was signed still checks: a signature is not taken back" sh -c "ssh-keygen -Y verify -f '$W/signers' -I releases -n e2e-release -s '$W/rel.txt.sig' <'$W/rel.txt'"
works   "the key is deleted with no server to visit"       "$SK" key delete relkey
works   "and taken out of the policy"                      "$SK" admin key remove relkey

section "How the person hears of a request"
# No test is sent while ntfy is on here: the topic would be on the real ntfy.sh.
says    "with no phone and no backup, notify says nobody is told" "nobody is told" "$SK" notify
refused "a test with nowhere to go fails"                  "$SK" notify test backup
says    "a test to the phones says that nothing was sent"  "nothing was sent" "$SK" notify test phone
says    "a second test at once is refused"                 "a test was sent a moment ago" "$SK" notify test phone
says    "the test is in the audit log, with who asked"     '"notify_test"' cat "$W/state/audit.log"
says    "ntfy is turned on, with a topic nobody can guess" "topic: https://ntfy.sh/secondkey-" "$SK" admin notify set ntfy
TOPIC=$(sed -n 's/^topic: //p' "$W/out")
says    "notify says ntfy backs up the phone"              "backup: ntfy" "$SK" notify
works   "it is turned off again"                           "$SK" admin notify set none
says    "and the topic is kept for later"                  "An ntfy topic is kept" "$SK" notify
prints  "turned on again, it is the same topic"            "topic: $TOPIC" sh -c "'$SK' admin notify set ntfy | grep '^topic: '"
works   "and off, so that nothing here writes to ntfy.sh"  "$SK" admin notify set none
refused "a Telegram token that is none is not taken"       sh -c "echo nonsense | '$SK' admin notify set telegram --chat 12345"
refused "nor is Telegram asked for its chat id with one"   sh -c "echo nonsense | '$SK' notify telegram-chat"

section "Another Mac that approves with its Touch ID"
# The approval itself needs a finger on a chip, so it is covered by the unit tests; here, the
# commands that join the two Macs.
AIR=$W/air; mkdir -p "$AIR"
APUB=$(SECONDKEY_HOME=$AIR "$SK" agent-init --broker http://127.0.0.1:1 --name mac 2>/dev/null | sed -n 's/^pubkey *= *"\(.*\)"/\1/p')
air() { SECONDKEY_HOME=$AIR "$SK" approve-for "$@"; }
says    "a Mac with its own broker links to this one under a name" "sudo secondkey admin agent add air '$APUB'" air add "$URL/" air
says    "and says so when asked"                           "$URL  as air" air list
refused "under another name it is not linked a second time" air add "$URL" other
refused "an address that is no broker's is not taken"      air add mac-mini:9443 air
refused "nor its own broker's"                             air add http://127.0.0.1:1 air
says    "the broker takes that Mac as an agent"            "may now talk to this broker" "$SK" admin agent add air "$APUB"
says    "a second time changes nothing"                    "nothing to change" "$SK" admin agent add air "$APUB"
refused "another Mac's key under the same name is refused" "$SK" admin agent add air "$PUB"
refused "and what is no enrolment key at all"              "$SK" admin agent add air2 "ssh-rsa AAAA"
says    "this Mac's list names no other Mac yet"           "accepts approvals signed" trust list
works   "the link is taken away again"                     air remove "$URL"
says    "and the list of links is empty"                   "no other Mac" air list

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
