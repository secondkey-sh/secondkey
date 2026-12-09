#!/usr/bin/env bash
# Enclave keys in the demo estate, with this Mac as the agent machine. Run as: demo.sh enclave
#
# It starts two hosts that take a plain key and know nothing about the CA (keya and keyb, on
# localhost ports 2221 and 2222), enrols this Mac as agent "mac" with its own home
# (~/.secondkey-demo, nothing in ~/.secondkey or ~/.ssh is touched), creates key "fleet" in the
# Mac's Secure Enclave, installs its public key on both hosts and starts the local agent.
# Safe to run again: the key, the passkeys and the audit log are kept.
set -uo pipefail
cd "$(dirname "$0")"
[ "$(uname)" = Darwin ] || { echo "enclave keys need a Mac with a Secure Enclave"; exit 1; }
export COMPOSE_PROJECT_NAME=secondkey-e2e SK_NET=10.77.0 SK_PORT=${SK_PORT:-8443}
POLICY=/etc/secondkey/policy.toml
BIN=$(cd ../.. && pwd)/bin
SK=$BIN/secondkey
export SECONDKEY_HOME=${SECONDKEY_HOME:-$HOME/.secondkey-demo} SECONDKEY_ENCLAVE_HELPER=$BIN/secondkey-enclave

echo "Building the Mac binary and the Secure Enclave helper..."
(cd ../.. && go build -o bin/secondkey ./cmd/secondkey &&
  swiftc -O helper/enclave/main.swift -o bin/secondkey-enclave) || exit 1

# Start what is stopped and add the two key hosts. Nothing that exists is recreated, so the
# broker keeps its passkeys and its log.
docker compose --profile enclave up -d --no-recreate >/dev/null 2>&1 || { echo "could not start the containers; is OrbStack running? (orb start)"; exit 1; }
./demo.sh restart >/dev/null || exit 1
for _ in $(seq 50); do curl -fs "http://127.0.0.1:$SK_PORT/healthz" >/dev/null && break; sleep 0.2; done

# With the local agent installed as a service (packaging/macos/service.sh), it holds the
# enrolment key and makes the keys; this account only talks to it.
SERVICE=0
[ -S /Library/SecondKey/run/agent.sock ] && [ -z "${SECONDKEY_AGENT_SOCK:-}" ] && SERVICE=1
if [ $SERVICE = 1 ]; then
  if [ -f "$SECONDKEY_HOME/enrol_key" ]; then
    # Left from running the agent under this account: its key cannot be used by the service.
    pkill -f "$SK agent" 2>/dev/null
    mv "$SECONDKEY_HOME" "$SECONDKEY_HOME.before-service.$(date +%s)"
  fi
  mkdir -p "$SECONDKEY_HOME"
  INFO=$("$SK" agent-info 2>/dev/null) || { echo "the service's local agent does not answer"; exit 1; }
  PUB=$(printf '%s\n' "$INFO" | sed -n 's/^pubkey *= *"\(.*\)"/\1/p')
  printf '%s\n' "$INFO" | grep -q '^name *= *"mac"' || { echo "the service's agent must be named mac: reinstall with --name mac"; exit 1; }
elif [ -f "$SECONDKEY_HOME/enrol_key" ]; then
  PUB=$(ssh-keygen -y -f "$SECONDKEY_HOME/enrol_key")
else
  PUB=$("$SK" agent-init --broker "http://127.0.0.1:$SK_PORT" --name mac 2>/dev/null | sed -n 's/^pubkey *= *"\(.*\)"/\1/p')
fi
[ -n "$PUB" ] || { echo "no enrolment key for this Mac"; exit 1; }

# The policy: this Mac as an agent, the two hosts, and the key. The hosts see the Mac as the
# container network's gateway, so that is the only address the key is accepted from.
read -r -d '' EDIT <<'PY'
import os, re, sys
p = sys.stdin.read()
p = re.sub(r'(?s)\n*# >>> enclave demo.*?# <<< enclave demo\n?', '\n', p).rstrip('\n') + '\n'
e = os.environ
p += f'''
# >>> enclave demo (written by demo.sh enclave)
[[agent]]
name             = "mac"
pubkey           = "{e['PUB']}"
source_addresses = ["{e['SK_NET']}.1"]

[[host]]
name    = "keya"
address = "127.0.0.1"
port    = {e.get('SK_KEYA_PORT', '2221')}
labels  = ["plain"]

[[host]]
name    = "keyb"
address = "127.0.0.1"
port    = {e.get('SK_KEYB_PORT', '2222')}
labels  = ["plain"]

[[key]]
name    = "fleet"
agent   = "mac"
hosts   = "label:plain"
users   = ["root"]
max_ttl = "2h"
# <<< enclave demo
'''
sys.stdout.write(p)
PY
CURRENT=$(docker compose exec -T broker cat "$POLICY") || exit 1
printf '%s' "$CURRENT" | PUB="$PUB" python3 -c "$EDIT" |
  docker compose exec -T -u sk-signer broker sh -c "umask 077; cat > $POLICY.new && secondkey admin check-policy --policy $POLICY.new >/dev/null && mv $POLICY.new $POLICY" ||
  { echo "the new policy was refused"; exit 1; }
docker compose exec -T -u sk-signer broker pkill -HUP -f 'secondkey signer' || { echo "could not reload the policy"; exit 1; }
sleep 1

for h in keya keyb; do
  docker compose exec -T "$h" sh -c 'pgrep -x sshd >/dev/null' || docker compose exec -d "$h" /usr/sbin/sshd -D -E /var/log/sshd.log
done

if [ $SERVICE = 1 ]; then
  # The service makes the key. If the broker still has one of that name from an agent run under
  # this account, it is replaced, and has to be confirmed again.
  LIST=$("$SK" key list 2>&1)
  printf '%s' "$LIST" | grep -q '^key fleet ' || { echo "the local agent does not see key fleet at the broker:"; echo "$LIST"; exit 1; }
  if printf '%s' "$LIST" | grep -q 'key fleet .*not created yet'; then
    OUT=$("$SK" key create fleet 2>&1 >/dev/null) || {
      printf '%s' "$OUT" | grep -q 'already exists' && "$SK" key rotate fleet >/dev/null 2>"$SECONDKEY_HOME/create.log" ||
        { echo "$OUT"; cat "$SECONDKEY_HOME/create.log" 2>/dev/null; exit 1; }
    }
  fi
else
  # The local agent under this account, restarted so that it runs the binary just built.
  pkill -f "$SK agent" 2>/dev/null && sleep 0.5
  nohup "$SK" agent >>"$SECONDKEY_HOME/agent.log" 2>&1 &
  for _ in $(seq 50); do [ -S "$SECONDKEY_HOME/agent.sock" ] && break; sleep 0.1; done
  if [ ! -f "$SECONDKEY_HOME/keys/fleet.blob" ]; then
    "$SK" key create fleet >/dev/null 2>"$SECONDKEY_HOME/create.log" || { cat "$SECONDKEY_HOME/create.log"; exit 1; }
  fi
fi
for h in keya keyb; do
  docker compose exec -T broker secondkey admin host-setup --key fleet "$h" | docker compose exec -T "$h" sh ||
    { echo "could not install the key on $h"; exit 1; }
done

PUBLIC=$(printf '%s' "$CURRENT" | sed -n 's/^public_url *= *"\(.*\)"/\1/p' | head -1)
cat <<TXT

Key "fleet" lives in this Mac's Secure Enclave and is installed on keya and keyb for root.
Its unlock secret is on the broker only.
$([ $SERVICE = 1 ] && echo "The local agent runs as a service under its own account (_secondkey)." || echo "The local agent runs under this account. Install it as a service with packaging/macos/service.sh to keep the key from your other programs.")

$("$SK" key list)

Commands below need:  export SECONDKEY_HOME=$SECONDKEY_HOME

1. Confirm the key (once): open ${PUBLIC:-http://localhost:$SK_PORT}/grants, section "Enclave keys",
   compare the fingerprint above and confirm with your passkey.
2. Unlock it, either way:
     $SK unlock fleet --for 10m --reason "trying it"     (asks; approve in the Inbox)
     or on the first page: open the key and tap "Unlock"; the local agent picks it up within seconds
3. Use plain ssh while it is unlocked:
     ssh -F $SECONDKEY_HOME/ssh_config keya uptime
     $SK status
4. Take it away: Lock now on the first page, or  $SK lock fleet
TXT
