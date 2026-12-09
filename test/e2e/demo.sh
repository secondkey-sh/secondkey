#!/usr/bin/env bash
# Starts the test estate and leaves it running to try by hand, with the approval pages on
# http://localhost:8443.
#   test/e2e/demo.sh         start (certificates last 60 s so renewal and expiry are easy to watch)
#   test/e2e/demo.sh restart rebuild and restart the broker and agent in place; passkeys, grants
#                            and the audit log are kept
#   test/e2e/demo.sh phone [TOPIC_URL]
#                            serve the pages on this Mac's tailnet name over HTTPS (tailscale
#                            serve, port 8443, tailnet only) and send notifications to an ntfy
#                            topic; a random ntfy.sh topic is made up if none is given
#   test/e2e/demo.sh telegram CHAT_ID < token-file
#                            send notifications through a Telegram bot instead of ntfy; the bot
#                            token is read from standard input so it never appears in arguments
#   test/e2e/demo.sh enclave enclave keys, with this Mac as the agent machine (see demo-enclave.sh)
#   test/e2e/demo.sh down    remove it
cd "$(dirname "$0")"
export COMPOSE_PROJECT_NAME=secondkey-e2e
export SK_NET=10.77.0
export SK_PORT=${SK_PORT:-8443}
export NOTIFY_URL=""
POLICY=/etc/secondkey/policy.toml
if [ "${1:-}" = down ]; then
  pkill -f "$(cd ../.. && pwd)/bin/secondkey agent" 2>/dev/null   # the Mac's local agent, if demo.sh enclave started one
  docker compose --profile enclave down -v --remove-orphans; exit
fi
if [ "${1:-}" = enclave ]; then exec ./demo-enclave.sh; fi
if [ "${1:-}" = phone ]; then
  ./demo.sh restart >/dev/null || exit 1   # make sure the containers run the current binary
  TS=$(command -v tailscale || echo /Applications/Tailscale.app/Contents/MacOS/Tailscale)
  NAME=$("$TS" status --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))') ||
    { echo "Tailscale is not running here"; exit 1; }
  PUBLIC="https://$NAME:$SK_PORT"
  # Leave alone anything already served on this port that is not ours.
  if "$TS" serve status --json 2>/dev/null | python3 -c "
import json,sys
d=json.load(sys.stdin) or {}
for host,web in (d.get('Web') or {}).items():
    if host.endswith(':$SK_PORT'):
        for path,h in (web.get('Handlers') or {}).items():
            if h.get('Proxy','').rstrip('/') not in ('http://127.0.0.1:$SK_PORT',):
                sys.exit(0)
sys.exit(1)"; then
    echo "tailscale serve already uses port $SK_PORT for something else; set SK_PORT to another port"; exit 1
  fi
  "$TS" serve --bg --https="$SK_PORT" "http://127.0.0.1:$SK_PORT" >/dev/null || exit 1
  CURRENT=$(docker compose exec -T broker cat "$POLICY") || exit 1
  TOPIC=${2:-$(printf '%s' "$CURRENT" | sed -n 's/^url *= *"\(https:\/\/ntfy[^"]*\)"/\1/p' | head -1)}
  [ -n "$TOPIC" ] || TOPIC="https://ntfy.sh/secondkey-$(LC_ALL=C tr -dc 'a-z0-9' </dev/urandom | head -c 20)"
  if printf '%s' "$CURRENT" | grep -q '^\[notify.telegram\]'; then TOPIC=""; fi
  printf '%s' "$CURRENT" | python3 -c "
import re,sys
p=sys.stdin.read()
p=re.sub(r'(?m)^public_url *=.*$', 'public_url  = \"$PUBLIC\"', p)
p=re.sub(r'(?m)^notify *=.*\n', '', p)
topic='$TOPIC'
if topic:
    p=re.sub(r'(?m)^\[notify\.ntfy\]\n(?:[a-z_]+ *=.*\n)*\n?', '', p)
    p=p.replace('[audit]\n', '[notify.ntfy]\nurl = \"%s\"\n\n[audit]\n' % topic, 1)
chans=[c for c in ('ntfy','telegram') if '[notify.%s]' % c in p]
if chans:
    p=p.replace('[broker]\n', '[broker]\nnotify      = [%s]\n' % ', '.join('\"%s\"' % c for c in chans), 1)
sys.stdout.write(p)" | docker compose exec -T -u sk-signer broker sh -c "cat > $POLICY.new && secondkey admin check-policy --policy $POLICY.new >/dev/null && mv $POLICY.new $POLICY" || exit 1
  ./demo.sh restart >/dev/null || exit 1
  cat <<TXT
The pages are at  $PUBLIC
  (HTTPS from Tailscale, reachable from your tailnet only)
Notifications go to  ${TOPIC:-the Telegram bot}

On the phone:
  1. Install the ntfy app and subscribe to the topic above (server ntfy.sh, topic $(basename "$TOPIC")).
  2. Enrol a passkey for this address. On the Mac run
       docker exec -it secondkey-e2e-broker-1 secondkey admin approver add admin
     and open the link it prints on the phone. Passkeys made for http://localhost do not work here.
  3. Test the notification:
       docker exec secondkey-e2e-broker-1 secondkey admin notify-test

Undo the Tailscale part with:  $TS serve --https=$SK_PORT off
TXT
  exit
fi
if [ "${1:-}" = telegram ]; then
  CHAT=${2:?usage: demo.sh telegram CHAT_ID < token-file}
  TOKEN=$(cat) && [ -n "$TOKEN" ] || { echo "no token on standard input"; exit 1; }
  CURRENT=$(docker compose exec -T broker cat "$POLICY") || exit 1
  # Both the policy and the token travel on standard input, never in arguments.
  { printf '%s\n' "$TOKEN"; printf '%s' "$CURRENT"; } | python3 -c "
import re,sys
token=sys.stdin.readline().strip()
p=sys.stdin.read()
p=re.sub(r'(?m)^notify *=.*\n', '', p)
for c in ('ntfy','telegram'):
    p=re.sub(r'(?m)^\[notify\.%s\]\n(?:[a-z_]+ *=.*\n)*\n?' % c, '', p)
p=p.replace('[audit]\n', '[notify.telegram]\ntoken = \"%s\"\nchat_id = \"$CHAT\"\n\n[audit]\n' % token, 1)
p=p.replace('[broker]\n', '[broker]\nnotify      = [\"telegram\"]\n', 1)
sys.stdout.write(p)" | docker compose exec -T -u sk-signer broker sh -c "umask 077; cat > $POLICY.new && secondkey admin check-policy --policy $POLICY.new >/dev/null && mv $POLICY.new $POLICY" || exit 1
  ./demo.sh restart >/dev/null || exit 1
  echo "Notifications now go to Telegram chat $CHAT. Test with:"
  echo "  docker exec secondkey-e2e-broker-1 secondkey admin notify-test"
  exit
fi
if [ "${1:-}" = restart ]; then
  ARCH=$(docker version --format '{{.Server.Arch}}')
  (cd ../.. && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -o test/e2e/bin/secondkey ./cmd/secondkey) || exit 1
  # A copy, not the mounted file: the test rebuilds the binary and a mounted file would go stale.
  # /usr/local/sbin comes before /usr/local/bin on the containers' PATH.
  for n in broker agent; do docker compose cp bin/secondkey "$n:/usr/local/sbin/secondkey" >/dev/null || exit 1; done
  docker compose restart broker agent >/dev/null 2>&1 || exit 1
  docker compose exec -d -u sk-signer broker sh -c 'secondkey signer --frontend-group sk-web >/tmp/signer.log 2>&1'
  docker compose exec -d -u sk-web    broker sh -c 'secondkey serve --listen :8443 >/tmp/serve.log 2>&1'
  for h in hosta hostb crown; do
    docker compose exec -T broker secondkey admin host-setup "$h" | docker compose exec -T "$h" sh >/dev/null 2>&1
    # After a stop and start of the containers, sshd is not running on the hosts.
    docker compose exec -T "$h" sh -c 'pgrep -x sshd >/dev/null' || docker compose exec -d "$h" /usr/sbin/sshd -D -E /var/log/sshd.log
  done
  echo "Restarted with the current code. Sign in again at http://localhost:$SK_PORT (your passkey is still enrolled)."
  exit
fi
SETUP_ONLY=1 CERT_TTL=60 PENDING_TTL=600 ./run.sh || exit 1
cat <<TXT

The estate is up.

1. Enrol your passkey (once). In a terminal:

     docker exec -it secondkey-e2e-broker-1 secondkey admin approver add admin

   Open the link it prints in your browser, create the passkey (Touch ID), then compare the
   code on the page with the one in the terminal and answer y.

2. Open http://localhost:$SK_PORT and sign in. Keep the Inbox open.

3. Play the agent. In another terminal:

     docker exec -it secondkey-e2e-agent-1 bash

     secondkey scopes
     secondkey ssh hosta -- uptime                     # read access, no approval
     secondkey request --hosts label:guest --user root --for 5m --reason "trying it"
         (waits; approve it in the Inbox, then:)
     ssh -F ~/.secondkey/ssh_config root@hosta
     secondkey request --hosts crown --user root --command "uptime" --reason "one command"
     secondkey ssh --user root crown                    # runs the approved command, once
     secondkey ssh --user root crown                    # refused: it has already run
     secondkey status

   Hosts: hosta and hostb (label guest), crown (label crown, exact commands only).

Also worth trying: open access on the first page, then request session access on the agent
machine and see it answered at once; revoke a grant and watch access stop within a minute;
look at the Activity page.

4. Or let Claude Code be the agent. Add the demo's MCP server, then ask Claude to check or
   change something on hosta, hostb or crown:

     claude mcp add secondkey-demo -- docker exec -i secondkey-e2e-agent-1 secondkey mcp

   Its requests show up in your Inbox. Remove it later with: claude mcp remove secondkey-demo

Remove everything with: test/e2e/demo.sh down
TXT
