#!/usr/bin/env bash
# End-to-end test of milestones M0 and M1 against real sshd, in Docker. Approvals are made with
# a software passkey (test/e2e/testkey) through the same HTTP calls the browser pages make.
# Usage: test/e2e/run.sh        (KEEP=1 leaves the containers running afterwards)
#
# The estate's name, network and port come from COMPOSE_PROJECT_NAME, SK_NET and SK_PORT, so a
# test run does not disturb a demo that is running. demo.sh uses the same script with its own.
set -uo pipefail
cd "$(dirname "$0")"
export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-secondkey-test}
export SK_NET=${SK_NET:-10.78.0}

CERT_TTL=${CERT_TTL:-20}        # seconds; short so that expiry can be watched
PENDING_TTL=${PENDING_TTL:-30}
export SK_PORT=${SK_PORT:-8444}
URL=http://localhost:$SK_PORT
# Notifications go to a stand-in for ntfy on the intruder machine; demo.sh sets this empty.
NOTIFY_URL=${NOTIFY_URL-http://$SK_NET.30:8080/sk-test}
TMP=$(mktemp -d)
pass=0
fail=0

cleanup() {
  rm -rf "$TMP"
  if [ "${KEEP:-0}" != 1 ]; then docker compose down -v --remove-orphans >/dev/null 2>&1; fi
}
trap cleanup EXIT

x()  { local svc=$1; shift; docker compose exec -T "$svc" "$@"; }
xu() { local usr=$1 svc=$2; shift 2; docker compose exec -T -u "$usr" "$svc" "$@"; }

ok()   { echo "  ok    $1"; pass=$((pass + 1)); }
bad()  { echo "  FAIL  $1"; fail=$((fail + 1)); }
section() { echo; echo "$1"; }

# works DESC CMD...    passes if the command succeeds
works() { local d=$1; shift; if "$@" >"$TMP/out" 2>&1 </dev/null; then ok "$d"; else bad "$d"; sed 's/^/          /' "$TMP/out"; fi; }
# refused DESC CMD...  passes if the command fails
refused() { local d=$1; shift; if "$@" >"$TMP/out" 2>&1 </dev/null; then bad "$d (it succeeded)"; sed 's/^/          /' "$TMP/out"; else ok "$d"; fi; }
# says DESC TEXT CMD...  passes if the command fails and its output contains TEXT
says() {
  local d=$1 text=$2; shift 2
  if "$@" >"$TMP/out" 2>&1 </dev/null; then bad "$d (it succeeded)"
  elif grep -qF "$text" "$TMP/out"; then ok "$d"
  else bad "$d (no '$text' in the output)"; sed 's/^/          /' "$TMP/out"; fi
}
# prints DESC WANT CMD...  passes if the command's output is exactly WANT
prints() {
  local d=$1 want=$2; shift 2
  local got; got=$("$@" 2>"$TMP/err" </dev/null)
  if [ "$got" = "$want" ]; then ok "$d"; else bad "$d (got '$got', want '$want')"; sed 's/^/          /' "$TMP/err"; fi
}

CFG=/root/.secondkey/ssh_config
SSH="ssh -F $CFG -o BatchMode=yes -o ConnectTimeout=5"
# Use one grant's key and certificate directly, ignoring the generated ssh_config.
raw_ssh() { # DIR TARGET CMD...
  local dir=$1 target=$2; shift 2
  ssh -i "$dir/key" -o CertificateFile="$dir/key-cert.pub" -o IdentitiesOnly=yes -o IdentityAgent=none \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
      -o BatchMode=yes -o ConnectTimeout=5 "$target" "$@"
}
RAW=$(declare -f raw_ssh)
raw() { local svc=$1; shift; x "$svc" bash -c "$RAW; raw_ssh \"\$@\"" _ "$@"; }

pending_id() { x broker secondkey admin pending --json | sed -n 's/.*"id": "\([0-9a-f]*\)".*/\1/p' | head -1; }

# request ARGS...  starts `secondkey request` on the agent in the background and sets ID once
# the broker shows it as pending.
request() {
  docker compose exec -T agent secondkey request "$@" >"$TMP/request.out" 2>&1 &
  REQ_PID=$!
  ID=
  for _ in $(seq 50); do
    ID=$(pending_id)
    [ -n "$ID" ] && return 0
    sleep 0.2
  done
  echo "request never became pending:"; cat "$TMP/request.out"
  return 1
}
approve() { tk approve "$ID" >/dev/null && wait "$REQ_PID"; }
# tk ARGS...  the software passkey, enrolled below as approver "tester"
tk() { ./bin/testkey --url "$URL" --key "$TMP/testkey.json" "$@"; }

echo "Building the Linux binary and starting the test estate..."
ARCH=$(docker version --format '{{.Server.Arch}}')
(cd ../.. && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -o test/e2e/bin/secondkey ./cmd/secondkey &&
  CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -o test/e2e/bin/sink ./test/e2e/sink &&
  go build -o test/e2e/bin/testkey ./test/e2e/testkey) || exit 1
docker compose down -v --remove-orphans >/dev/null 2>&1
docker compose up -d --build --quiet-pull >"$TMP/up.log" 2>&1 || { cat "$TMP/up.log"; exit 1; }

# ---- broker: two Unix users, the signer's files closed to the front end ----
x broker sh -ec '
  groupadd sk-web
  useradd -r -g sk-web -s /usr/sbin/nologin sk-web
  useradd -r -G sk-web -s /usr/sbin/nologin sk-signer
  install -d -o sk-signer -g sk-signer -m 700 /var/lib/secondkey
  install -d -o sk-signer -g sk-web    -m 750 /run/secondkey
  install -d -o sk-signer -g sk-signer -m 700 /etc/secondkey'
xu sk-signer broker secondkey admin init >/dev/null || exit 1

PUB=$(x agent secondkey agent-init --broker http://$SK_NET.10:8443 --name ops-agent 2>/dev/null |
      sed -n 's/^pubkey *= *"\(.*\)"/\1/p')
[ -n "$PUB" ] || { echo "agent-init printed no public key"; exit 1; }

xu sk-signer broker sh -c 'umask 077; cat > /etc/secondkey/policy.toml' <<EOF
[broker]
public_url  = "$URL"
cert_ttl    = "${CERT_TTL}s"
pending_ttl = "${PENDING_TTL}s"
read_users  = ["sk-read"]

$( [ -n "$NOTIFY_URL" ] && echo 'notify      = ["ntfy", "telegram"]' )

[audit]
local_only = true
$( [ -n "$NOTIFY_URL" ] && printf '\n[notify.ntfy]\nurl = "%s"\n\n[notify.telegram]\ntoken = "123456:e2e-bot-token-aaaaaaaaaaaaaaaaaaaaaaaa"\nchat_id = 4242\napi_url = "%s"\n' "$NOTIFY_URL" "${NOTIFY_URL%/*}" )

[[approver]]
name = "admin"

[[approver]]
name = "tester"

[[agent]]
name             = "ops-agent"
pubkey           = "$PUB"
source_addresses = ["$SK_NET.20/32"]

[[host]]
name    = "hosta"
address = "$SK_NET.101"
labels  = ["guest"]

[[host]]
name    = "hostb"
address = "$SK_NET.102"
labels  = ["guest"]

[[host]]
name    = "crown"
address = "$SK_NET.103"
labels  = ["crown"]

[[rule]]
agent   = "ops-agent"
hosts   = "label:guest"
user    = "sk-read"
modes   = ["auto"]
max_ttl = "5m"

[[rule]]
agent   = "ops-agent"
hosts   = "label:guest"
user    = "root"
modes   = ["session", "command"]
max_ttl = "5m"

[[rule]]
agent   = "ops-agent"
hosts   = "label:crown"
user    = "root"
modes   = ["command"]
max_ttl = "1m"
EOF

docker compose exec -d intruder sh -c '/opt/secondkey/sink /tmp/notifications.log'
docker compose exec -d -u sk-signer broker sh -c 'secondkey signer --frontend-group sk-web >/tmp/signer.log 2>&1'
docker compose exec -d -u sk-web    broker sh -c 'secondkey serve --listen :8443 >/tmp/serve.log 2>&1'

for h in hosta hostb crown; do
  x broker secondkey admin host-setup "$h" | x "$h" sh >"$TMP/setup-$h.log" 2>&1 || { cat "$TMP/setup-$h.log"; exit 1; }
  docker compose exec -d "$h" /usr/sbin/sshd -D -E /var/log/sshd.log
done
x agent bash -c "for i in \$(seq 50); do (exec 3<>/dev/tcp/$SK_NET.10/8443) 2>/dev/null && exit 0; sleep 0.2; done; exit 1" ||
  { echo "the front end did not come up"; x broker cat /tmp/signer.log /tmp/serve.log; exit 1; }

if [ "${SETUP_ONLY:-0}" = 1 ]; then KEEP=1; exit 0; fi

# Enrol the software passkey: link from the console, registration over HTTP, code confirmed on
# the console.
LINK=$(x broker secondkey admin approver add tester --no-wait | sed -n 's/^ *\(http[^ ]*\)$/\1/p')
CODE=$(tk enrol "$LINK") || { echo "passkey enrolment failed"; exit 1; }
x broker secondkey admin approver confirm tester "$CODE" >/dev/null || exit 1

section "The front end's user cannot reach what the signer holds"
refused "front end cannot read the CA key"          xu sk-web broker cat /var/lib/secondkey/ca_key
refused "front end cannot read the policy file"     xu sk-web broker cat /etc/secondkey/policy.toml
refused "front end cannot use the admin socket"     xu sk-web broker secondkey admin pending
# Point the admin client at the front end's socket: the signer must refuse the operation there.
xu sk-web broker sh -c 'mkdir -p /tmp/trick && ln -sf /run/secondkey/signer.sock /tmp/trick/admin.sock'
says    "front end's own socket refuses admin operations" "only relays agent API calls" \
        xu sk-web broker secondkey admin pending --run-dir /tmp/trick

section "auto: read access with no approval"
prints  "secondkey ssh logs in as the read account"  "sk-read" x agent secondkey ssh hosta -- id -un
prints  "nothing was left pending for a human"       "no pending requests" x broker secondkey admin pending
refused "the read account cannot read /etc/shadow"   x agent secondkey ssh hosta -- cat /etc/shadow

section "Requests outside the policy (acceptance 8)"
refused "session as root on a command-only host is refused"  x agent secondkey request --hosts crown --user root
refused "auto as root is refused"                             x agent secondkey request --hosts hosta --user root --mode auto
refused "an unknown host is refused"                          x agent secondkey request --hosts nowhere --user root
prints  "none of them reached the approver"                  "no pending requests" x broker secondkey admin pending

section "session: one approval, root on the approved host"
refused "no root login before a grant"  x agent $SSH root@hosta true
request --hosts hosta --user root --for 3m --reason "e2e session" || exit 1
SESSION=$ID
refused "no root login while the request is pending"  x agent $SSH root@hosta true
says    "the console cannot approve"                  "approved with a passkey" x broker secondkey admin approve "$ID"
sleep 1
prints  "one notification per channel so far: read access and refusals sent none" "2" bash -c "docker compose exec -T intruder sh -c 'wc -l < /tmp/notifications.log' | tr -d ' '"
works   "the Telegram one goes to the bot's sendMessage for the chat" bash -c "docker compose exec -T intruder cat /tmp/notifications.log | grep sendMessage | grep -q 'chat_id.*4242'"
works   "it links to the request"                     bash -c "docker compose exec -T intruder cat /tmp/notifications.log | grep -q '\"click\":\"$URL/?r=$ID\"'"
works   "it names the agent, mode and host count"     bash -c "docker compose exec -T intruder cat /tmp/notifications.log | grep -q 'ops-agent asks for a session as root on 1 host'"
refused "it does not carry the agent's reason"        bash -c "docker compose exec -T intruder cat /tmp/notifications.log | grep -q 'e2e session'"
says    "a real passkey signature made for something else approves nothing" "different challenge" tk forge "$ID"
works   "the first page shows the request to a signed-in approver" bash -c "./bin/testkey --url $URL --key $TMP/testkey.json get '/?r=$ID' | grep -q 'e2e session'"
works   "an old link to the Inbox still lands there"  bash -c "./bin/testkey --url $URL --key $TMP/testkey.json get /inbox | grep -q 'e2e session'"
works   "approved with the passkey"                   approve
prints  "root login works after approval"             "root" x agent $SSH root@hosta id -un
GRANT=/root/.secondkey/grants/$SESSION

section "Scope is enforced by the hosts (acceptance 2)"
works   "control: the certificate is accepted by host A"   raw agent "$GRANT" root@$SK_NET.101 true
refused "the same certificate is refused by host B"        raw agent "$GRANT" root@$SK_NET.102 true
refused "and by the command-only host"                     raw agent "$GRANT" root@$SK_NET.103 true

section "A copied certificate is useless elsewhere (acceptance 4)"
x agent secondkey ssh --user root hosta -- true </dev/null   # make sure the certificate is fresh before copying
x agent tar -C /root/.secondkey/grants -cf - "$SESSION" | x intruder tar -C /tmp -xf -
x agent cp -r "$GRANT" /tmp/copy
refused "key and certificate copied to another machine are refused"  raw intruder "/tmp/$SESSION" root@$SK_NET.101 true
works   "control: the same copy still works from the agent's address" raw agent /tmp/copy root@$SK_NET.101 true

section "Renewal keeps a live grant working past cert_ttl"
sleep $((CERT_TTL + 3))
prints  "root login still works after the first certificate expired"  "root" x agent $SSH root@hosta id -un
refused "the first certificate itself has expired (acceptance 5)"      raw agent /tmp/copy root@$SK_NET.101 true
works   "the renewal loop logged a renewal"  x agent grep -q "renewed $SESSION" /root/.secondkey/daemon.log

section "Release ends a grant within cert_ttl"
x agent cp -r "$GRANT" /tmp/stash
works   "release"                                         x agent secondkey release "$SESSION"
refused "the client deleted its key and certificate"      x agent test -e "$GRANT/key"
works   "a stashed copy works until its certificate expires" raw agent /tmp/stash root@$SK_NET.101 true
sleep $((CERT_TTL + 3))
refused "and is refused afterwards: nothing renews it"    raw agent /tmp/stash root@$SK_NET.101 true

section "command: one exact command (acceptance 3)"
request --hosts crown --user root --repeat --command 'echo ran-as-$(id -un); cat' --reason "e2e command" || exit 1
works   "approved with the passkey"                    approve
prints  "the approved command runs"                    "ran-as-root" x agent $SSH root@crown
prints  "a different command is replaced by it"        "ran-as-root" x agent $SSH root@crown 'echo something-else'
prints  "standard input is closed to the command"      "ran-as-root" x agent bash -c "echo injected | $SSH root@crown"
says    "a terminal is refused, so no interactive shell" "PTY allocation request failed" x agent $SSH -tt root@crown

section "A command runs at most once on each host"
request --hosts label:guest --user root --command 'echo once-on-$(hostname)' --reason "e2e once" || exit 1
works   "approved with the passkey"                    approve
ONCE=/root/.secondkey/grants/$ID
prints  "it runs on host A"                            "once-on-hosta" raw agent "$ONCE" root@$SK_NET.101
says    "a second run on the same host is refused"     "already run its command" raw agent "$ONCE" root@$SK_NET.101
prints  "host B still gets its one run"                "once-on-hostb" raw agent "$ONCE" root@$SK_NET.102
sleep $((CERT_TTL / 2 + 3))
works   "the certificate has been renewed since"       x agent grep -q "renewed $ID" /root/.secondkey/daemon.log
says    "a renewed certificate cannot run it again"    "already run its command" raw agent "$ONCE" root@$SK_NET.101
x hostb rm -rf /var/lib/secondkey-once
request --hosts hostb --user root --command 'echo unguarded' --reason "e2e missing marker dir" || exit 1
approve
says    "a host without the marker directory refuses to run it" "run host-setup again" raw agent "/root/.secondkey/grants/$ID" root@$SK_NET.102
x broker secondkey admin host-setup hostb | x hostb sh >/dev/null 2>&1

section "MCP: the agent asks and acts through tools"
mcp() { python3 ./mcp_call.py "$@"; }
works   "the tools are listed"                          bash -c "python3 ./mcp_call.py --list | grep -q request_access && python3 ./mcp_call.py --list | grep -q ssh_run"
works   "ssh_run reads with no approval"                bash -c "python3 ./mcp_call.py ssh_run '{\"host\":\"hosta\",\"command\":\"id -un\"}' | grep -q '^sk-read'"
says    "a request outside the policy is refused with the reason" "no rule allows session as root on crown" mcp request_access '{"hosts":["crown"],"user":"root","reason":"e2e"}'
mcp request_access '{"hosts":["crown"],"user":"root","command":"echo mcp-$(id -un)","reason":"e2e mcp","wait_seconds":2}' >"$TMP/mcp.out" 2>&1
works   "request_access returns while the human has not answered"  grep -q "waiting for a human" "$TMP/mcp.out"
sleep 1
NOTES=$(docker compose exec -T intruder sh -c 'wc -l < /tmp/notifications.log' | tr -d ' ')
mcp request_access '{"hosts":["crown"],"user":"root","command":"echo mcp-$(id -un)","reason":"e2e mcp, asked again","wait_seconds":1}' >/dev/null 2>&1
sleep 1
prints  "asking again joins the waiting request: one in the Inbox" "1" bash -c "docker compose exec -T broker secondkey admin pending --json | grep -c '\"agent\"'"
prints  "and sends no second notification"  "$NOTES" bash -c "docker compose exec -T intruder sh -c 'wc -l < /tmp/notifications.log' | tr -d ' '"
ID=$(pending_id)
tk approve "$ID" >/dev/null
works   "wait_for_request picks it up in a new process"  bash -c "python3 ./mcp_call.py wait_for_request '{\"id\":\"$ID\"}' | grep -q 'at most once on each host'"
works   "ssh_run runs the approved command"             bash -c "python3 ./mcp_call.py ssh_run '{\"host\":\"crown\",\"grant\":\"$ID\"}' | grep -q '^mcp-root'"
says    "and reports that a second run is refused"      "already run its command" mcp ssh_run "{\"host\":\"crown\",\"grant\":\"$ID\"}"
works   "give_back_access hands the grant back"         mcp give_back_access "{\"id\":\"$ID\"}"

section "A grant the approver opens first"
works   "opened with the passkey"  tk --agent ops-agent --user root --hosts hostb --for 2m --note "e2e opened" open
OPEN=$(x broker secondkey admin grants --json | python3 -c 'import json,sys; print(next(g["id"] for g in json.load(sys.stdin) if g.get("open")))')
works   "a matching request is granted at once, with no prompt"  x agent secondkey request --hosts hostb --user root --reason "under the opened grant"
prints  "nothing was left pending"                    "no pending requests" x broker secondkey admin pending
prints  "root login works under it"                   "root" x agent secondkey ssh --user root hostb -- id -un
works   "revoked with the passkey"                    tk revoke "$OPEN"
refused "revoking it ends what was issued under it"   bash -c "docker compose exec -T broker secondkey admin grants --json | grep -q '$OPEN'"

section "The pages"
prints  "a page without a sign-in redirects to the sign-in page"  "303" curl -s -o /dev/null -w '%{http_code}' "$URL/"
prints  "page data without a sign-in is refused"                  "401" curl -s -o /dev/null -w '%{http_code}' "$URL/ui/state"
works   "Activity shows a refusal by policy"       bash -c "./bin/testkey --url $URL --key $TMP/testkey.json get /activity | grep -q 'Refused by policy'"
works   "Activity shows who approved, with the passkey on record"  bash -c "./bin/testkey --url $URL --key $TMP/testkey.json get '/activity?status=released' | grep -q 'tester, passkey signature on record'"
works   "the first page offers the session rule to open" bash -c "./bin/testkey --url $URL --key $TMP/testkey.json get / | grep -q 'data-act=.open.'"

section "A denied request ends with a clear signal"
request --hosts hostb --user root --reason "e2e deny" || exit 1
tk deny "$ID" >/dev/null
wait "$REQ_PID"; rc=$?
if [ "$rc" = 3 ]; then ok "the client exits with status 3"; else bad "the client exited with $rc, want 3"; fi
refused "an identical request is refused without asking again"  x agent secondkey request --hosts hostb --user root --reason "again"

section "Audit trail (acceptance 7)"
works   "the audit log verifies"  x broker secondkey admin log verify
works   "sshd on the host logged the grant's Key ID and serial"  x hosta grep -Eq "ID $SESSION/ops-agent/tester \(serial [0-9]+\)" /var/log/sshd.log
x broker sh -c 'mkdir -p /tmp/tamper && cp /var/lib/secondkey/audit.log /tmp/tamper/ && sed -i "0,/ops-agent/s//ops-agenz/" /tmp/tamper/audit.log'
refused "an edited copy of the log fails verification"  x broker secondkey admin log verify --state-dir /tmp/tamper

section "With the broker stopped, access runs out (acceptance 1)"
request --hosts hostb --user root --for 3m --repeat --command 'id -un' --reason "e2e outage" || exit 1
approve
# Use this grant's own key: the agent may still hold other certificates for the same host.
OUTAGE=/root/.secondkey/grants/$ID
x agent cp -r "$OUTAGE" /tmp/outage
prints  "control: the grant works while the broker is up"  "root" raw agent "$OUTAGE" root@$SK_NET.102
x broker pkill -f 'secondkey (signer|serve)'
sleep $((CERT_TTL + 3))
refused "root login fails once the last certificate expires"  raw agent /tmp/outage root@$SK_NET.102
refused "and no grant on the agent machine still opens a root shell"  x agent $SSH root@hostb true
refused "read access fails too"                              x agent secondkey ssh hosta -- true

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
