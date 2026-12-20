#!/usr/bin/env bash
# Every check AGENTS.md asks for before saying a change works, one line each.
#
#   .claude/skills/check/check.sh          everything: format, build, unit tests, the app's tests, both end-to-end runs
#   .claude/skills/check/check.sh --fast   no end-to-end runs; for the middle of the work
#
# Each check's full output is kept in a log folder, named at the end. A check that could not
# run counts as not passed: the script exits 0 only when every check ran and passed.
set -uo pipefail
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)" || exit 2

FAST=no
case "${1:-}" in
  --fast) FAST=yes ;;
  '') ;;
  *) echo "usage: $0 [--fast]" >&2; exit 2 ;;
esac

LOGS=$(mktemp -d "${TMPDIR:-/tmp}/secondkey-check.XXXXXX")
failed=0
notrun=0

# run NAME CMD...   passes if the command succeeds; on failure shows the end of its output
run() {
  local name=$1 start=$SECONDS log
  shift
  log=$LOGS/$(echo "$name" | tr -c 'a-zA-Z0-9\n' '-').log
  if "$@" >"$log" 2>&1 </dev/null; then
    printf '  ok    %-34s %s\n' "$name" "$(note "$log" $((SECONDS - start)))"
  else
    printf '  FAIL  %-34s %s\n' "$name" "$(note "$log" $((SECONDS - start)))"
    tail -25 "$log" | sed 's/^/          /'
    failed=$((failed + 1))
  fi
}
# The end-to-end scripts count their own checks; show the count beside the time.
note() {
  local count
  count=$(grep -E '^[0-9]+ passed, [0-9]+ failed$' "$1" | tail -1)
  echo "${count:+$count, }$2s"
}
skip() { printf '  NOT RUN  %-31s %s\n' "$1" "$2"; notrun=$((notrun + 1)); }

unformatted() {
  local out
  # Not a file that is deleted and not committed yet.
  out=$(git ls-files -z '*.go' | while IFS= read -r -d '' f; do [ ! -f "$f" ] || printf '%s\0' "$f"; done | xargs -0 gofmt -l) || return 1
  [ -z "$out" ] || { echo "gofmt would change:"; echo "$out"; return 1; }
}
scripts_parse() {
  local f rc=0
  for f in packaging/macos/*.sh test/e2e/*.sh test/app/*.sh; do
    [ -f "$f" ] || continue
    case "$(head -1 "$f")" in *bash*) bash -n "$f" || rc=1 ;; *) sh -n "$f" || rc=1 ;; esac
  done
  return $rc
}
programs() {
  go build -o bin/secondkey ./cmd/secondkey &&
    swiftc -O helper/enclave/main.swift -o bin/secondkey-enclave
}

echo "Checks on $(git rev-parse --short HEAD)$([ -n "$(git status --porcelain --untracked-files=no)" ] && echo ' with uncommitted changes')"
run "gofmt" unformatted
run "go build ./..." go build ./...
run "go vet ./..." go vet ./...
run "shell scripts parse" scripts_parse
run "bin/secondkey and the helper" programs
run "menu bar app builds" packaging/macos/build-app.sh
# Fast enough for --fast too: no containers, no chip, about twenty seconds with its build.
run "test/app/run.sh" test/app/run.sh
run "go test ./..." go test ./...

if [ "$FAST" = yes ]; then
  skip "test/e2e/enclave.sh" "--fast"
  skip "test/e2e/run.sh" "--fast"
else
  # enclave.sh uses fixed ports and one work folder: two runs at once break each other.
  if lsof -nP -iTCP:"${SK_PORT:-8446}" -sTCP:LISTEN >/dev/null 2>&1; then
    skip "test/e2e/enclave.sh" "port ${SK_PORT:-8446} is in use: another run, or one left by STOP_AT or KEEP=1"
  else
    # A Unix socket path holds about 100 bytes on macOS; a worktree's path is too long.
    if [ -z "${SK_WORK:-}" ] && [ ${#PWD} -gt 60 ]; then
      SK_WORK=$(mktemp -d /tmp/ske.XXXXXX)
      export SK_WORK
    fi
    run "test/e2e/enclave.sh" test/e2e/enclave.sh
  fi
  if ! docker info >/dev/null 2>&1; then
    skip "test/e2e/run.sh" "OrbStack is not running (docker info fails); orb start"
  elif [ -n "$(docker compose -p secondkey-test ps -q 2>/dev/null)" ]; then
    skip "test/e2e/run.sh" "the secondkey-test estate is up: another run, or one left by KEEP=1"
  else
    run "test/e2e/run.sh" test/e2e/run.sh
  fi
fi

echo
echo "logs: $LOGS"
if [ "$failed" = 0 ] && [ "$notrun" = 0 ]; then
  echo "all checks passed"
elif [ "$failed" = 0 ]; then
  echo "$notrun not run; the rest passed. Not enough to say the change works."
  exit 3
else
  echo "$failed failed, $notrun not run"
  exit 1
fi
