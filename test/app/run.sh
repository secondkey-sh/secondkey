#!/usr/bin/env bash
# The menu bar app's tests, one line each:  test/app/run.sh [WORD...]
#
# Builds app/macos/*.swift with the tests here and the app-ui skill's views (-D PROBE -D TESTS),
# and test/app/contract, the Go side of the app's talk with the local agent; then runs them.
# WORD: only the tests whose name holds it.
#
# Nothing here touches the installed SecondKey, the real agent's socket, ~/.secondkey, ~/.ssh or
# the app's preferences: the agents are fakes on sockets in temporary folders. No window,
# administrator dialog, Touch ID, notification, terminal or browser opens; no network is used.
set -euo pipefail
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"

BUILD=$(mktemp -d "${TMPDIR:-/tmp}/secondkey-apptests.XXXXXX")
# SK_KEEP_BUILD=1 keeps the built program, to run it under a debugger or sample.
trap '[ -n "${SK_KEEP_BUILD:-}" ] || rm -rf "$BUILD"' EXIT

go build -o "$BUILD/contract" ./test/app/contract
# Swift takes top-level code only from a file called main.swift; the views come from the skill.
swiftc -D PROBE -D TESTS -target "$(uname -m)-apple-macos14" \
  app/macos/*.swift .claude/skills/app-ui/panes.swift test/app/*.swift \
  -o "$BUILD/secondkey-app-tests" 2>"$BUILD/build.log" || { grep -E 'error' -A3 "$BUILD/build.log" >&2 || cat "$BUILD/build.log" >&2; exit 1; }

# macOS complains on standard error about a program run from a temporary folder; it means nothing here.
# A home folder of its own: the app's preferences, ~/.ssh/config and ~/.secondkey as the tests
# see them are in it, empty, and go with it.
mkdir -p "$BUILD/home"
CFFIXED_USER_HOME="$BUILD/home" SK_CONTRACT="$BUILD/contract" SK_FIXTURE=.claude/skills/app-ui/fixture.json \
  "$BUILD/secondkey-app-tests" "$@" 2> >(grep -v sandbox_extension_issue_file_to_process >&2)
