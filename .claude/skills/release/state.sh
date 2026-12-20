#!/usr/bin/env bash
# Where the releases stand, read fresh: what is tagged, what GitHub offers, what this Mac
# runs, what has changed since, and the next version number. Changes nothing.
#
#   .claude/skills/release/state.sh
set -uo pipefail
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)" || exit 2
SITE=${SECONDKEY_SITE:-https://secondkey.secondstack.ai}
RELEASES=${SECONDKEY_RELEASES:-https://github.com/secondkey-sh/secondkey/releases}

tag=$(git tag --list 'v[0-9]*' --sort=-v:refname | head -1)
tagged=${tag#v}
onsite=$(curl -fsSL --max-time 15 "$RELEASES/latest/download/latest.json" 2>/dev/null | plutil -extract version raw -o - - 2>/dev/null || true)
here=$(cat /Library/SecondKey/VERSION 2>/dev/null || true)
pages=$(grep -ohE 'SecondKey-[0-9]+\.[0-9]+\.[0-9]+\.pkg' site/quickstart.html site/agent.md | sort -u | tr '\n' ' ')

echo "last tag:        ${tag:-none}  ($(git log -1 --format='%h %s' "$tag" 2>/dev/null | cut -c1-70))"
echo "latest release:  ${onsite:-could not read $RELEASES/latest/download/latest.json}"
echo "installed here:  ${here:-nothing in /Library/SecondKey}"
echo "pages name:      $pages"

# The newest of the tag, the latest release and what this Mac runs, plus one in the last place.
newest=$(printf '%s\n%s\n%s\n' "${tagged:-0.0.0}" "${onsite:-0.0.0}" "$(echo "$here" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' || echo 0.0.0)" | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)
next=$(echo "$newest" | awk -F. '{print $1 "." $2 "." $3 + 1}')
echo "next version:    $next  (a new feature area may want the middle number instead)"

echo
if [ -n "$onsite" ] && [ "$onsite" != "$tagged" ]; then
  echo "UNFINISHED: GitHub offers $onsite and the last tag here is ${tag:-none}. Finish that release first:"
  echo "  .claude/skills/release/verify.sh $onsite"
  echo
fi

echo "head:            $(git log -1 --format='%h %s' | cut -c1-80)  on $(git branch --show-current)"
# The pages are not in the package; release.sh itself changes two of them.
dirty=$(git status --porcelain --untracked-files=no | grep -v ' site/' || true)
pages_dirty=$(git status --porcelain -- site)
if [ -n "$dirty" ]; then
  echo "uncommitted:     commit first: release.sh builds from the commit alone, so these would not be in the package:"
  echo "$dirty" | sed 's/^/                 /'
else
  echo "uncommitted:     nothing that goes in the package"
fi
[ -z "$pages_dirty" ] || echo "pages changed:   $(echo "$pages_dirty" | awk '{print $2}' | tr '\n' ' ')"
git fetch -q --tags origin 2>/dev/null || echo "                 (could not reach origin; the next line may be stale)"
echo "not pushed:      $(git rev-list --count '@{u}..HEAD' 2>/dev/null || echo '?') commits"

if [ -n "$tag" ]; then
  echo
  echo "since $tag:"
  git log --format='  %h %s' "$tag..HEAD" | cut -c1-110
  # What reaches an installed Mac is in the package; pages and docs are not.
  code=$(git diff --name-only "$tag" -- cmd internal helper app packaging go.mod go.sum; git diff --name-only -- cmd internal helper app packaging go.mod go.sum)
  site=$(git diff --name-only "$tag" -- site; git diff --name-only -- site)
  if [ -n "$code" ]; then
    echo "  the package changes ($(echo "$code" | sort -u | wc -l | tr -d ' ') files in cmd, internal, helper, app, packaging): a release, $next"
  elif [ -n "$site" ]; then
    echo "  only the site's pages changed: no new version; commit and push them, and the push publishes the site"
  else
    echo "  nothing that reaches an installed Mac or the site: no release needed"
  fi
fi
