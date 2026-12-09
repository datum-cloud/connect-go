#!/usr/bin/env bash
# Copyright 2026 Datum Cloud, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
# Usage: release-gates-test.sh
#
# Tests the Release workflow's gates, release-commit.sh and
# release-checks.sh, without GitHub: the commit gate against a throwaway
# repository with its own origin, and the checks gate against a stub gh
# that serves canned check-run responses through the gate's own jq filter.
# Covers the paths that publish nothing as well as the one that passes.
# Needs bash, git and jq. Run by `task test:release-gates`.

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

failures=0
pass() { echo "ok   $1"; }
fail() {
  echo "FAIL $1"
  failures=$((failures + 1))
}

# expect NAME STATUS PATTERN CMD...: runs CMD and checks that it exits with
# STATUS and that its output matches the extended regular expression
# PATTERN.
expect() {
  local name="$1" want="$2" pattern="$3"
  shift 3
  local out got=0
  out="$("$@" 2>&1)" || got=$?
  if [ "$got" -ne "$want" ]; then
    fail "$name: exit status $got, want $want"
    printf '%s\n' "$out" | sed 's/^/     /'
    return
  fi
  if ! grep -Eq -- "$pattern" <<<"$out"; then
    fail "$name: output doesn't match /$pattern/"
    printf '%s\n' "$out" | sed 's/^/     /'
    return
  fi
  pass "$name"
}

##
## release-commit.sh
##

export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1

git init --quiet --bare "$tmp/origin.git"
git init --quiet --initial-branch=main "$tmp/work"
cd "$tmp/work"
git remote add origin "$tmp/origin.git"
git commit --quiet --allow-empty -m 'feat: first'
git commit --quiet --allow-empty -m 'fix: second'
on_main="$(git rev-parse HEAD)"
git push --quiet origin main
git switch --quiet -c topic
git commit --quiet --allow-empty -m 'feat: not merged'
off_main="$(git rev-parse HEAD)"
git push --quiet origin topic
git switch --quiet main
git tag v0.1.0 "$on_main"
git tag -a -m v0.1.1 v0.1.1 "$on_main"
git tag v0.2.0 "$off_main"

commit="$here/release-commit.sh"
export GITHUB_OUTPUT="$tmp/output"

: >"$GITHUB_OUTPUT"
expect 'commit: a lightweight tag on main passes' 0 "names $on_main, which is on main" \
  "$commit" v0.1.0 refs/tags/v0.1.0
if [ "$(cat "$GITHUB_OUTPUT")" = "sha=$on_main" ]; then
  pass 'commit: writes the commit to the step outputs'
else
  fail "commit: step outputs are $(cat "$GITHUB_OUTPUT"), want sha=$on_main"
fi
expect 'commit: an annotated tag names its commit' 0 "names $on_main, which is on main" \
  "$commit" v0.1.1 refs/tags/v0.1.1
expect 'commit: a prerelease version passes' 0 'which is on main' \
  "$commit" v0.1.0-rc.1 "$on_main"
expect 'commit: a commit not on main is refused' 1 "names $off_main, which is not on main" \
  "$commit" v0.2.0 refs/tags/v0.2.0
expect 'commit: a branch other than main is refused' 1 'which is not on main' \
  "$commit" v0.2.0 topic
for bad in v1.0 1.0.0 v01.0.0 v1.0.0+build v1.0.0-; do
  expect "commit: version $bad is refused" 1 'is not a semantic version' \
    "$commit" "$bad" "$on_main"
done
expect 'commit: a ref that names nothing is refused' 1 "doesn't name a commit" \
  "$commit" v0.1.0 refs/tags/v9.9.9

##
## release-checks.sh
##

# The stub gh answers `gh api ... --jq FILTER` by running FILTER over the
# next response in $GH_STUB_DIR (1.json, 2.json, ...), repeating the last
# one once they run out.
mkdir -p "$tmp/bin"
cat >"$tmp/bin/gh" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
filter=.
while [ "$#" -gt 0 ]; do
  case "$1" in
    --jq) filter="$2"; shift 2 ;;
    *) shift ;;
  esac
done
n=$(( $(cat "$GH_STUB_DIR/calls" 2>/dev/null || echo 0) + 1 ))
echo "$n" >"$GH_STUB_DIR/calls"
response="$GH_STUB_DIR/$n.json"
if [ ! -e "$response" ]; then
  response="$(ls "$GH_STUB_DIR"/*.json | sort -V | tail -n 1)"
fi
if [ -e "$GH_STUB_DIR/fail" ]; then
  echo 'gh: HTTP 502' >&2
  exit 1
fi
jq -r "$filter" "$response"
STUB
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH"
export RELEASE_CHECKS_INTERVAL=0

# fixture FILE: writes a check-runs response to FILE from lines of
# NAME|STATUS|CONCLUSION[|APP] on stdin. An empty CONCLUSION is null, and
# APP defaults to github-actions.
fixture() {
  jq -Rn '{check_runs: [inputs | split("|") | {
    name: .[0],
    status: .[1],
    conclusion: (if .[2] == "" then null else .[2] end),
    app: {slug: (.[3] // "github-actions")}
  }]}' >"$1"
}

# scenario NAME: starts a fresh stub directory for the next case.
scenario() {
  export GH_STUB_DIR="$tmp/gh-$1"
  mkdir -p "$GH_STUB_DIR"
}

checks="$here/release-checks.sh"
sha=0123456789abcdef0123456789abcdef01234567

scenario passed
fixture "$GH_STUB_DIR/1.json" <<'RUNS'
Lint, test and cross-compile|completed|success
Test on macOS|completed|success
GoReleaser snapshot|completed|success
Contract scenarios|completed|success
Some other check|completed|failure
RUNS
expect 'checks: every required check passed' 0 "Every required check passed on $sha" \
  "$checks" example/repo "$sha"

scenario failed
fixture "$GH_STUB_DIR/1.json" <<'RUNS'
Lint, test and cross-compile|completed|failure
Test on macOS|completed|success
GoReleaser snapshot|completed|cancelled
Contract scenarios|in_progress|
RUNS
expect 'checks: a failed check is refused at once' 1 \
  "Checks did not pass on $sha: Lint, test and cross-compile \(failure\); GoReleaser snapshot \(cancelled\)$" \
  env RELEASE_CHECKS_TIMEOUT=3600 "$checks" example/repo "$sha"

for conclusion in skipped neutral cancelled timed_out action_required; do
  scenario "$conclusion"
  fixture "$GH_STUB_DIR/1.json" <<RUNS
Lint, test and cross-compile|completed|success
Test on macOS|completed|$conclusion
GoReleaser snapshot|completed|success
Contract scenarios|completed|success
RUNS
  expect "checks: a $conclusion check is refused" 1 "Test on macOS \($conclusion\)" \
    "$checks" example/repo "$sha"
done

scenario missing
fixture "$GH_STUB_DIR/1.json" <<'RUNS'
Lint, test and cross-compile|completed|success
GoReleaser snapshot|completed|success
Contract scenarios|completed|success
RUNS
expect 'checks: a missing check is refused at the deadline' 1 \
  "Checks have not completed on $sha: Test on macOS$" \
  env RELEASE_CHECKS_TIMEOUT=0 "$checks" example/repo "$sha"

scenario none
fixture "$GH_STUB_DIR/1.json" </dev/null
expect 'checks: a commit with no check runs is refused' 1 'Checks have not completed' \
  env RELEASE_CHECKS_TIMEOUT=0 "$checks" example/repo "$sha"

scenario other-app
fixture "$GH_STUB_DIR/1.json" <<'RUNS'
Lint, test and cross-compile|completed|success
Test on macOS|completed|success|some-other-app
GoReleaser snapshot|completed|success
Contract scenarios|completed|success
RUNS
expect "checks: a check run from another app doesn't count" 1 \
  'Checks have not completed on .*: Test on macOS$' \
  env RELEASE_CHECKS_TIMEOUT=0 "$checks" example/repo "$sha"

scenario rerun
fixture "$GH_STUB_DIR/1.json" <<'RUNS'
Lint, test and cross-compile|completed|success
Test on macOS|completed|success
Test on macOS|completed|failure
GoReleaser snapshot|completed|success
Contract scenarios|completed|success
RUNS
expect 'checks: one failed run of a check is refused' 1 'Test on macOS \(failure,success\)' \
  "$checks" example/repo "$sha"

scenario waits
fixture "$GH_STUB_DIR/1.json" <<'RUNS'
Lint, test and cross-compile|completed|success
Test on macOS|queued|
GoReleaser snapshot|in_progress|
RUNS
fixture "$GH_STUB_DIR/2.json" <<'RUNS'
Lint, test and cross-compile|completed|success
Test on macOS|completed|success
GoReleaser snapshot|completed|success
Contract scenarios|completed|success
RUNS
expect 'checks: running checks are waited for' 0 \
  "Every required check passed on $sha" \
  env RELEASE_CHECKS_TIMEOUT=3600 "$checks" example/repo "$sha"
if [ "$(cat "$GH_STUB_DIR/calls")" = 2 ]; then
  pass 'checks: read the check runs again after waiting'
else
  fail "checks: read the check runs $(cat "$GH_STUB_DIR/calls") times, want 2"
fi

scenario gh-fails
fixture "$GH_STUB_DIR/1.json" </dev/null
touch "$GH_STUB_DIR/fail"
expect 'checks: a failed API call is refused' 1 'HTTP 502' \
  env RELEASE_CHECKS_TIMEOUT=3600 "$checks" example/repo "$sha"

##
## release.yaml runs these scripts, not copies of them
##

workflow="$here/../workflows/release.yaml"
for script in release-commit.sh release-checks.sh; do
  if grep -Eq "^ +run: \.github/scripts/$script " "$workflow"; then
    pass "workflow: release.yaml runs $script"
  else
    fail "workflow: release.yaml doesn't run .github/scripts/$script"
  fi
done
for inline in 'merge-base --is-ancestor' 'check-runs?filter'; do
  if grep -Fq -- "$inline" "$workflow"; then
    fail "workflow: release.yaml has an inline copy of a gate ($inline)"
  else
    pass "workflow: release.yaml has no inline copy of a gate ($inline)"
  fi
done

if [ "$failures" -gt 0 ]; then
  echo "$failures release gate test(s) failed."
  exit 1
fi
echo 'Every release gate test passed.'
