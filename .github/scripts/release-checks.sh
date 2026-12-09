#!/usr/bin/env bash
# Copyright 2026 Datum Cloud, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
# Usage: release-checks.sh REPOSITORY SHA
#
# The Release workflow's second gate. Reads SHA's check runs through
# `gh api` and waits for the checks a push to main runs to pass. Each must
# have completed with success; skipped, neutral or cancelled don't count.
# A check that is still queued or running is waited for, so a release
# started just after a merge doesn't fail. Only check runs created by
# GitHub Actions count.
#
# Exits 0 once every required check passed, and 1 as soon as one completed
# with anything but success, or when one is still missing or running at the
# deadline.
#
# Environment:
#   RELEASE_CHECKS_TIMEOUT   seconds to wait for the checks (default 1800)
#   RELEASE_CHECKS_INTERVAL  seconds between reads (default 30)
#
# release-gates-test.sh tests it with a stub gh.

set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 REPOSITORY SHA" >&2
  exit 2
fi
repository="$1"
sha="$2"

# Keep in step with RELEASING.md.
required=(
  'Lint, test and cross-compile'
  'Test on macOS'
  'GoReleaser snapshot'
  'Contract scenarios'
)

# join prints its arguments separated by "; ".
join() {
  local out
  out="$(printf '%s; ' "$@")"
  echo "${out%; }"
}

deadline=$((SECONDS + ${RELEASE_CHECKS_TIMEOUT:-1800}))
while :; do
  runs="$(gh api --paginate \
    "repos/${repository}/commits/${sha}/check-runs?filter=latest&per_page=100" \
    --jq '.check_runs[] | select(.app.slug == "github-actions") | [.name, .status, (.conclusion // "")] | @tsv')"
  waiting=()
  failed=()
  for name in "${required[@]}"; do
    matches="$(awk -F'\t' -v n="$name" '$1 == n' <<<"$runs")"
    if [ -z "$matches" ] || awk -F'\t' '$2 != "completed" { found = 1 } END { exit !found }' <<<"$matches"; then
      waiting+=("$name")
    elif awk -F'\t' '$3 != "success" { found = 1 } END { exit !found }' <<<"$matches"; then
      failed+=("$name ($(cut -f3 <<<"$matches" | sort -u | paste -sd, -))")
    fi
  done
  if [ "${#failed[@]}" -gt 0 ]; then
    echo "::error::Checks did not pass on $sha: $(join "${failed[@]}")"
    exit 1
  fi
  if [ "${#waiting[@]}" -eq 0 ]; then
    echo "Every required check passed on $sha."
    exit 0
  fi
  if [ "$SECONDS" -ge "$deadline" ]; then
    echo "::error::Checks have not completed on $sha: $(join "${waiting[@]}")"
    exit 1
  fi
  echo "Waiting for: $(join "${waiting[@]}")"
  sleep "${RELEASE_CHECKS_INTERVAL:-30}"
done
