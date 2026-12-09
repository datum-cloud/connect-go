#!/usr/bin/env bash
# Copyright 2026 Datum Cloud, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
# Usage: release-commit.sh VERSION REF
#
# The Release workflow's first gate. Checks that VERSION is a Go module
# semantic version and that REF, a tag, branch or commit, names a commit on
# the origin remote's main branch. Prints the commit and, under GitHub
# Actions, writes it to the step's outputs as sha.
#
# Run from a clone whose origin is the repository being released.
# release-gates-test.sh tests it.

set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 VERSION REF" >&2
  exit 2
fi
version="$1"
ref="$2"

# A Go module version: vMAJOR.MINOR.PATCH with an optional prerelease
# suffix.
semver='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$'
if ! [[ "$version" =~ $semver ]]; then
  echo "::error::$version is not a semantic version (vMAJOR.MINOR.PATCH[-PRERELEASE])."
  exit 1
fi

git fetch --quiet --no-tags origin +refs/heads/main:refs/remotes/origin/main

# The commit REF names, whether it is an annotated tag or not.
if ! sha="$(git rev-parse --verify --quiet "${ref}^{commit}")"; then
  echo "::error::$ref doesn't name a commit."
  exit 1
fi
if ! git merge-base --is-ancestor "$sha" refs/remotes/origin/main; then
  echo "::error::$ref names $sha, which is not on main. Release a commit on main."
  exit 1
fi

echo "$ref names $sha, which is on main."
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  echo "sha=$sha" >> "$GITHUB_OUTPUT"
fi
