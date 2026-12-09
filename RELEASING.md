# Releasing connect-go

connect-go is a Go module. A release is a version tag on `main`: Go fetches
the module from the tag, and the [Release workflow](.github/workflows/release.yaml)
publishes a GitHub release for it with release notes and the release-mode
conformance report for the tagged commit. GoReleaser
([`.goreleaser.yaml`](.goreleaser.yaml)) writes the release; it builds no
binaries.

## First release

The first tag changes what `go get go.datum.net/connect-go@latest`
resolves to, from a pseudo-version of `main` to the tag. Before tagging
it, as well as the steps below:

- [ ] **Review the README's Install section.** It must read correctly once
  the tag exists: it recommends `go get go.datum.net/connect-go@latest`,
  offers `@main` for changes that aren't released, and says nothing about
  whether a release exists. `TestReadmeInstallUsesPublishedModule` checks
  this wording, and that the contract version the README names is
  `connect.ContractVersion`. The release version is the tag; don't change
  the contract version to match it.
- [ ] **Review the README's pre-release warning and Known limits.** They
  must describe the code being tagged.
- [ ] **Choose a v0 version**, such as `v0.1.0`. A v0 release lets the API
  change; `v1.0.0` promises that it won't.
- [ ] **Add the release notes file** for that version under
  `.github/release-notes/`, with the behavior changes since the
  pseudo-versions consumers have used. See "Before you tag".
- [ ] **Dry-run the release** of the candidate with that version, and read
  the notes it writes. See "Dry-run the release".

After the Release workflow has published it, check what `@latest`
resolves to:

```sh
GOPROXY=https://proxy.golang.org go list -m go.datum.net/connect-go@latest
```

For a release tag such as `v0.1.0`, it prints that tag. Go prefers a
release to a prerelease, but with no release tagged it takes the newest
prerelease, so a first tag of `v0.1.0-rc.1` also moves `@latest` off
`main`'s pseudo-version, to the release candidate. Review the README with
that in mind before tagging a release candidate first.

## Before you tag

Pick the commit on `main` to release, the candidate, and check it yourself.
The workflow checks the same things, but a failure there leaves a tag that
names a commit you can't release.

1. **The candidate is on `main`.** Use a merge commit from `main`, not a
   pull request's branch:

   ```sh
   git fetch origin
   sha=$(git rev-parse origin/main)   # or the main commit you chose
   git merge-base --is-ancestor "$sha" origin/main && echo on main
   ```

2. **CI and Conformance passed on the candidate.** Every check that a push
   to `main` runs must have completed with success on that commit:
   `Lint, test and cross-compile`, `Test on macOS`, `GoReleaser snapshot`
   and `Contract scenarios`.

   ```sh
   gh api "repos/datum-cloud/connect-go/commits/$sha/check-runs?filter=latest" \
     --jq '.check_runs[] | [.name, .status, .conclusion] | @tsv'
   ```

   Each line should read `completed` and `success`. If a check failed,
   fix it on `main` and pick the new commit; don't tag over a red check.

3. **Full conformance passes on the candidate.** The push checks run
   `task conformance`, which passes while scenarios are pending. A release
   claims full conformance, so run the release check on the candidate:

   ```sh
   git switch --detach "$sha"
   task conformance:release
   ```

   It fails unless every scenario in the pinned contract is covered and
   proven by tests that all ran and passed, and names each scenario that
   blocks the release. See [CONFORMANCE.md](CONFORMANCE.md).

4. **Behavior changes are in the release notes.** The notes list the
   commit subjects since the previous tag, which don't say when existing
   code behaves differently. Read the changes since the previous tag, and
   describe each change in behavior that a consumer could trip over, with
   its effect and what to do about it, in
   `.github/release-notes/vMAJOR.MINOR.PATCH.md` under a
   `## Behavior changes` heading. Merge that file to `main` and release a
   commit that contains it. GoReleaser puts it in the notes after the
   install instructions. A prerelease uses its version's file
   (`v0.1.0-rc.1` uses `v0.1.0.md`), and a version with no file gets no
   hand-written notes. If you release under a different version than the
   file is named for, rename it first. Check the rendered notes before
   tagging:

   ```sh
   yq '.release.header' .goreleaser.yaml > /tmp/header.md
   GORELEASER_CURRENT_TAG=v0.1.0 go run github.com/goreleaser/goreleaser/v2@v2.20.5 \
     release --clean --skip=publish,validate --release-header-tmpl /tmp/header.md
   cat dist/CHANGELOG.md
   ```

   GoReleaser adds the header to the notes only when it publishes, so the
   command passes it as a template to show it in `dist/CHANGELOG.md`.

## Tag and publish

Tag the candidate with a semantic version and push the tag. A prerelease
suffix (`v0.1.0-rc.1`) publishes a prerelease.

```sh
git tag -a v0.1.0 -m v0.1.0 "$sha"
git push origin v0.1.0
```

The Release workflow then:

1. Checks that the tag is a semantic version and that its commit is on
   `main`.
2. Reads the commit's check runs and waits, up to 30 minutes, for the four
   checks above to complete. It stops if any of them is missing after that
   time, or completed with anything but success.
3. Runs `task conformance:contract` and `task conformance:release` on the
   commit again, and keeps the report.
4. Checks that the tag still names the verified commit, then runs
   GoReleaser. It publishes the release with notes grouped from the
   Conventional Commit subjects since the previous tag, and attaches the
   report as `conformance-report-<tag>.md`.

The run's summary shows the conformance report, and the
`conformance-release` artifact keeps the report and the `go test -json`
events for 90 days.

## If the workflow fails

Nothing is published unless every step before GoReleaser passed.

- **Checks still running or missing.** Wait for the push checks on `main`
  to finish, then re-run the failed jobs of the Release workflow.
- **The commit has no check runs at all.** Only a push to `main` runs the
  checks on a merge commit, so a commit that never had a push run of its
  own has none. Delete the tag and tag a commit whose check runs passed.
  If the commit is the head of `main`, you can instead run the CI and
  Conformance workflows on `main` from the Actions tab (both accept a
  manual run), wait for them to pass, and re-run the Release workflow.
- **The commit predates the release workflow.** The gate needs the
  `GoReleaser snapshot` check, which runs only on commits that contain the
  GoReleaser configuration. Tag a commit that contains it.
- **A check or the conformance check failed.** The commit can't be
  released. Delete the tag (`git push origin :refs/tags/v0.1.0`), fix the
  problem on `main` and tag the new commit. Go's module proxy may already
  have cached the tag's commit, so don't reuse a version that anyone could
  have fetched; tag the next patch version instead.

## Dry-run the release

The Release workflow also runs as a dry run, which tags nothing and
publishes nothing. It runs the same gates as a release, the
[commit check](.github/scripts/release-commit.sh) and the
[check-run check](.github/scripts/release-checks.sh), on a commit on
`main`, runs `task conformance:release` on it, and runs GoReleaser with
publishing skipped and a version that is never tagged. Its job token can
only read the repository.

Run one before the first release, and after changing the release
machinery, from the Actions tab (Release, then "Run workflow"), or:

```sh
gh workflow run release.yaml -R datum-cloud/connect-go \
  -f ref="$sha" -f version=v0.1.0
gh run watch -R datum-cloud/connect-go \
  "$(gh run list -R datum-cloud/connect-go -w release.yaml -L 1 --json databaseId -q '.[0].databaseId')"
```

`ref` is the candidate, a commit, branch or tag on `main`; it defaults to
`main`. `version` is the version to write the notes for, a semantic
version such as `v0.1.0`; the run refuses anything else. Leave it empty
for the version after the latest tag with a `-dryrun` suffix, such as
`v0.1.0-dryrun` while nothing is tagged.

The run's summary shows the release notes GoReleaser wrote, header and
footer included, and the `release-notes-dry-run` artifact keeps them. The
dry-run job also checks that the files the release attaches exist. A
dry run differs from a release in three ways:

- GoReleaser doesn't check that the version is tagged on the commit,
  since it isn't. The dry run checks the rest of that check, a clean
  worktree, itself.
- With no tag, GoReleaser can't find the previous release, so the notes
  list every commit up to the candidate, read from git. That is what the
  first release publishes; a later release lists only the commits since
  the previous tag, with each author's GitHub login.
- The release files are checked but not attached.

A pull request that changes the Release workflow, its scripts or
`.goreleaser.yaml` runs the dry run on the `main` commit it is based on,
with the pull request's own workflow and GoReleaser configuration. A pull
request into any other branch, such as one stacked on another pull
request, skips the dry run, since its base isn't a `main` commit.

The CI workflow's `Lint workflows and test the release gates` job lints the
workflows with actionlint and shellcheck, and runs
[`release-gates-test.sh`](.github/scripts/release-gates-test.sh): it runs
both gates against a throwaway repository and a stub `gh`, and checks that
they refuse a commit that isn't on `main`, a version that isn't semantic,
and a commit with a failed, skipped, cancelled or missing check. To run the
same locally, with shellcheck installed:

```sh
task lint:workflows
task test:release-gates
```

## Checking the GoReleaser configuration

The CI workflow's `GoReleaser snapshot` job runs `goreleaser check` and a
snapshot release that publishes nothing on every pull request and push to
`main`. To run the same locally:

```sh
go run github.com/goreleaser/goreleaser/v2@v2.20.5 check
go run github.com/goreleaser/goreleaser/v2@v2.20.5 release --snapshot --clean --skip=publish
```

The CI and Release workflows pin the same GoReleaser version in
`GORELEASER_VERSION`; change both together.
