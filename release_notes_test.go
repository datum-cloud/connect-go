// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// releaseNotesDir holds the hand-written release notes that GoReleaser puts
// in a release's notes.
const releaseNotesDir = ".github/release-notes"

// TestReleaseNotesFiles checks the hand-written release notes. GoReleaser
// reads only vMAJOR.MINOR.PATCH.md for a release and silently skips a
// version with no file, so a file under any other name would never be
// published. Each file must start with a second-level heading, so its
// section sits between the install instructions and the changelog.
func TestReleaseNotesFiles(t *testing.T) {
	cfg, err := os.ReadFile(".goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if want := `readFile (printf "` + releaseNotesDir + `/v%d.%d.%d.md" .Major .Minor .Patch)`; !strings.Contains(string(cfg), want) {
		t.Errorf(".goreleaser.yaml doesn't read the release notes with %s", want)
	}

	entries, err := os.ReadDir(releaseNotesDir)
	if err != nil {
		t.Fatal(err)
	}
	name := regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.md$`)
	for _, e := range entries {
		path := filepath.Join(releaseNotesDir, e.Name())
		if e.IsDir() || !name.MatchString(e.Name()) {
			t.Errorf("%s: GoReleaser never reads it; name the notes vMAJOR.MINOR.PATCH.md, without a prerelease suffix", path)
			continue
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(string(b), "## ") {
			t.Errorf("%s doesn't start with a second-level heading such as \"## Behavior changes\"", path)
		}
	}
}
