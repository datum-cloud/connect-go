// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"os"
	"strings"
	"testing"
)

// readmeSection returns the text of the README section that starts with
// heading, up to the next second-level heading.
func readmeSection(t *testing.T, heading string) string {
	t.Helper()
	b, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	start := strings.Index(text, "\n"+heading+"\n")
	if start < 0 {
		t.Fatalf("README has no %q section", heading)
	}
	rest := text[start+len(heading)+2:]
	if end := strings.Index(rest, "\n## "); end >= 0 {
		rest = rest[:end]
	}
	return rest
}

// TestReadmeInstallUsesPublishedModule checks that the README installs the
// SDK from its public module path, without a replace directive, and names
// the contract version the code actually speaks. The Install section must
// read correctly both before and after a release is tagged: it recommends
// @latest, which resolves to the newest tag or, with none, to main's
// pseudo-version, offers @main for unreleased changes, and doesn't say
// whether a release exists, which tagging one would make false.
func TestReadmeInstallUsesPublishedModule(t *testing.T) {
	install := readmeSection(t, "## Install")

	const (
		atLatest = "go get go.datum.net/connect-go@latest"
		atMain   = "go get go.datum.net/connect-go@main"
	)
	for _, want := range []string{
		atLatest,
		atMain,
		"pseudo-version",
		// The release version is the Git tag; the contract version comes
		// from the code, whatever the tag.
		"speaks contract " + ContractVersion + ".",
	} {
		if !strings.Contains(install, want) {
			t.Errorf("Install section doesn't contain %q", want)
		}
	}
	if l, m := strings.Index(install, atLatest), strings.Index(install, atMain); l >= 0 && m >= 0 && m < l {
		t.Errorf("Install section offers %q before %q; recommend the release first", atMain, atLatest)
	}
	for _, stale := range []string{
		"go mod edit -replace",
		"=../connect-go",
		"doesn't resolve",
		// Text that tagging the first release would make false.
		"No release is tagged",
		"no release is tagged",
		"Until the first release",
		"Once the first release",
	} {
		if strings.Contains(install, stale) {
			t.Errorf("Install section still contains %q", stale)
		}
	}
}

// TestReadmeDoesNotSayNothingIsTagged checks that no part of the README
// says that no version is tagged, which the first release would make
// false.
func TestReadmeDoesNotSayNothingIsTagged(t *testing.T) {
	b, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, stale := range []string{"No version is tagged", "no version is tagged", "No release is tagged", "no release is tagged"} {
		if strings.Contains(string(b), stale) {
			t.Errorf("README contains %q", stale)
		}
	}
}
