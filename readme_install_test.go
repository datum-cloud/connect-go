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
// the contract version the code actually speaks.
func TestReadmeInstallUsesPublishedModule(t *testing.T) {
	install := readmeSection(t, "## Install")

	for _, want := range []string{
		"go get go.datum.net/connect-go@main",
		"go get go.datum.net/connect-go@latest",
		"pseudo-version",
		"speaks contract " + ContractVersion + ".",
	} {
		if !strings.Contains(install, want) {
			t.Errorf("Install section doesn't contain %q", want)
		}
	}
	for _, stale := range []string{"go mod edit -replace", "=../connect-go", "doesn't resolve"} {
		if strings.Contains(install, stale) {
			t.Errorf("Install section still contains %q", stale)
		}
	}
}
