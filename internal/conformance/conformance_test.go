// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// root is the module's directory, relative to this package.
const root = "../.."

func contractScenarios(t *testing.T) []Scenario {
	t.Helper()
	var all []Scenario
	for _, doc := range Documents {
		f, err := os.Open(filepath.Join("testdata", filepath.FromSlash(doc)))
		if err != nil {
			t.Fatal(err)
		}
		s, err := Scenarios(f)
		f.Close()
		if err != nil {
			t.Fatalf("%s: %v", doc, err)
		}
		all = append(all, s...)
	}
	return all
}

func matrixRows(t *testing.T) []Row {
	t.Helper()
	f, err := os.Open(filepath.Join(root, "CONFORMANCE.md"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := Matrix(f)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

var link = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)

// plain drops the targets of markdown links, which differ between the
// contract's own anchors and the matrix's links into the pinned contract.
func plain(s string) string { return link.ReplaceAllString(s, "$1") }

// TestMatrix checks CONFORMANCE.md against the pinned contract: every
// scenario appears exactly once with the contract's wording, every covered
// scenario names a test, and every test it names exists.
func TestMatrix(t *testing.T) {
	scenarios := contractScenarios(t)
	if len(scenarios) != 75 {
		t.Errorf("the contract at %s has %d scenarios; contract 0.2 has 75", ContractRevision, len(scenarios))
	}
	want := map[string]string{}
	for _, s := range scenarios {
		if _, dup := want[s.ID]; dup {
			t.Errorf("the contract lists %s twice", s.ID)
		}
		want[s.ID] = s.Text
	}

	tests, err := Tests(root)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, r := range matrixRows(t) {
		if line, dup := seen[r.ID]; dup {
			t.Errorf("CONFORMANCE.md:%d: %s already appears on line %d", r.Line, r.ID, line)
			continue
		}
		seen[r.ID] = r.Line
		text, ok := want[r.ID]
		if !ok {
			t.Errorf("CONFORMANCE.md:%d: %s isn't a scenario in the contract", r.Line, r.ID)
			continue
		}
		if plain(r.Text) != plain(text) {
			t.Errorf("CONFORMANCE.md:%d: %s reads %q, the contract %q", r.Line, r.ID, r.Text, text)
		}
		if r.Status == Covered && len(r.Tests) == 0 {
			t.Errorf("CONFORMANCE.md:%d: %s is covered but names no test", r.Line, r.ID)
		}
		for _, tt := range r.Tests {
			if _, ok := tests[tt]; !ok {
				t.Errorf("CONFORMANCE.md:%d: %s names %s, which doesn't exist", r.Line, r.ID, tt)
			}
		}
	}
	for _, s := range scenarios {
		if _, ok := seen[s.ID]; !ok {
			t.Errorf("CONFORMANCE.md doesn't list %s", s.ID)
		}
	}
}

// TestReplacedSessionCovered checks that CORE-12 is covered now that
// contract 0.2 gives the provider a signal, SESSION_END, for a replaced
// session.
func TestReplacedSessionCovered(t *testing.T) {
	for _, r := range matrixRows(t) {
		if r.ID == "CORE-12" {
			if r.Status != Covered {
				t.Errorf("CORE-12 is %s, want covered", r.Status)
			}
			return
		}
	}
	t.Error("CONFORMANCE.md doesn't list CORE-12")
}

// TestPinnedRevision checks that CONFORMANCE.md and the package
// documentation name the contract revision the matrix is checked against.
func TestPinnedRevision(t *testing.T) {
	for _, name := range []string{"CONFORMANCE.md", "doc.go"} {
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), ContractURL) {
			t.Errorf("%s doesn't link to the pinned contract %s", name, ContractURL)
		}
	}
}

func TestMatrixRejectsMalformedRows(t *testing.T) {
	tests := []struct {
		name, row string
	}{
		{"unknown status", "| CORE-01 | x | Done | `connect.TestX` |"},
		{"pending without a link", "| CORE-01 | x | Pending #9 | `connect.TestX` |"},
		{"pending linking another issue", "| CORE-01 | x | Pending [#9](" + IssueURL + "10) | |"},
		{"test without a package", "| CORE-01 | x | Covered | `TestX` |"},
		{"test that isn't a test", "| CORE-01 | x | Covered | `connect.helper` |"},
		{"test without backquotes", "| CORE-01 | x | Covered | connect.TestX |"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Matrix(strings.NewReader(tt.row)); err == nil {
				t.Errorf("Matrix accepted %q", tt.row)
			}
		})
	}
}

func TestMatrixParsesRows(t *testing.T) {
	md := "| ID | Scenario | Status | Tests |\n|----|----|----|----|\n" +
		"| CORE-01 | Creating fails | Covered | `connect.TestA`, `masque.ExampleB` |\n" +
		"| MASQUE-21 | New assignment | Pending [#9](" + IssueURL + "9) | none yet |\n"
	rows, err := Matrix(strings.NewReader(md))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}
	if r := rows[0]; r.ID != "CORE-01" || r.Text != "Creating fails" || r.Status != Covered || len(r.Tests) != 2 ||
		r.Tests[1] != (Test{Package: "masque", Name: "ExampleB"}) || r.Line != 3 {
		t.Errorf("row 1 = %+v", r)
	}
	if r := rows[1]; r.Status != Pending || r.Issue != 9 || len(r.Tests) != 0 {
		t.Errorf("row 2 = %+v", r)
	}
}
