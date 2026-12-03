// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fixture is a module with two tests and a matrix that maps them.
func fixture(t *testing.T) (root, matrix string) {
	t.Helper()
	root = t.TempDir()
	write := func(name, body string) {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a_test.go", "package connect\nfunc TestA(t *testing.T) {}\n")
	write("masque/b_test.go", "package masque_test\nfunc TestB(t *testing.T) {}\nfunc TestC(t *testing.T) {}\n")
	write("CONFORMANCE.md", "| ID | Scenario | Status | Tests |\n|--|--|--|--|\n"+
		"| CORE-01 | a | Covered | `connect.TestA` |\n"+
		"| MASQUE-01 | b | Pending [#9](https://github.com/datum-cloud/connect-go/issues/9) | `masque.TestB` |\n")
	return root, filepath.Join(root, "CONFORMANCE.md")
}

func ev(action, pkg, test string) string {
	return `{"Action":"` + action + `","Package":"go.datum.net/connect-go` + pkg + `","Test":"` + test + `"}` + "\n"
}

func TestRun(t *testing.T) {
	tests := []struct {
		name   string
		in     string
		ok     bool
		output []string
	}{
		{
			name:   "all pass",
			in:     ev("pass", "", "TestA") + ev("pass", "/masque", "TestB") + ev("pass", "/masque", "TestC"),
			ok:     true,
			output: []string{"1 of 2 scenarios covered and passing, 1 pending, 0 failing", "| MASQUE-01 | Pending [#9]"},
		},
		{
			name:   "a mapped test fails",
			in:     ev("output", "", "TestA") + ev("fail", "", "TestA") + ev("pass", "/masque", "TestB") + ev("fail", "", ""),
			output: []string{"| CORE-01 | Covered | **FAIL** |", "CORE-01: connect.TestA fail", "Packages that failed"},
		},
		{
			name:   "a mapped test didn't run",
			in:     ev("pass", "/masque", "TestB"),
			output: []string{"CORE-01: connect.TestA not run"},
		},
		{
			name:   "a pending scenario's test fails",
			in:     ev("pass", "", "TestA") + ev("fail", "/masque", "TestB"),
			output: []string{"| MASQUE-01 | Pending [#9](https://github.com/datum-cloud/connect-go/issues/9) | **FAIL** |"},
		},
		{
			name:   "an unmapped test fails",
			in:     ev("pass", "", "TestA") + ev("pass", "/masque", "TestB") + ev("fail", "/masque", "TestC"),
			output: []string{"1 tests failed in all"},
		},
		{
			name:   "a subtest's result doesn't count as the test's",
			in:     ev("pass", "", "TestA/sub") + ev("pass", "/masque", "TestB"),
			output: []string{"CORE-01: connect.TestA not run"},
		},
		{
			name:   "a package doesn't build",
			in:     `{"ImportPath":"go.datum.net/connect-go/masque","Action":"build-fail"}` + "\n" + ev("pass", "", "TestA"),
			output: []string{"go.datum.net/connect-go/masque (build)"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root, matrix := fixture(t)
			summary := filepath.Join(t.TempDir(), "summary.md")
			var out strings.Builder
			ok, err := run(strings.NewReader(tt.in), &out, matrix, root, summary, "abc123")
			if err != nil {
				t.Fatal(err)
			}
			if ok != tt.ok {
				t.Errorf("ok = %v, want %v\n%s", ok, tt.ok, out.String())
			}
			for _, want := range tt.output {
				if !strings.Contains(out.String(), want) {
					t.Errorf("report doesn't contain %q:\n%s", want, out.String())
				}
			}
			if got, _ := os.ReadFile(summary); string(got) != out.String() {
				t.Error("the summary file differs from the report")
			}
		})
	}
}

func TestRunNeedsEvents(t *testing.T) {
	root, matrix := fixture(t)
	if _, err := run(strings.NewReader("not json\n"), &strings.Builder{}, matrix, root, "", ""); err == nil {
		t.Error("run accepted input with no test events")
	}
}
