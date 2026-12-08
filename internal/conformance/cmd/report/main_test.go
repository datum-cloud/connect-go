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

// header starts a matrix fixture.
const header = "| ID | Scenario | Status | Tests |\n|--|--|--|--|\n"

// devMatrix maps CORE-01 to a covered test and MASQUE-01 to a pending one.
const devMatrix = header +
	"| CORE-01 | a | Covered | `connect.TestA` |\n" +
	"| MASQUE-01 | b | Pending [#9](https://github.com/datum-cloud/connect-go/issues/9) | `masque.TestB` |\n"

// releaseMatrix covers both scenarios of the fixture's contract.
const releaseMatrix = header +
	"| CORE-01 | a | Covered | `connect.TestA` |\n" +
	"| MASQUE-01 | b | Covered | `masque.TestB` |\n"

// fixture is a module with three tests, a contract with two scenarios,
// CORE-01 and MASQUE-01, and a matrix that maps them.
func fixture(t *testing.T) (root, matrix string) {
	t.Helper()
	return fixtureWith(t, devMatrix)
}

func fixtureWith(t *testing.T, matrixBody string) (root, matrix string) {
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
	write("internal/conformance/testdata/contract.md", "# Contract\n\n## Conformance\n\n"+
		"| ID | Scenario |\n|--|--|\n| CORE-01 | a |\n")
	write("internal/conformance/testdata/transports/masque.md", "# MASQUE\n\n## Conformance\n\n"+
		"| ID | Scenario |\n|--|--|\n| MASQUE-01 | b |\n")
	write("CONFORMANCE.md", matrixBody)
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
			ok, err := run(strings.NewReader(tt.in), &out, options{matrix: matrix, root: root, summary: summary, revision: "abc123"})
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
	if _, err := run(strings.NewReader("not json\n"), &strings.Builder{}, options{matrix: matrix, root: root}); err == nil {
		t.Error("run accepted input with no test events")
	}
}

// allPass is a run in which every test in the fixture passes.
var allPass = ev("pass", "", "TestA") + ev("pass", "/masque", "TestB") + ev("pass", "/masque", "TestC")

// TestRunRelease checks that -release passes only a fully covered and
// passing matrix, and names each scenario that blocks a release.
func TestRunRelease(t *testing.T) {
	tests := []struct {
		name    string
		matrix  string
		in      string
		ok      bool
		output  []string
		without []string
	}{
		{
			name:    "every scenario covered and passing",
			matrix:  releaseMatrix,
			in:      allPass,
			ok:      true,
			output:  []string{"## Datum Connect SDK conformance (release)", "conforms to every scenario in the contract", "2 of 2 scenarios covered and passing, 0 pending, 0 failing"},
			without: []string{"Release blockers", "**does not pass**"},
		},
		{
			name:   "a pending scenario",
			matrix: devMatrix,
			in:     allPass,
			output: []string{"Release blocked by 1 scenarios: MASQUE-01.", "MASQUE-01: pending, tracked by #9", "| MASQUE-01 | Pending [#9](https://github.com/datum-cloud/connect-go/issues/9) | **pending** |"},
		},
		{
			name:   "a pending scenario with no tests",
			matrix: header + "| CORE-01 | a | Covered | `connect.TestA` |\n| MASQUE-01 | b | Pending [#9](https://github.com/datum-cloud/connect-go/issues/9) | none yet |\n",
			in:     allPass,
			output: []string{"MASQUE-01: pending, tracked by #9"},
		},
		{
			name:   "a mapped test fails",
			matrix: releaseMatrix,
			in:     ev("fail", "", "TestA") + ev("pass", "/masque", "TestB") + ev("fail", "", ""),
			output: []string{"Release blocked by 1 scenarios: CORE-01.", "CORE-01: connect.TestA fail"},
		},
		{
			name:   "a mapped test is skipped",
			matrix: releaseMatrix,
			in:     ev("pass", "", "TestA") + ev("skip", "/masque", "TestB"),
			output: []string{"MASQUE-01: masque.TestB skip"},
		},
		{
			name:   "every subtest of a mapped test is skipped",
			matrix: releaseMatrix,
			in: ev("pass", "", "TestA") + ev("skip", "/masque", "TestB/h2") + ev("skip", "/masque", "TestB/h3") +
				ev("pass", "/masque", "TestB"),
			output: []string{
				"Release blocked by 1 scenarios: MASQUE-01.",
				"MASQUE-01: masque.TestB subtest h2 skipped; masque.TestB subtest h3 skipped",
				"| MASQUE-01 | Covered | **FAIL** | `masque.TestB` (**subtest h2 skipped, subtest h3 skipped**) |",
			},
		},
		{
			name:   "one of two subtests of a mapped test is skipped",
			matrix: releaseMatrix,
			in: ev("pass", "", "TestA") + ev("pass", "/masque", "TestB/h2") + ev("skip", "/masque", "TestB/h3") +
				ev("pass", "/masque", "TestB"),
			output:  []string{"Release blocked by 1 scenarios: MASQUE-01.", "MASQUE-01: masque.TestB subtest h3 skipped"},
			without: []string{"subtest h2"},
		},
		{
			name:   "a nested subtest of a mapped test is skipped",
			matrix: releaseMatrix,
			in: ev("pass", "", "TestA/ok") + ev("skip", "", "TestA/h3/big") + ev("pass", "", "TestA/h3") + ev("pass", "", "TestA") +
				ev("pass", "/masque", "TestB"),
			output: []string{"CORE-01: connect.TestA subtest h3/big skipped"},
		},
		{
			name:   "a subtest of a mapped test fails",
			matrix: releaseMatrix,
			in: ev("pass", "", "TestA") + ev("pass", "/masque", "TestB/h2") + ev("fail", "/masque", "TestB/h3") +
				ev("fail", "/masque", "TestB") + ev("fail", "/masque", ""),
			output: []string{"MASQUE-01: masque.TestB fail; masque.TestB subtest h3 failed"},
		},
		{
			name:    "a skipped subtest of an unmapped test doesn't block",
			matrix:  releaseMatrix,
			in:      allPass + ev("skip", "/masque", "TestC/h3"),
			ok:      true,
			without: []string{"Release blockers"},
		},
		{
			name:   "a mapped test doesn't run",
			matrix: releaseMatrix,
			in:     ev("pass", "", "TestA"),
			output: []string{"MASQUE-01: masque.TestB not run"},
		},
		{
			name:   "a mapped test doesn't exist",
			matrix: header + "| CORE-01 | a | Covered | `connect.TestA`, `connect.TestGone` |\n| MASQUE-01 | b | Covered | `masque.TestB` |\n",
			in:     allPass,
			output: []string{"CORE-01: connect.TestGone missing"},
		},
		{
			name:   "a scenario is missing from the matrix",
			matrix: header + "| CORE-01 | a | Covered | `connect.TestA` |\n",
			in:     allPass,
			output: []string{"Release blocked by 1 scenarios: MASQUE-01.", "MASQUE-01: missing from CONFORMANCE.md"},
		},
		{
			name:   "a covered scenario names no test",
			matrix: header + "| CORE-01 | a | Covered | `connect.TestA` |\n| MASQUE-01 | b | Covered | |\n",
			in:     allPass,
			output: []string{"MASQUE-01: covered but names no test"},
		},
		{
			name:   "a scenario is listed twice",
			matrix: releaseMatrix + "| CORE-01 | a | Covered | `connect.TestA` |\n",
			in:     allPass,
			output: []string{"CORE-01: listed more than once in CONFORMANCE.md"},
		},
		{
			name:   "a row isn't in the contract",
			matrix: releaseMatrix + "| CORE-99 | z | Covered | `masque.TestC` |\n",
			in:     allPass,
			output: []string{"CORE-99: not a scenario in the pinned contract"},
		},
		{
			name:   "several scenarios block",
			matrix: header + "| CORE-01 | a | Covered | `connect.TestA` |\n",
			in:     ev("skip", "", "TestA"),
			output: []string{"Release blocked by 2 scenarios: CORE-01, MASQUE-01.", "CORE-01: connect.TestA skip", "MASQUE-01: missing from CONFORMANCE.md"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root, matrix := fixtureWith(t, tt.matrix)
			var out strings.Builder
			ok, err := run(strings.NewReader(tt.in), &out, options{matrix: matrix, root: root, release: true})
			if err != nil {
				t.Fatal(err)
			}
			if ok != tt.ok {
				t.Errorf("ok = %v, want %v\n%s", ok, tt.ok, out.String())
			}
			if !tt.ok {
				for _, want := range []string{"**does not pass**", "### Release blockers"} {
					if !strings.Contains(out.String(), want) {
						t.Errorf("report doesn't contain %q:\n%s", want, out.String())
					}
				}
			}
			for _, want := range tt.output {
				if !strings.Contains(out.String(), want) {
					t.Errorf("report doesn't contain %q:\n%s", want, out.String())
				}
			}
			for _, unwanted := range tt.without {
				if strings.Contains(out.String(), unwanted) {
					t.Errorf("report contains %q:\n%s", unwanted, out.String())
				}
			}
		})
	}
}

// TestRunDevelopmentShowsPartialProgress checks that without -release a
// pending scenario, or one missing from the matrix, is reported without
// failing the report, so it can show partial progress.
func TestRunDevelopmentShowsPartialProgress(t *testing.T) {
	for _, matrixBody := range []string{devMatrix, header + "| CORE-01 | a | Covered | `connect.TestA` |\n"} {
		root, matrix := fixtureWith(t, matrixBody)
		var out strings.Builder
		ok, err := run(strings.NewReader(allPass), &out, options{matrix: matrix, root: root})
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			t.Errorf("the development report failed:\n%s", out.String())
		}
		if strings.Contains(out.String(), "(release)") || strings.Contains(out.String(), "Release blockers") {
			t.Errorf("the development report reads as a release report:\n%s", out.String())
		}
	}
}

// TestRunReleaseReadsTheContract checks that -release fails to produce a
// report, rather than passing, when it can't read the contract.
func TestRunReleaseReadsTheContract(t *testing.T) {
	root, matrix := fixtureWith(t, releaseMatrix)
	o := options{matrix: matrix, root: root, release: true, contract: filepath.Join(root, "nowhere")}
	if _, err := run(strings.NewReader(allPass), &strings.Builder{}, o); err == nil {
		t.Error("run passed without the contract's documents")
	}
}

// TestRunDevelopmentNotesSkippedSubtests checks that without -release a
// mapped test with a skipped subtest is noted in the report but doesn't
// fail it.
func TestRunDevelopmentNotesSkippedSubtests(t *testing.T) {
	root, matrix := fixtureWith(t, releaseMatrix)
	in := ev("pass", "", "TestA") + ev("pass", "/masque", "TestB/h2") + ev("skip", "/masque", "TestB/h3") + ev("pass", "/masque", "TestB")
	var out strings.Builder
	ok, err := run(strings.NewReader(in), &out, options{matrix: matrix, root: root})
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Errorf("the development report failed on a skipped subtest:\n%s", out.String())
	}
	if want := "| MASQUE-01 | Covered | pass | `masque.TestB` (subtest h3 skipped) |"; !strings.Contains(out.String(), want) {
		t.Errorf("report doesn't contain %q:\n%s", want, out.String())
	}
}
