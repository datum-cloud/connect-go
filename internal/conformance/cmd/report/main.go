// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Command report reads `go test -json` output on standard input and reports
// each contract scenario in CONFORMANCE.md with the results of the tests it
// maps to. It exits non-zero when any test or package failed, or when a
// test the matrix names didn't run and pass.
//
// By default the report shows partial progress: a pending scenario is
// reported but doesn't fail it. With -release it fails unless every
// scenario in the pinned contract is listed once, covered, and proven by
// tests that all ran and passed, with none of their subtests skipped or
// failed. It names each scenario that isn't, under
// "Release blockers", so a release can't claim full conformance with a
// pending, missing, skipped or failed scenario.
//
// Exit status: 0 when the report passes, 1 when it doesn't, 2 when it
// couldn't be produced.
//
// Usage:
//
//	go test -json ./... | go run ./internal/conformance/cmd/report [-release] [-matrix CONFORMANCE.md] [-summary file]
//	go run ./internal/conformance/cmd/report -document-urls
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"go.datum.net/connect-go/internal/conformance"
)

// event is the part of a test2json event the report reads.
type event struct {
	Action     string
	Package    string
	ImportPath string // build-output and build-fail
	Test       string
	Output     string
}

// results holds the outcome of each top-level test, by import path and
// test name, and the packages that failed.
type results struct {
	tests  map[[2]string]string // "pass", "fail" or "skip"
	output map[[2]string][]string
	// subtests lists, for each top-level test, the subtests at any depth
	// that were skipped or failed, as "subtest h3 skipped". A parent test
	// passes when some of its subtests skip, so release mode reads these
	// to tell a scenario proven in full from one proven in part.
	subtests map[[2]string][]string
	failed   []string // packages that failed or didn't build
	failures int      // tests that failed
	events   int
}

func read(r io.Reader) (*results, error) {
	res := &results{tests: map[[2]string]string{}, output: map[[2]string][]string{}, subtests: map[[2]string][]string{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		var ev event
		if len(line) == 0 || line[0] != '{' || json.Unmarshal(line, &ev) != nil {
			continue // go test prints some lines, such as build errors, as plain text
		}
		res.events++
		pkg := ev.Package
		if pkg == "" {
			pkg = ev.ImportPath
		}
		top, subName, sub := strings.Cut(ev.Test, "/")
		key := [2]string{pkg, top}
		switch {
		case ev.Action == "build-fail":
			res.failed = append(res.failed, pkg+" (build)")
		case ev.Test == "" && ev.Action == "fail":
			res.failed = append(res.failed, pkg)
		case ev.Test == "":
		case ev.Action == "output":
			res.output[key] = append(res.output[key], ev.Output)
		case !sub && (ev.Action == "pass" || ev.Action == "fail" || ev.Action == "skip"):
			res.tests[key] = ev.Action
			if ev.Action == "fail" {
				res.failures++
			}
		case sub && ev.Action == "skip":
			res.subtests[key] = append(res.subtests[key], "subtest "+subName+" skipped")
		case sub && ev.Action == "fail":
			res.subtests[key] = append(res.subtests[key], "subtest "+subName+" failed")
		}
	}
	return res, sc.Err()
}

func main() {
	matrix := flag.String("matrix", "CONFORMANCE.md", "the scenario matrix")
	root := flag.String("root", ".", "the module's directory")
	summary := flag.String("summary", os.Getenv("GITHUB_STEP_SUMMARY"), "also append the report to this file")
	revision := flag.String("revision", "", "the SDK revision tested, for the report's heading")
	contract := flag.String("contract", "", "the directory holding the pinned contract's documents (default <root>/internal/conformance/testdata)")
	release := flag.Bool("release", false, "fail unless every contract scenario is listed, covered and passing")
	documentURLs := flag.Bool("document-urls", false, "print the path and raw URL of each pinned contract document, and exit")
	flag.Parse()

	if *documentURLs {
		for _, doc := range conformance.Documents {
			fmt.Println(doc, conformance.DocumentRawURL(doc))
		}
		return
	}
	ok, err := run(os.Stdin, os.Stdout, options{
		matrix:   *matrix,
		root:     *root,
		summary:  *summary,
		revision: *revision,
		contract: *contract,
		release:  *release,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "report:", err)
		os.Exit(2)
	}
	if !ok {
		os.Exit(1)
	}
}

// options are the report's settings, from its flags.
type options struct {
	matrix   string // CONFORMANCE.md
	root     string // the module's directory
	summary  string // also append the report here, if set
	revision string // the SDK revision tested, for the heading
	contract string // the contract documents' directory; empty means root's testdata copy
	release  bool   // every scenario must be covered and passing
}

// contractScenarios reads the scenarios of every pinned contract document
// under dir.
func contractScenarios(dir string) ([]conformance.Scenario, error) {
	var all []conformance.Scenario
	for _, doc := range conformance.Documents {
		f, err := os.Open(filepath.Join(dir, filepath.FromSlash(doc)))
		if err != nil {
			return nil, err
		}
		s, err := conformance.Scenarios(f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", doc, err)
		}
		all = append(all, s...)
	}
	return all, nil
}

// blockers collects what keeps each scenario from a release, in the order
// found, so the report can name every scenario that blocks.
type blockers struct {
	ids     []string
	reasons map[string][]string
}

func (b *blockers) add(id, reason string) {
	if b.reasons == nil {
		b.reasons = map[string][]string{}
	}
	if _, seen := b.reasons[id]; !seen {
		b.ids = append(b.ids, id)
	}
	b.reasons[id] = append(b.reasons[id], reason)
}

func run(in io.Reader, out io.Writer, o options) (bool, error) {
	f, err := os.Open(o.matrix)
	if err != nil {
		return false, err
	}
	rows, err := conformance.Matrix(f)
	f.Close()
	if err != nil {
		return false, err
	}
	var scenarios []conformance.Scenario
	if o.release {
		dir := o.contract
		if dir == "" {
			dir = filepath.Join(o.root, "internal", "conformance", "testdata")
		}
		if scenarios, err = contractScenarios(dir); err != nil {
			return false, err
		}
	}
	paths, err := conformance.Tests(o.root)
	if err != nil {
		return false, err
	}
	res, err := read(in)
	if err != nil {
		return false, err
	}
	if res.events == 0 {
		return false, fmt.Errorf("no go test -json events on standard input")
	}

	var b strings.Builder
	ok := len(res.failed) == 0 && res.failures == 0
	var covered, pending, broken int
	var notPassed []string
	var blocked blockers

	if o.release {
		// Check the matrix against the contract here too, so a release
		// doesn't rest on TestMatrix having run.
		inContract := map[string]bool{}
		for _, s := range scenarios {
			inContract[s.ID] = true
		}
		listed := map[string]bool{}
		for _, r := range rows {
			switch {
			case listed[r.ID]:
				blocked.add(r.ID, "listed more than once in CONFORMANCE.md")
			case !inContract[r.ID]:
				blocked.add(r.ID, "not a scenario in the pinned contract")
			}
			listed[r.ID] = true
		}
		for _, s := range scenarios {
			if !listed[s.ID] {
				blocked.add(s.ID, "missing from CONFORMANCE.md")
			}
		}
	}

	fmt.Fprintf(&b, "## Datum Connect SDK conformance")
	if o.release {
		b.WriteString(" (release)")
	}
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "Contract: [%s](%s)", conformance.ContractRevision[:12], conformance.ContractURL)
	if o.revision != "" {
		fmt.Fprintf(&b, ". connect-go: `%s`", o.revision)
	}
	b.WriteString(".\n\n")

	var table strings.Builder
	table.WriteString("| ID | Status | Result | Tests |\n|----|--------|--------|-------|\n")
	for _, r := range rows {
		passed := true
		var refs []string
		for _, t := range r.Tests {
			result := "missing"
			var subtests []string
			if path, found := paths[t]; found {
				key := [2]string{path, t.Name}
				if got, ran := res.tests[key]; ran {
					result = got
					subtests = res.subtests[key]
				} else {
					result = "not run"
				}
			}
			switch {
			case result != "pass":
				passed = false
				notPassed = append(notPassed, fmt.Sprintf("%s: %s %s", r.ID, t, result))
				blocked.add(r.ID, fmt.Sprintf("%s %s", t, result))
				if o.release {
					for _, st := range subtests {
						blocked.add(r.ID, fmt.Sprintf("%s %s", t, st))
					}
				}
				refs = append(refs, fmt.Sprintf("`%s` (**%s**)", t, result))
			case len(subtests) > 0 && o.release:
				// The test passed, but some of what it proves didn't run.
				passed = false
				for _, st := range subtests {
					notPassed = append(notPassed, fmt.Sprintf("%s: %s %s", r.ID, t, st))
					blocked.add(r.ID, fmt.Sprintf("%s %s", t, st))
				}
				refs = append(refs, fmt.Sprintf("`%s` (**%s**)", t, strings.Join(subtests, ", ")))
			case len(subtests) > 0:
				// Noted, without failing the development report.
				refs = append(refs, fmt.Sprintf("`%s` (%s)", t, strings.Join(subtests, ", ")))
			default:
				refs = append(refs, fmt.Sprintf("`%s`", t))
			}
		}
		status := "Covered"
		if r.Status == conformance.Pending {
			status = fmt.Sprintf("Pending [#%d](%s%d)", r.Issue, conformance.IssueURL, r.Issue)
			pending++
			blocked.add(r.ID, fmt.Sprintf("pending, tracked by #%d", r.Issue))
		} else if len(r.Tests) == 0 {
			blocked.add(r.ID, "covered but names no test")
		}
		var result string
		switch {
		case !passed:
			// A pending scenario's tests cover what the SDK meets today,
			// so they must pass too.
			result = "**FAIL**"
			broken++
			ok = false
		case r.Status == conformance.Pending && o.release:
			result = "**pending**"
		case r.Status == conformance.Pending:
			result = "pending"
		default:
			result = "pass"
			covered++
		}
		if len(refs) == 0 {
			refs = []string{"none yet"}
		}
		fmt.Fprintf(&table, "| %s | %s | %s | %s |\n", r.ID, status, result, strings.Join(refs, ", "))
	}

	verdict := "conforms to every covered scenario"
	if o.release {
		if len(blocked.ids) > 0 {
			ok = false
		}
		verdict = "conforms to every scenario in the contract"
	}
	if !ok {
		verdict = "**does not pass**"
	}
	fmt.Fprintf(&b, "connect-go %s: %d of %d scenarios covered and passing, %d pending, %d failing.\n\n",
		verdict, covered, len(rows), pending, broken)
	if o.release && len(blocked.ids) > 0 {
		// Name the blockers in the contract's order; rows the contract
		// doesn't have go last, in the matrix's order.
		order := map[string]int{}
		for i, s := range scenarios {
			order[s.ID] = i
		}
		rank := func(id string) int {
			if i, ok := order[id]; ok {
				return i
			}
			return len(scenarios)
		}
		sort.SliceStable(blocked.ids, func(i, j int) bool { return rank(blocked.ids[i]) < rank(blocked.ids[j]) })
		fmt.Fprintf(&b, "Release blocked by %d scenarios: %s.\n\n", len(blocked.ids), strings.Join(blocked.ids, ", "))
	}
	if len(res.failed) > 0 {
		fmt.Fprintf(&b, "Packages that failed: %s.\n\n", strings.Join(res.failed, ", "))
	}
	if res.failures > 0 {
		fmt.Fprintf(&b, "%d tests failed in all, mapped or not.\n\n", res.failures)
	}
	b.WriteString(table.String())

	if o.release && len(blocked.ids) > 0 {
		b.WriteString("\n### Release blockers\n\n```\n")
		for _, id := range blocked.ids {
			fmt.Fprintf(&b, "%s: %s\n", id, strings.Join(blocked.reasons[id], "; "))
		}
		b.WriteString("```\n")
	}
	if len(notPassed) > 0 {
		b.WriteString("\n### Mapped tests that didn't pass\n\n```\n")
		for _, n := range notPassed {
			b.WriteString(n + "\n")
		}
		b.WriteString("```\n")
	}
	if failedOut := failureOutput(res); failedOut != "" {
		b.WriteString("\n### Output of failed tests\n\n```\n" + failedOut + "```\n")
	}

	if _, err := io.WriteString(out, b.String()); err != nil {
		return false, err
	}
	if o.summary != "" {
		sf, err := os.OpenFile(o.summary, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return false, err
		}
		_, werr := sf.WriteString(b.String())
		if cerr := sf.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return false, werr
		}
	}
	return ok, nil
}

// failureOutput is the output of every failed top-level test, at most 200
// lines of it.
func failureOutput(res *results) string {
	var b strings.Builder
	lines := 0
	for key, result := range res.tests {
		if result != "fail" {
			continue
		}
		for _, l := range res.output[key] {
			if lines >= 200 {
				b.WriteString("... (truncated)\n")
				return b.String()
			}
			b.WriteString(l)
			lines++
		}
	}
	return b.String()
}
