// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Command report reads `go test -json` output on standard input and reports
// each contract scenario in CONFORMANCE.md with the results of the tests it
// maps to. It exits non-zero when any test or package failed, or when a
// test the matrix names didn't run and pass.
//
// Usage:
//
//	go test -json ./... | go run ./internal/conformance/cmd/report [-matrix CONFORMANCE.md] [-summary file]
//	go run ./internal/conformance/cmd/report -contract-url
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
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
	tests    map[[2]string]string // "pass", "fail" or "skip"
	output   map[[2]string][]string
	failed   []string // packages that failed or didn't build
	failures int      // tests that failed
	events   int
}

func read(r io.Reader) (*results, error) {
	res := &results{tests: map[[2]string]string{}, output: map[[2]string][]string{}}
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
		top, _, sub := strings.Cut(ev.Test, "/")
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
		}
	}
	return res, sc.Err()
}

func main() {
	matrix := flag.String("matrix", "CONFORMANCE.md", "the scenario matrix")
	root := flag.String("root", ".", "the module's directory")
	summary := flag.String("summary", os.Getenv("GITHUB_STEP_SUMMARY"), "also append the report to this file")
	revision := flag.String("revision", "", "the SDK revision tested, for the report's heading")
	documentURLs := flag.Bool("document-urls", false, "print the path and raw URL of each pinned contract document, and exit")
	flag.Parse()

	if *documentURLs {
		for _, doc := range conformance.Documents {
			fmt.Println(doc, conformance.DocumentRawURL(doc))
		}
		return
	}
	ok, err := run(os.Stdin, os.Stdout, *matrix, *root, *summary, *revision)
	if err != nil {
		fmt.Fprintln(os.Stderr, "report:", err)
		os.Exit(2)
	}
	if !ok {
		os.Exit(1)
	}
}

func run(in io.Reader, out io.Writer, matrixPath, root, summaryPath, revision string) (bool, error) {
	f, err := os.Open(matrixPath)
	if err != nil {
		return false, err
	}
	rows, err := conformance.Matrix(f)
	f.Close()
	if err != nil {
		return false, err
	}
	paths, err := conformance.Tests(root)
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

	fmt.Fprintf(&b, "## Datum Connect SDK conformance\n\n")
	fmt.Fprintf(&b, "Contract: [%s](%s)", conformance.ContractRevision[:12], conformance.ContractURL)
	if revision != "" {
		fmt.Fprintf(&b, ". connect-go: `%s`", revision)
	}
	b.WriteString(".\n\n")

	var table strings.Builder
	table.WriteString("| ID | Status | Result | Tests |\n|----|--------|--------|-------|\n")
	for _, r := range rows {
		passed := true
		var refs []string
		for _, t := range r.Tests {
			result := "missing"
			if path, found := paths[t]; found {
				if got, ran := res.tests[[2]string{path, t.Name}]; ran {
					result = got
				} else {
					result = "not run"
				}
			}
			if result != "pass" {
				passed = false
				notPassed = append(notPassed, fmt.Sprintf("%s: %s %s", r.ID, t, result))
				refs = append(refs, fmt.Sprintf("`%s` (**%s**)", t, result))
			} else {
				refs = append(refs, fmt.Sprintf("`%s`", t))
			}
		}
		status := "Covered"
		if r.Status == conformance.Pending {
			status = fmt.Sprintf("Pending [#%d](%s%d)", r.Issue, conformance.IssueURL, r.Issue)
			pending++
		}
		var result string
		switch {
		case !passed:
			// A pending scenario's tests cover what the SDK meets today,
			// so they must pass too.
			result = "**FAIL**"
			broken++
			ok = false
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
	if !ok {
		verdict = "**does not pass**"
	}
	fmt.Fprintf(&b, "connect-go %s: %d of %d scenarios covered and passing, %d pending, %d failing.\n\n",
		verdict, covered, len(rows), pending, broken)
	if len(res.failed) > 0 {
		fmt.Fprintf(&b, "Packages that failed: %s.\n\n", strings.Join(res.failed, ", "))
	}
	if res.failures > 0 {
		fmt.Fprintf(&b, "%d tests failed in all, mapped or not.\n\n", res.failures)
	}
	b.WriteString(table.String())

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
	if summaryPath != "" {
		sf, err := os.OpenFile(summaryPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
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
