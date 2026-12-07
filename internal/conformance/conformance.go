// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Package conformance reads the Datum Connect SDK contract's conformance
// scenarios and the repository's CONFORMANCE.md matrix, which maps each
// scenario to the tests that prove it.
//
// The files under testdata are copies of the contract's documents at
// ContractRevision: contract.md and each transport document under
// transports/. The conformance workflow checks that they match the upstream
// documents, and TestMatrix checks the matrix against them, so moving the
// pin means replacing the copies, updating ContractRevision and doc.go, and
// remapping the scenarios that changed.
package conformance

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

const (
	// ContractRevision is the enhancements repository commit of the
	// contract this SDK is tested against.
	ContractRevision = "7d0fadfd64383b2358d0bd5ea03da0ae73d1c473"

	contractRepo = "datum-cloud/enhancements"
	contractDir  = "enhancements/networking/connectors/sdks/"
	contractPath = contractDir + "contract.md"

	// ContractURL is the contract at ContractRevision, as the package
	// documentation and CONFORMANCE.md link to it.
	ContractURL = "https://github.com/" + contractRepo + "/blob/" + ContractRevision + "/" + contractPath

	// ContractRawURL serves the same document as plain text.
	ContractRawURL = "https://raw.githubusercontent.com/" + contractRepo + "/" + ContractRevision + "/" + contractPath

	// IssueURL prefixes the issue a pending scenario links to.
	IssueURL = "https://github.com/datum-cloud/connect-go/issues/"
)

// Documents lists the documents of the contract, relative to the directory
// that holds contract.md and to testdata, in the order their scenarios are
// read: the contract itself, then one document for each transport. A
// version of the contract is the whole set.
var Documents = []string{"contract.md", "transports/masque.md"}

// DocumentURL is the document at ContractRevision, as a link for a reader.
func DocumentURL(doc string) string {
	return "https://github.com/" + contractRepo + "/blob/" + ContractRevision + "/" + contractDir + doc
}

// DocumentRawURL serves the document at ContractRevision as plain text.
func DocumentRawURL(doc string) string {
	return "https://raw.githubusercontent.com/" + contractRepo + "/" + ContractRevision + "/" + contractDir + doc
}

// Scenario is one row of the contract's conformance tables.
type Scenario struct {
	ID   string
	Text string
}

// scenarioRow matches a contract table row such as
// "| CORE-01 | Creating a client ... |".
var scenarioRow = regexp.MustCompile(`^\|\s*([A-Z]+-\d{2})\s*\|\s*(.+?)\s*\|\s*$`)

// Scenarios returns the scenarios in the contract's Conformance section,
// in document order.
func Scenarios(contract io.Reader) ([]Scenario, error) {
	var out []Scenario
	in := false
	sc := bufio.NewScanner(contract)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "## ") {
			in = line == "## Conformance"
			continue
		}
		if !in {
			continue
		}
		if m := scenarioRow.FindStringSubmatch(line); m != nil {
			out = append(out, Scenario{ID: m[1], Text: m[2]})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("conformance: the contract has no scenarios")
	}
	return out, nil
}

// Status is whether the SDK meets a scenario yet.
type Status int

const (
	// Covered means the listed tests prove the scenario.
	Covered Status = iota
	// Pending means the SDK doesn't meet the scenario yet. Row.Issue
	// tracks the change that will, and the listed tests, if any, cover the
	// part it meets today.
	Pending
)

func (s Status) String() string {
	if s == Pending {
		return "pending"
	}
	return "covered"
}

// Test names a top-level test or example by Go package name, such as
// masque.TestDialRefusals. The root package is "connect".
type Test struct {
	Package string
	Name    string
}

func (t Test) String() string { return t.Package + "." + t.Name }

// Row is one row of CONFORMANCE.md.
type Row struct {
	Scenario
	Status Status
	Issue  int // for Pending
	Tests  []Test
	Line   int
}

var (
	matrixRow = regexp.MustCompile(`^\|\s*([A-Z]+-\d{2})\s*\|(.*)\|(.*)\|(.*)\|\s*$`)
	testRef   = regexp.MustCompile("^`([a-z][a-z0-9]*)\\.((?:Test|Example)[A-Za-z0-9_]*)`$")
	pending   = regexp.MustCompile(`^Pending \[#(\d+)\]\(` + regexp.QuoteMeta(IssueURL) + `(\d+)\)$`)
)

// Matrix parses the rows of CONFORMANCE.md. A row is
//
//	| ID | scenario text | Covered or Pending [#N](issue URL) | `pkg.TestName`, ... |
func Matrix(md io.Reader) ([]Row, error) {
	var rows []Row
	sc := bufio.NewScanner(md)
	for n := 1; sc.Scan(); n++ {
		m := matrixRow.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		r := Row{Scenario: Scenario{ID: m[1], Text: strings.TrimSpace(m[2])}, Line: n}
		switch status := strings.TrimSpace(m[3]); {
		case status == "Covered":
			r.Status = Covered
		case pending.MatchString(status):
			p := pending.FindStringSubmatch(status)
			if p[1] != p[2] {
				return nil, fmt.Errorf("line %d: %s links #%s to issue %s", n, r.ID, p[1], p[2])
			}
			r.Status = Pending
			r.Issue, _ = strconv.Atoi(p[1])
		default:
			return nil, fmt.Errorf("line %d: %s has status %q, want Covered or Pending [#N](%sN)", n, r.ID, status, IssueURL)
		}
		if tests := strings.TrimSpace(m[4]); tests != "" && tests != "none yet" {
			for ref := range strings.SplitSeq(tests, ",") {
				t := testRef.FindStringSubmatch(strings.TrimSpace(ref))
				if t == nil {
					return nil, fmt.Errorf("line %d: %s names %q, want `pkg.TestName`", n, r.ID, strings.TrimSpace(ref))
				}
				r.Tests = append(r.Tests, Test{Package: t[1], Name: t[2]})
			}
		}
		rows = append(rows, r)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return rows, nil
}
