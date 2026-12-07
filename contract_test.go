// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect_test

import (
	"fmt"
	"go/parser"
	"go/token"
	"strings"
	"testing"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/internal/conformance"
)

// pinnedContract is the contract revision the package documentation links
// to and CONFORMANCE.md is checked against. Moving the pin means updating
// conformance.ContractRevision and doc.go.
const pinnedContract = conformance.ContractURL

func TestContractVersion(t *testing.T) {
	v := connect.ContractVersion
	if v != "0.2" {
		t.Fatalf("ContractVersion = %q, want %q", v, "0.2")
	}
}

// TestPackageDocStatesContractVersion keeps the package documentation in
// step with ContractVersion and the contract revision it links to.
func TestPackageDocStatesContractVersion(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "doc.go", nil, parser.ParseComments|parser.PackageClauseOnly)
	if err != nil {
		t.Fatal(err)
	}
	if f.Doc == nil {
		t.Fatal("doc.go has no package comment")
	}
	// Join the lines so that rewrapping the comment doesn't split a phrase.
	doc := strings.Join(strings.Fields(f.Doc.Text()), " ")
	for _, want := range []string{"contract " + connect.ContractVersion, pinnedContract} {
		if !strings.Contains(doc, want) {
			t.Errorf("package comment doesn't contain %q", want)
		}
	}
}

// ExampleContractVersion prints the contract version this SDK meets.
func ExampleContractVersion() {
	fmt.Println(connect.ContractVersion)
	// Output: 0.2
}
