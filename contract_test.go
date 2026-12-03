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
)

// pinnedContract is the contract revision the package documentation links
// to. Moving the pin means updating it here and in doc.go.
const pinnedContract = "https://github.com/datum-cloud/enhancements/blob/1f635f65b2e8aaac49bb3c187aec39b94cd3163f/enhancements/networking/connectors/sdks/contract.md"

func TestContractVersion(t *testing.T) {
	v := connect.ContractVersion
	if v != "0.1" {
		t.Fatalf("ContractVersion = %q, want %q", v, "0.1")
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
	// Output: 0.1
}
