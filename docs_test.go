// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"go/ast"
	"go/doc"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// forbiddenDoc matches credentials other than a bearer token and tunnel
// protocols other than MASQUE. "wireguard-go", the library whose TUN
// device type Device is, stays allowed: it names a library, not a
// protocol the SDK speaks.
var forbiddenDoc = regexp.MustCompile(`WireGuard|IPsec|(?i:key ?pair)|X\.509 client`)

// forbiddenName matches exported identifiers for credentials other than a
// bearer token, and the pluggable driver the client no longer takes.
var forbiddenName = regexp.MustCompile(`(?i)wireguard|ipsec|keypair|^Certificate$|^Driver$|^Reporter$`)

// exampleReaderCode returns the lines of src from the line that starts
// with "readerDone :=" through the line "<-readerDone": the event reader
// and its shutdown. It drops blank lines, comments and log calls, which
// the README leaves out of its copy, and leading whitespace.
func exampleReaderCode(t *testing.T, where, src string) []string {
	t.Helper()
	var out []string
	in := false
	for _, line := range strings.Split(src, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "readerDone :=") {
			in = true
		}
		if !in {
			continue
		}
		if i := strings.Index(line, "//"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" || strings.HasPrefix(line, "log.") {
			continue
		}
		out = append(out, line)
		if line == "<-readerDone" {
			return out
		}
	}
	t.Fatalf("%s: no event reader from readerDone := through <-readerDone", where)
	return nil
}

// TestREADMEEventReaderMatchesExampleClient checks that the README's event
// reader and its shutdown match the compiled ExampleClient, so the README
// can't drift back to a reader that outlives Run.
func TestREADMEEventReaderMatchesExampleClient(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	example, err := os.ReadFile("example_test.go")
	if err != nil {
		t.Fatal(err)
	}
	got := exampleReaderCode(t, "README.md", string(readme))
	want := exampleReaderCode(t, "example_test.go", string(example))
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("README event reader differs from ExampleClient\nREADME:\n%s\n\nExampleClient:\n%s",
			strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestPublicDocsMASQUEBearerOnly reads the documentation and exported names
// of the packages an application uses and checks that they offer a bearer
// token as the only credential and MASQUE as the only protocol.
func TestPublicDocsMASQUEBearerOnly(t *testing.T) {
	for _, dir := range []string{".", "credential", "masque"} {
		t.Run(dir, func(t *testing.T) {
			fset := token.NewFileSet()
			var files []*ast.File
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				name := e.Name()
				if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
					continue
				}
				f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.ParseComments)
				if err != nil {
					t.Fatal(err)
				}
				files = append(files, f)
			}
			pkg, err := doc.NewFromFiles(fset, files, "go.datum.net/connect-go/"+dir)
			if err != nil {
				t.Fatal(err)
			}

			check := func(where, text string) {
				if m := forbiddenDoc.FindString(text); m != "" {
					t.Errorf("%s: documentation mentions %q", where, m)
				}
			}
			checkName := func(name string) {
				if forbiddenName.MatchString(name) {
					t.Errorf("exported name %s", name)
				}
			}
			check("package", pkg.Doc)
			values := func(vs []*doc.Value) {
				for _, v := range vs {
					check(strings.Join(v.Names, ","), v.Doc)
					for _, n := range v.Names {
						checkName(n)
					}
				}
			}
			funcs := func(fs []*doc.Func) {
				for _, f := range fs {
					check(f.Name, f.Doc)
					checkName(f.Name)
				}
			}
			values(pkg.Consts)
			values(pkg.Vars)
			funcs(pkg.Funcs)
			for _, typ := range pkg.Types {
				check(typ.Name, typ.Doc)
				checkName(typ.Name)
				values(typ.Consts)
				values(typ.Vars)
				funcs(typ.Funcs)
				funcs(typ.Methods)
				ast.Inspect(typ.Decl, func(n ast.Node) bool {
					if f, ok := n.(*ast.Field); ok && f.Doc != nil {
						check(typ.Name+" field", f.Doc.Text())
					}
					return true
				})
			}
		})
	}
}
