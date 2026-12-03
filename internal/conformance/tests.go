// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"strings"
)

// Module is the SDK's module path.
const Module = "go.datum.net/connect-go"

// Tests finds every top-level Test and Example function in the _test.go
// files under root, the module's directory, and returns the import path of
// the package each is in. A package is named as in its package clause,
// without the _test suffix of an external test package. Example programs,
// which are package main, are skipped.
func Tests(root string) (map[Test]string, error) {
	found := map[Test]string{}
	dirs := map[string]string{} // package name to import path
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		pkg := strings.TrimSuffix(f.Name.Name, "_test")
		if pkg == "main" {
			return nil
		}
		rel, err := filepath.Rel(root, filepath.Dir(p))
		if err != nil {
			return err
		}
		importPath := Module
		if rel != "." {
			importPath = path.Join(Module, filepath.ToSlash(rel))
		}
		if other, ok := dirs[pkg]; ok && other != importPath {
			return fmt.Errorf("conformance: packages %s and %s are both named %s, so a test reference to %s is ambiguous", other, importPath, pkg, pkg)
		}
		dirs[pkg] = importPath
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}
			if name := fn.Name.Name; strings.HasPrefix(name, "Test") || strings.HasPrefix(name, "Example") {
				found[Test{Package: pkg, Name: name}] = importPath
			}
		}
		return nil
	})
	return found, err
}
