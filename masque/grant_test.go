// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	connect "go.datum.net/connect-go/internal/core"
)

// grantCases are the grant forms of the contract's Grant section. Each one
// is read through ParseGrant and through the file and environment sources.
var grantCases = []struct {
	name   string
	in     string
	cred   string // want, when err is false
	vpc    string
	err    bool
	empty  bool   // the error is errEmptyCredential
	secret string // text the error must not contain
}{
	// CRED-05, CRED-06.
	{name: "grant", in: `{"connector":"c","credential":"tok-1","vpc":"ns-1/net"}`, cred: "tok-1", vpc: "ns-1/net"},
	{name: "bare token", in: "tok-2", cred: "tok-2"},

	// Text that is not a JSON object is a bare credential.
	{name: "brace, not JSON", in: "{not-json", cred: "{not-json"},
	{name: "truncated object", in: `{"credential":"tok"`, cred: `{"credential":"tok"`},
	{name: "object with trailing text", in: `{"credential":"tok"} x`, cred: `{"credential":"tok"} x`},
	{name: "array", in: "[1,2]", cred: "[1,2]"},
	{name: "array of string", in: `["tok"]`, cred: `["tok"]`},

	// A JSON object must carry a non-empty credential.
	{name: "empty object", in: "{}", err: true},
	{name: "empty credential", in: `{"credential":""}`, err: true},
	{name: "no credential", in: `{"vpc":"ns-1/net"}`, err: true},
	{name: "credential not a string", in: `{"credential":5,"vpc":"ns-1/net"}`, err: true},
	{name: "null credential", in: `{"credential":null}`, err: true},
	{name: "VPC not a string", in: `{"credential":"tok-5","vpc":5}`, err: true, secret: "tok-5"},
	{name: "blank credential kept", in: `{"credential":"   "}`, cred: "   "},

	// Surrounding whitespace is trimmed; empty text is an error (CRED-03).
	{name: "padded token", in: "  tok-3 \n", cred: "tok-3"},
	{name: "padded grant", in: "\n{\"credential\":\"tok-4\",\"vpc\":\"ns-2/net\"}\n\t", cred: "tok-4", vpc: "ns-2/net"},
	{name: "empty", in: "", err: true, empty: true},
	{name: "whitespace", in: " \n\t ", err: true, empty: true},
}

// checkGrant checks the result of reading tc through one path.
func checkGrant(t *testing.T, path, in, secret string, g Grant, err error, wantCred, wantVPC string, wantErr, empty bool) {
	t.Helper()
	if wantErr {
		if err == nil {
			t.Errorf("%s: got %+v, want an error", path, g)
			return
		}
		if empty && !errors.Is(err, errEmptyCredential) {
			t.Errorf("%s: error %v, want errEmptyCredential", path, err)
		}
		for _, s := range []string{strings.TrimSpace(in), secret} {
			if s != "" && strings.Contains(err.Error(), s) {
				t.Errorf("%s: error %q contains %q", path, err, s)
			}
		}
		return
	}
	if err != nil || g.Credential != wantCred || g.VPC != wantVPC {
		t.Errorf("%s: got %+v, %v; want credential %q, VPC %q", path, g, err, wantCred, wantVPC)
	}
}

func TestParseGrant(t *testing.T) {
	for _, tc := range grantCases {
		t.Run(tc.name, func(t *testing.T) {
			g, err := ParseGrant([]byte(tc.in))
			checkGrant(t, "ParseGrant", tc.in, tc.secret, g, err, tc.cred, tc.vpc, tc.err, tc.empty)
		})
	}
}

func TestGrantSources(t *testing.T) {
	for _, tc := range grantCases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "grant")
			if err := os.WriteFile(path, []byte(tc.in), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("MASQUE_TEST_GRANT", tc.in)
			sources := map[string]interface {
				Grant() (Grant, error)
				Credential(context.Context) (connect.Credential, error)
			}{
				"GrantFile": GrantFile(path),
				"GrantEnv":  GrantEnv("MASQUE_TEST_GRANT"),
			}
			for name, src := range sources {
				g, err := src.Grant()
				checkGrant(t, name+".Grant", tc.in, tc.secret, g, err, tc.cred, tc.vpc, tc.err, tc.empty)

				c, err := src.Credential(context.Background())
				switch {
				case tc.err && err == nil:
					t.Errorf("%s.Credential: got %v, want an error", name, c)
				case tc.err && tc.empty && !errors.Is(err, errEmptyCredential):
					t.Errorf("%s.Credential: error %v, want errEmptyCredential", name, err)
				case !tc.err && (err != nil || c != connect.BearerToken(tc.cred)):
					t.Errorf("%s.Credential: got %v, %v; want %q", name, c, err, tc.cred)
				}
			}
		})
	}
}

func TestGrantFilePicksUpRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cred")
	_ = os.WriteFile(path, []byte("old"), 0o600)
	src := GrantFile(path)
	if got, _ := src.Credential(context.Background()); got != connect.BearerToken("old") {
		t.Fatalf("first read = %v", got)
	}
	_ = os.WriteFile(path, []byte("new"), 0o600)
	if got, _ := src.Credential(context.Background()); got != connect.BearerToken("new") {
		t.Fatalf("after rotation = %v, want new", got)
	}
}

func TestGrantSourceMissing(t *testing.T) {
	if _, err := GrantFile(filepath.Join(t.TempDir(), "missing")).Grant(); err == nil {
		t.Error("a missing file gave no error")
	}
	if _, err := GrantEnv("MASQUE_TEST_UNSET").Grant(); err == nil {
		t.Error("an unset variable gave no error")
	}
}
