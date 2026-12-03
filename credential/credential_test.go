// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package credential

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"go.datum.net/connect-go"
)

func TestFileTrimsAndPicksUpRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cred")
	_ = os.WriteFile(path, []byte("old\n"), 0o600)
	src := File(path)
	if got, err := src.Credential(context.Background()); err != nil || got != connect.BearerToken("old") {
		t.Fatalf("first read = %v, %v; want old", got, err)
	}
	_ = os.WriteFile(path, []byte("new"), 0o600)
	if got, err := src.Credential(context.Background()); err != nil || got != connect.BearerToken("new") {
		t.Fatalf("after rotation = %v, %v; want new", got, err)
	}
}

func TestEnv(t *testing.T) {
	t.Setenv("CONNECT_TEST_CRED", " s3cret ")
	if got, err := Env("CONNECT_TEST_CRED").Credential(context.Background()); err != nil || got != connect.BearerToken("s3cret") {
		t.Errorf("Env = %v, %v; want s3cret", got, err)
	}
	if _, err := Env("CONNECT_TEST_UNSET").Credential(context.Background()); err == nil {
		t.Error("an unset variable gave no error")
	}
}

func TestEmptyIsAnError(t *testing.T) {
	if _, err := Static("").Credential(context.Background()); err == nil {
		t.Error("an empty static token was accepted")
	}
	path := filepath.Join(t.TempDir(), "empty")
	_ = os.WriteFile(path, []byte("\n"), 0o600)
	if _, err := File(path).Credential(context.Background()); err == nil {
		t.Error("an empty token file was accepted")
	}
}

func TestFunc(t *testing.T) {
	tok := connect.BearerToken("from-app")
	src := Func(func(context.Context) (connect.Credential, error) { return tok, nil })
	if got, err := src.Credential(context.Background()); err != nil || got != connect.Credential(tok) {
		t.Errorf("Func = %v, %v; want the app's token", got, err)
	}
}

// TestEmptyIsAnErrorFromEverySource covers CRED-03 for the sources
// TestEmptyIsAnError doesn't: an environment variable that is set but
// blank, and a callback that returns an empty token. The grant sources are
// covered by the masque package's TestGrantSources.
func TestEmptyIsAnErrorFromEverySource(t *testing.T) {
	t.Setenv("CONNECT_TEST_BLANK", " \n")
	if _, err := Env("CONNECT_TEST_BLANK").Credential(context.Background()); err == nil {
		t.Error("a blank environment variable was accepted")
	}
	src := Func(func(context.Context) (connect.Credential, error) { return connect.BearerToken(""), nil })
	if _, err := src.Credential(context.Background()); err == nil {
		t.Error("an empty token from the callback was accepted")
	}
}
