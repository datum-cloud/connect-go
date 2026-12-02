// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	connect "go.datum.net/connect-go/internal/core"
)

func TestGrantFileReadsBareAndGrantJSON(t *testing.T) {
	dir := t.TempDir()
	bare := filepath.Join(dir, "bare")
	grant := filepath.Join(dir, "grant.json")
	_ = os.WriteFile(bare, []byte("secret-1\n"), 0o600)
	_ = os.WriteFile(grant, []byte(`{"connector":"c","credential":"secret-2","prefix":"fd20::/96"}`), 0o600)
	for path, want := range map[string]string{bare: "secret-1", grant: "secret-2"} {
		got, err := GrantFile(path).Credential(context.Background())
		if err != nil || got != connect.BearerToken(want) {
			t.Errorf("%s = %v, %v; want %q", filepath.Base(path), got, err, want)
		}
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

func TestGrantVPC(t *testing.T) {
	dir := t.TempDir()
	grant := filepath.Join(dir, "grant.json")
	bare := filepath.Join(dir, "bare")
	_ = os.WriteFile(grant, []byte(`{"credential":"s","vpc":"ns-1/net"}`), 0o600)
	_ = os.WriteFile(bare, []byte("s"), 0o600)

	if g, err := GrantFile(grant).Grant(); err != nil || g.VPC != "ns-1/net" {
		t.Errorf("grant file VPC = %q, %v", g.VPC, err)
	}
	if g, err := GrantFile(bare).Grant(); err != nil || g.VPC != "" {
		t.Errorf("bare credential VPC = %q, %v; want empty, no error", g.VPC, err)
	}
	if _, err := GrantFile(filepath.Join(dir, "missing")).Grant(); err == nil {
		t.Error("a missing file gave no error")
	}

	t.Setenv("MASQUE_TEST_GRANT", `{"credential":"s","vpc":"ns-2/net"}`)
	if g, err := GrantEnv("MASQUE_TEST_GRANT").Grant(); err != nil || g.VPC != "ns-2/net" {
		t.Errorf("grant env VPC = %q, %v", g.VPC, err)
	}
	if _, err := GrantEnv("MASQUE_TEST_UNSET").Grant(); err == nil {
		t.Error("an unset variable gave no error")
	}
}

func TestEmptyGrantCredentialIsAnError(t *testing.T) {
	t.Setenv("MASQUE_TEST_CRED", `{"credential":""}`)
	if _, err := GrantEnv("MASQUE_TEST_CRED").Credential(context.Background()); err == nil {
		t.Error("an empty grant credential was accepted")
	}
}
