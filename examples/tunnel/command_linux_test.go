// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSudoCredential(t *testing.T) {
	cred, err := sudoCredential("1000", "1001")
	if err != nil || cred.Uid != 1000 || cred.Gid != 1001 || len(cred.Groups) != 0 || cred.NoSetGroups {
		t.Fatalf("unexpected invoking-user credential: %+v, %v", cred, err)
	}
	for _, ids := range [][2]string{{"", ""}, {"0", "1001"}, {"1000", "0"}, {"1000", "4294967295"}} {
		if _, err := sudoCredential(ids[0], ids[1]); err == nil {
			t.Errorf("accepted unsupported identity %v", ids)
		}
	}
}

func TestChildUsesRestrictedSearchPath(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	path, err := childExecutable("sh")
	if err != nil || !filepath.IsAbs(path) {
		t.Fatalf("resolve sh with fixed PATH: %q, %v", path, err)
	}
}

func TestChildHasRestrictedEnvironment(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires an unprivileged invoking user")
	}
	t.Setenv("MASQUE_CREDENTIAL", "fixture")
	done := make(chan error, 1)
	go func() {
		done <- runChild(t.Context(), []string{"/bin/sh", "-c", `test -z "${MASQUE_CREDENTIAL+x}"`})
	}()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
