// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netconfig_test

import (
	"os"
	"testing"
)

// requirePrivileged skips the test unless CONNECT_PRIVILEGED_TESTS=1 is set
// and the test runs as root. Privileged tests create TUN interfaces and
// change their config, so they run only where that is wanted, such as CI
// (task test:privileged).
func requirePrivileged(t *testing.T) {
	t.Helper()
	if os.Getenv("CONNECT_PRIVILEGED_TESTS") != "1" {
		t.Skip("set CONNECT_PRIVILEGED_TESTS=1 and run as root to configure TUN interfaces")
	}
	if os.Geteuid() != 0 {
		t.Skip("CONNECT_PRIVILEGED_TESTS=1 is set but the test isn't running as root")
	}
}
