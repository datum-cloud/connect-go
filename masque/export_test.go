// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import "time"

// ShortenNetworkWaits shortens how long a new session waits for the
// provider's address assignment and routes, for the tests in package
// masque_test, and returns the function that restores them. Tests that call
// it must not run in parallel with tests that open sessions.
func ShortenNetworkWaits(assignment, routes time.Duration) (restore func()) {
	oldA, oldR := assignmentWait, routeGrace
	assignmentWait, routeGrace = assignment, routes
	return func() { assignmentWait, routeGrace = oldA, oldR }
}

// LengthenReleaseWait sets how long stopping a device reader waits for an
// interrupted Read to return, for the tests in package masque_test, and
// returns the function that restores it. Tests that call it must not run
// in parallel with tests that run clients.
func LengthenReleaseWait(d time.Duration) (restore func()) {
	old := releaseWait
	releaseWait = d
	return func() { releaseWait = old }
}
