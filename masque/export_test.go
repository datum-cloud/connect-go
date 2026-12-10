// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"net/netip"
	"time"
)

// ShortenNetworkWaits shortens how long a new session waits for the
// provider's address assignment and routes, for the tests in package
// masque_test, and returns the function that restores them. Tests that call
// it must not run in parallel with tests that open sessions.
func ShortenNetworkWaits(assignment, routes time.Duration) (restore func()) {
	oldA, oldR := assignmentWait, routeGrace
	assignmentWait, routeGrace = assignment, routes
	return func() { assignmentWait, routeGrace = oldA, oldR }
}

// ShortenH3Timing sets how long an HTTP/3 session idles before a QUIC
// keep-alive goes out and how long the provider may send nothing before the
// session ends, for the tests in package masque_test, and returns the
// function that restores the production values. A keepAlive of zero turns
// keep-alives off. Tests that call it must not run in parallel with tests
// that open sessions.
func ShortenH3Timing(keepAlive, idle time.Duration) (restore func()) {
	old := h3Timing
	h3Timing.keepAlive, h3Timing.idle = keepAlive, idle
	return func() { h3Timing = old }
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

// WithGatewayLookup returns a copy of c that resolves its endpoint's host
// with lookup instead of the system resolver, for the tests in package
// masque_test.
func WithGatewayLookup(c Config, lookup func(ctx context.Context, host string) ([]netip.Addr, error)) Config {
	c.lookup = lookup
	return c
}

// SetGatewayAttemptDelay sets how long an attempt to one gateway address
// runs before the next starts alongside it, for the tests in package
// masque_test, and returns the function that restores it. Tests that call
// it must not run in parallel with tests that open sessions.
func SetGatewayAttemptDelay(d time.Duration) (restore func()) {
	old := gatewayAttemptDelay
	gatewayAttemptDelay = d
	return func() { gatewayAttemptDelay = old }
}
