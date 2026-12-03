// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	connectip "github.com/quic-go/connect-ip-go"
)

// A session that started without routes, because none arrived within the
// grace period, treats the first advertisement as the initial one.
func TestH3FirstRoutesAfterGraceAreInitial(t *testing.T) {
	s := &h3Session{reported: true, lateRoutes: make(chan struct{})}
	routes := []connectip.IPRoute{{
		StartIP: netip.MustParseAddr("2001:db8:2::"),
		EndIP:   netip.MustParseAddr("2001:db8:2::ffff"),
	}}
	if err := s.acceptRoutes(routes); err != nil {
		t.Fatalf("first advertisement: %v", err)
	}
	if len(s.ranges) != 1 {
		t.Errorf("recorded %d ranges, want 1", len(s.ranges))
	}
	if got, want := s.Network().Routes, []netip.Prefix{netip.MustParsePrefix("2001:db8:2::/112")}; !slices.Equal(got, want) {
		t.Errorf("network routes = %v, want %v", got, want)
	}
	select {
	case <-networkUpdates(s):
	default:
		t.Error("late routes did not announce a network update")
	}
	if err := s.acceptRoutes(routes); err != nil {
		t.Errorf("repeated advertisement: %v", err)
	}
	if err := s.acceptRoutes(nil); !errors.Is(err, errNetworkChanged) {
		t.Errorf("changed advertisement: %v, want network changed", err)
	}
}
