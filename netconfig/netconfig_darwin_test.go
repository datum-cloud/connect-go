// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netconfig_test

import (
	"errors"
	"net/netip"
	"testing"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/netconfig"
	"go.datum.net/connect-go/tun"
)

// TestApplyDarwin checks that Apply refuses a real utun interface rather
// than half-configuring it: macOS apps apply the network through
// NetworkExtension or on their own.
func TestApplyDarwin(t *testing.T) {
	requirePrivileged(t)
	dev, err := tun.Create("utun", 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	name, err := dev.Name()
	if err != nil {
		t.Fatalf("Name: %v", err)
	}
	nw := connect.Network{
		Address: netip.MustParseAddr("fd00:0:1::1:0:1"),
		Routes:  []netip.Prefix{netip.MustParsePrefix("fd00:0:1::/48")},
		MTU:     1280,
	}
	if err := netconfig.Apply(name, nw); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("Apply(%s) error = %v, want one wrapping errors.ErrUnsupported", name, err)
	}
}
