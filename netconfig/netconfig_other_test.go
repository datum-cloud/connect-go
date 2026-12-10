// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin

package netconfig_test

import (
	"errors"
	"net/netip"
	"testing"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/netconfig"
)

func TestApplyUnsupported(t *testing.T) {
	nw := connect.Network{
		Address: netip.MustParseAddr("fd00:0:1::1:0:1"),
		Routes:  []netip.Prefix{netip.MustParsePrefix("fd00:0:1::/48")},
		MTU:     1280,
	}
	if err := netconfig.Apply("tun0", nw); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("Apply error = %v, want one wrapping errors.ErrUnsupported", err)
	}
}
