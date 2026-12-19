// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netconfig

import (
	"net/netip"
	"testing"

	"go.datum.net/connect-go"
)

func TestValidateAllowedAssignment(t *testing.T) {
	approved := netip.MustParsePrefix("2001:db8:1::/48")
	address := netip.MustParseAddr("2001:db8:1::1")
	assignment := netip.MustParsePrefix("2001:db8:1::/64")
	for _, tc := range []struct {
		name       string
		assignment netip.Prefix
		allowed    []netip.Prefix
		want       bool
	}{
		{"approved assignment", assignment, []netip.Prefix{approved}, true},
		{"omitted assignment", netip.Prefix{}, []netip.Prefix{approved}, true},
		{"missing allowlist", assignment, nil, false},
		{"invalid policy prefix", assignment, []netip.Prefix{approved, {}}, false},
		{"address outside assignment", netip.MustParsePrefix("2001:db8:1:1::/64"), []netip.Prefix{approved}, false},
		{"address approved but assignment too broad", netip.MustParsePrefix("2001:db8::/32"), []netip.Prefix{approved}, false},
		{"noncanonical assignment", netip.PrefixFrom(address, 64), []netip.Prefix{approved}, false},
		{"invalid nonzero assignment", netip.PrefixFrom(address, -1), []netip.Prefix{approved}, false},
		{"IPv4 assignment", netip.MustParsePrefix("192.0.2.0/24"), []netip.Prefix{approved}, false},
		{"IPv4-mapped assignment", netip.MustParsePrefix("::ffff:192.0.2.0/120"), []netip.Prefix{approved}, false},
		{"allowlist entries do not combine", assignment, []netip.Prefix{
			netip.MustParsePrefix("2001:db8:1::/65"),
			netip.MustParsePrefix("2001:db8:1:0:8000::/65"),
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateAllowedAssignment(address, tc.assignment, tc.allowed); (err == nil) != tc.want {
				t.Fatalf("validateAllowedAssignment error = %v, want allowed = %v", err, tc.want)
			}
		})
	}
}

func TestValidateRoutes(t *testing.T) {
	approved := netip.MustParsePrefix("2001:db8:1::/48")
	narrower := netip.MustParsePrefix("2001:db8:1:2::/64")
	wider := netip.MustParsePrefix("2001:db8::/32")
	defaultRoute := netip.MustParsePrefix("::/0")
	for _, tc := range []struct {
		name   string
		policy RoutePolicy
		routes []netip.Prefix
		allow  bool
	}{
		{"address only", RoutePolicy{}, nil, true},
		{"explicit approval needed", RoutePolicy{}, []netip.Prefix{approved}, false},
		{"covered routes", RoutePolicy{AllowedPrefixes: []netip.Prefix{approved}}, []netip.Prefix{approved, narrower}, true},
		{"wider route", RoutePolicy{AllowedPrefixes: []netip.Prefix{approved}}, []netip.Prefix{wider}, false},
		{"default requires separate approval", RoutePolicy{AllowedPrefixes: []netip.Prefix{defaultRoute}}, []netip.Prefix{defaultRoute}, false},
		{"default explicitly approved", RoutePolicy{AllowDefaultRoute: true}, []netip.Prefix{defaultRoute}, true},
		{"default approval is not a prefix allowlist", RoutePolicy{AllowDefaultRoute: true}, []netip.Prefix{approved}, false},
		{"invalid route", RoutePolicy{AllowedPrefixes: []netip.Prefix{approved}}, []netip.Prefix{{}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateRoutes(tc.routes, tc.policy); (err == nil) != tc.allow {
				t.Fatalf("validateRoutes error = %v, want allowed = %v", err, tc.allow)
			}
		})
	}
}

func TestValidateMTU(t *testing.T) {
	for mtu, allow := range map[int]bool{
		0: true, 1280: true, 1500: true, 65535: true,
		-1: false, 1: false, 1279: false, 65536: false, 1<<31 - 1: false,
	} {
		if err := validateMTU(mtu); (err == nil) != allow {
			t.Errorf("validateMTU(%d) error = %v, want allowed = %v", mtu, err, allow)
		}
	}
}

func TestRoutePolicyCheck(t *testing.T) {
	policy := RoutePolicy{
		AllowedAddressPrefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48")},
		AllowedPrefixes:        []netip.Prefix{netip.MustParsePrefix("2001:db8:ff::/48")},
	}
	good := connect.Network{
		Prefix:  netip.MustParsePrefix("2001:db8:1::/96"),
		Address: netip.MustParseAddr("2001:db8:1::1"),
		Routes:  []netip.Prefix{netip.MustParsePrefix("2001:db8:ff::/48")},
		MTU:     1280,
	}
	if err := policy.Check(good); err != nil {
		t.Fatalf("Check(%v) = %v", good, err)
	}
	for name, change := range map[string]func(*connect.Network){
		"no address":         func(nw *connect.Network) { nw.Address = netip.Addr{} },
		"link-local address": func(nw *connect.Network) { nw.Address = netip.MustParseAddr("fe80::1") },
		"small MTU":          func(nw *connect.Network) { nw.MTU = 1279 },
		"assignment outside": func(nw *connect.Network) {
			nw.Prefix = netip.MustParsePrefix("2001:db8:9::/96")
			nw.Address = netip.MustParseAddr("2001:db8:9::1")
		},
		"route outside": func(nw *connect.Network) { nw.Routes = []netip.Prefix{netip.MustParsePrefix("2001:db8:9::/48")} },
		"default route": func(nw *connect.Network) { nw.Routes = []netip.Prefix{netip.MustParsePrefix("::/0")} },
	} {
		nw := good
		change(&nw)
		if err := policy.Check(nw); err == nil {
			t.Errorf("%s: Check(%v) = nil, want an error", name, nw)
		}
	}
}
