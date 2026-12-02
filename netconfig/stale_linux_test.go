// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netconfig

import (
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func addr(t *testing.T, s string, scope int) netlink.Addr {
	t.Helper()
	ip, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	n.IP = ip
	return netlink.Addr{IPNet: n, Scope: scope}
}

func TestStaleAddrs(t *testing.T) {
	want := netip.MustParseAddr("fd00:0:1::1:0:1")
	addrs := []netlink.Addr{
		addr(t, "fd00:0:1::1:0:1/128", unix.RT_SCOPE_UNIVERSE), // the network's address
		addr(t, "fd00:0:1::1:0:9/128", unix.RT_SCOPE_UNIVERSE), // an earlier address
		addr(t, "fd00:0:1::1:0:1/64", unix.RT_SCOPE_UNIVERSE),  // the address, another length
		addr(t, "2001:db8::1/64", unix.RT_SCOPE_UNIVERSE),      // someone else's global address
		addr(t, "fe80::1/64", unix.RT_SCOPE_LINK),              // link-local
		addr(t, "fe80::2/64", unix.RT_SCOPE_UNIVERSE),          // link-local, odd scope
		addr(t, "::1/128", unix.RT_SCOPE_HOST),                 // loopback
		{},                                                     // no address at all
	}
	var got []string
	for _, a := range staleAddrs(addrs, want) {
		got = append(got, a.IPNet.String())
	}
	wantStale := []string{"fd00:0:1::1:0:9/128", "2001:db8::1/64"}
	if !slices.Equal(got, wantStale) {
		t.Fatalf("staleAddrs = %v, want %v", got, wantStale)
	}
}

func TestPlanRoutes(t *testing.T) {
	const index = 7
	route := func(dst string, mod func(*netlink.Route)) netlink.Route {
		_, n, err := net.ParseCIDR(dst)
		if err != nil {
			t.Fatal(err)
		}
		r := netlink.Route{
			LinkIndex: index, Dst: n, Family: netlink.FAMILY_V6,
			Protocol: routeProtocol, Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN,
		}
		if mod != nil {
			mod(&r)
		}
		return r
	}
	routes := []netlink.Route{
		route("fd00:0:1::/48", nil),  // still advertised
		route("fd20:0:99::/64", nil), // no longer advertised
		route("fd20:0:42::/64", nil), // advertised with host bits set
		route("fd20:0:98::/64", func(r *netlink.Route) { r.LinkIndex = index + 1 }),
		route("fd20:0:97::/64", func(r *netlink.Route) { r.Protocol = unix.RTPROT_KERNEL }),
		route("fd20:0:96::/64", func(r *netlink.Route) { r.Protocol = unix.RTPROT_STATIC }),
		route("fd20:0:95::/64", func(r *netlink.Route) { r.Type = unix.RTN_LOCAL }),
		route("fd20:0:94::/64", func(r *netlink.Route) { r.Table = unix.RT_TABLE_LOCAL }),
		route("fd20:0:93::/64", func(r *netlink.Route) { r.Protocol = unix.RTPROT_BOOT }),
		route("10.0.0.0/8", func(r *netlink.Route) { r.Family = netlink.FAMILY_V4 }),
		route("::/0", func(r *netlink.Route) { r.Dst = nil }), // default route
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("fd00:0:1::/48"),
		netip.MustParsePrefix("fd20:0:42::1/64"),
	}
	keep, stale, err := planRoutes(routes, index, want)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range want {
		if keep[p.Masked()].LinkIndex != index {
			t.Errorf("missing owned route to %s", p)
		}
	}
	var got []string
	for _, r := range stale {
		got = append(got, routePrefix(r).String())
	}
	wantStale := []string{"fd20:0:99::/64", "::/0"}
	if !slices.Equal(got, wantStale) {
		t.Fatalf("stale routes = %v, want %v", got, wantStale)
	}

	foreign := route("2001:db8::/32", func(r *netlink.Route) { r.LinkIndex = index + 1 })
	if _, _, err := planRoutes([]netlink.Route{foreign}, index, []netip.Prefix{routePrefix(foreign)}); err == nil {
		t.Fatal("planRoutes allowed replacing a foreign route")
	}
}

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

func TestValidInterfaceName(t *testing.T) {
	for _, name := range []string{"masque0", "tunnel.1", "tunnel-2"} {
		if !validInterfaceName(name) {
			t.Errorf("validInterfaceName rejected %q", name)
		}
	}
	for _, name := range []string{"", "all", "default", "tunnel/1", "tunnel:1", "long-interfacename", "tunnel 1", "tunnel\x00"} {
		if validInterfaceName(name) {
			t.Errorf("validInterfaceName accepted %q", name)
		}
	}
}

func TestIPNet(t *testing.T) {
	for _, s := range []string{"fd00:0:1::/48", "fd00:0:1::1:0:1/128", "10.1.0.0/16"} {
		p := netip.MustParsePrefix(s)
		if got := ipNet(p).String(); got != p.String() {
			t.Errorf("ipNet(%s) = %s", p, got)
		}
	}
}
