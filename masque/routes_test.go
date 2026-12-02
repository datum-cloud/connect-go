// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"
)

func TestRangesToPrefixes(t *testing.T) {
	a := netip.MustParseAddr
	p := netip.MustParsePrefix
	tests := []struct {
		name   string
		ranges []ipRange
		want   []netip.Prefix
	}{
		{"one aligned /64",
			[]ipRange{{start: a("fd00:0:1::"), end: a("fd00:0:1::ffff:ffff:ffff:ffff")}},
			[]netip.Prefix{p("fd00:0:1::/64")}},
		{"single address",
			[]ipRange{{start: a("2001:db8::1"), end: a("2001:db8::1")}},
			[]netip.Prefix{p("2001:db8::1/128")}},
		{"unaligned range splits",
			[]ipRange{{start: a("2001:db8::1"), end: a("2001:db8::6")}},
			[]netip.Prefix{p("2001:db8::1/128"), p("2001:db8::2/127"), p("2001:db8::4/127"), p("2001:db8::6/128")}},
		{"everything",
			[]ipRange{{start: a("::"), end: a("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")}},
			[]netip.Prefix{p("::/0")}},
		{"IPv4 and reversed ranges are skipped",
			[]ipRange{{start: a("192.0.2.0"), end: a("192.0.2.255")}, {start: a("2001:db8::9"), end: a("2001:db8::1")}},
			nil},
		{"contained prefix is dropped",
			[]ipRange{
				{start: a("2001:db8::"), end: a("2001:db8::ffff:ffff:ffff:ffff")},
				{start: a("2001:db8::10"), end: a("2001:db8::1f")},
			},
			[]netip.Prefix{p("2001:db8::/64")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := rangesToPrefixes(tt.ranges)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRouteBudget(t *testing.T) {
	a := netip.MustParseAddr("2001:db8::1")
	t.Run("input limit", func(t *testing.T) {
		if _, err := rangesToPrefixes(make([]ipRange, maxRoutePrefixes+1)); !errors.Is(err, errRouteBudget) {
			t.Errorf("converting too many input ranges returned %v", err)
		}
	})
	t.Run("expansion limit", func(t *testing.T) {
		ranges := make([]ipRange, maxRoutePrefixes)
		for i := range ranges {
			ranges[i] = ipRange{start: a, end: a}
		}
		if got, err := rangesToPrefixes(ranges); len(got) != 1 || err != nil {
			t.Fatalf("the exact budget should fit and deduplicate, got %v, %v", got, err)
		}
		ranges[0].end = a.Next().Next()
		if got, err := rangesToPrefixes(ranges); got != nil || !errors.Is(err, errRouteBudget) {
			t.Errorf("converting too many output prefixes returned %v, %v", got, err)
		}
	})
}

func TestSourcedFrom(t *testing.T) {
	prefix := netip.MustParsePrefix("fd00:0:1:0:ff00:2::/96")
	packet := func(src string) []byte {
		p := make([]byte, 40)
		p[0] = 6 << 4
		copy(p[8:24], netip.MustParseAddr(src).AsSlice())
		return p
	}
	if !sourcedFrom(packet("fd00:0:1:0:ff00:2:0:1"), prefix) {
		t.Error("a packet from the connector's address was dropped")
	}
	if sourcedFrom(packet("fe80::1"), prefix) {
		t.Error("a link-local packet was forwarded")
	}
	if sourcedFrom([]byte{0x45, 0, 0, 20}, prefix) {
		t.Error("an IPv4 packet was forwarded")
	}
}

func TestNetworkFromAssignment(t *testing.T) {
	nw, err := networkFromAssignment(netip.MustParsePrefix("2001:db8:1:0:ff00:1::/96"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if nw.Address != netip.MustParseAddr("2001:db8:1:0:ff00:1::1") {
		t.Errorf("address = %s, want the first after the prefix", nw.Address)
	}
	for _, bad := range []string{"192.0.2.0/24", "::ffff:192.0.2.0/120", "2001:db8::1/64", "::/128", "fe80::/64"} {
		if _, err := networkFromAssignment(netip.MustParsePrefix(bad), nil); err == nil {
			t.Errorf("invalid assignment %s was accepted", bad)
		}
	}
}
