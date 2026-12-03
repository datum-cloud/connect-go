// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"testing"
)

func TestValidInboundIPv6(t *testing.T) {
	prefix := netip.MustParsePrefix("2001:db8:1::/64")
	assigned := netip.MustParseAddr("2001:db8:1::1").As16()
	outside := netip.MustParseAddr("2001:db8:2::1").As16()
	tests := []struct {
		name   string
		packet func([]byte) []byte
		want   bool
	}{
		{"complete packet", func(b []byte) []byte { return b }, true},
		{"short fixed header", func(b []byte) []byte { return b[:ipv6HeaderLen-1] }, false},
		{"short payload", func(b []byte) []byte { return b[:len(b)-1] }, false},
		{"trailing bytes", func(b []byte) []byte { return append(b, 0) }, false},
		{"wrong IP version", func(b []byte) []byte {
			b[0] = 4 << 4
			return b
		}, false},
		{"destination outside assignment", func(b []byte) []byte {
			copy(b[24:40], outside[:])
			return b
		}, false},
		{"extension header", func(b []byte) []byte {
			b[6], b[40], b[41] = 60, 59, 0
			return b
		}, true},
		{"truncated extension header", func(b []byte) []byte {
			b[6], b[40], b[41] = 60, 59, 1
			return b
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := make([]byte, ipv6HeaderLen+8)
			b[0], b[6], b[7] = 6<<4, 59, 64
			binary.BigEndian.PutUint16(b[4:6], 8)
			copy(b[8:24], outside[:])
			copy(b[24:40], assigned[:])
			if got := validInboundIPv6(tt.packet(b), prefix); got != tt.want {
				t.Errorf("validInboundIPv6 = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestAllowedOutboundIPv6(t *testing.T) {
	const udp = 17
	addr := netip.MustParseAddr("2001:db8:2::1")
	routes := []ipRange{{start: addr, end: addr, proto: udp}}
	tests := []struct {
		name           string
		next, fragment byte
		want           bool
	}{
		{"advertised protocol", udp, 0, true},
		{"ICMPv6", ipProtoICMPv6, 0, true},
		{"unadvertised protocol", 6, 0, false},
		{"first fragment checks next protocol", ipProtoFragment, 0, false},
		{"later fragment uses destination", ipProtoFragment, 8, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkt := make([]byte, ipv6HeaderLen+8)
			pkt[0], pkt[6], pkt[7] = 6<<4, tt.next, 64
			pkt[40], pkt[43] = 6, tt.fragment
			binary.BigEndian.PutUint16(pkt[4:6], 8)
			copy(pkt[24:40], addr.AsSlice())
			if got := allowedOutboundIPv6(pkt, routes); got != tt.want {
				t.Errorf("allowedOutboundIPv6 = %t, want %t", got, tt.want)
			}
			if allowedOutboundIPv6(pkt, nil) {
				t.Error("allowed packet without an advertised route")
			}
		})
	}
}

func TestH2ConfigurationChangesRequireReconnect(t *testing.T) {
	s := &h2Session{haveAddr: make(chan struct{}), haveRt: make(chan struct{})}
	prefixes := []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64")}
	routes := []ipRange{{
		start: netip.MustParseAddr("2001:db8:2::"),
		end:   netip.MustParseAddr("2001:db8:2::ffff"),
	}}
	for range 2 {
		if err := s.acceptAssignment(prefixes); err != nil {
			t.Fatalf("accept assignment: %v", err)
		}
		if err := s.acceptRoutes(routes); err != nil {
			t.Fatalf("accept routes: %v", err)
		}
	}
	if err := s.acceptAssignment(nil); !errors.Is(err, errNetworkChanged) {
		t.Errorf("withdraw assignment: %v, want network changed", err)
	}
	if err := s.acceptRoutes(nil); !errors.Is(err, errNetworkChanged) {
		t.Errorf("withdraw routes: %v, want network changed", err)
	}
	changed := routes[0]
	changed.proto = 17
	if err := s.acceptRoutes([]ipRange{changed}); !errors.Is(err, errNetworkChanged) {
		t.Errorf("change route protocol: %v, want network changed", err)
	}
}

func TestH2ReadPacketRejectsPartialAndClosedReads(t *testing.T) {
	s := &h2Session{packets: make(chan []byte, 1), done: make(chan struct{})}
	pkt := []byte{1, 2}
	s.packets <- pkt
	if n, err := s.ReadPacket(make([]byte, len(pkt)-1)); n != 0 || err != io.ErrShortBuffer {
		t.Errorf("short read = %d, %v, want 0, short buffer", n, err)
	}
	s.packets <- pkt
	s.fail(errNetworkChanged)
	if n, err := s.ReadPacket(make([]byte, len(pkt))); n != 0 || !errors.Is(err, errNetworkChanged) {
		t.Errorf("closed read = %d, %v, want 0, network changed", n, err)
	}
}
