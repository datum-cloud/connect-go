// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"encoding/binary"
	"net/netip"
)

const (
	ipProtoHopByHop    = 0
	ipProtoRouting     = 43
	ipProtoFragment    = 44
	ipProtoAuth        = 51
	ipProtoICMPv6      = 58
	ipProtoDestination = 60
)

// validInboundIPv6 checks that a DATAGRAM contains one complete IPv6 packet
// addressed to the client's assigned prefix. The peer routes packets for
// other hosts, so the sender's address can be outside that prefix.
func validInboundIPv6(pkt []byte, prefix netip.Prefix) bool {
	dst, _, ok := ipv6Destination(pkt)
	return ok && prefix.Contains(dst)
}

// allowedOutboundIPv6 checks the advertised routes: pkt is a well-formed IPv6
// packet whose destination is inside a range, and whose protocol the range
// allows. The contract's route table can't express a range's protocol, and
// the provider enforces it, but a client that checks it too sends nothing
// the provider would refuse. ICMPv6 and non-initial fragments can use any
// matching route. An empty set of ranges allows no destination.
func allowedOutboundIPv6(pkt []byte, ranges []ipRange) bool {
	dst, proto, ok := ipv6Destination(pkt)
	if !ok {
		return false
	}
	for _, r := range ranges {
		if dst.Compare(r.start) >= 0 && dst.Compare(r.end) <= 0 &&
			(r.proto == 0 || r.proto == proto || proto == ipProtoICMPv6 || proto == ipProtoFragment) {
			return true
		}
	}
	return false
}

func ipv6Destination(pkt []byte) (netip.Addr, byte, bool) {
	if len(pkt) < ipv6HeaderLen || pkt[0]>>4 != 6 {
		return netip.Addr{}, 0, false
	}
	payload := pkt[ipv6HeaderLen:]
	if len(payload) != int(binary.BigEndian.Uint16(pkt[4:6])) {
		return netip.Addr{}, 0, false
	}
	dst := netip.AddrFrom16([16]byte(pkt[24:40]))
	if dst.Is4In6() {
		return netip.Addr{}, 0, false
	}
	proto, ok := ipv6UpperProtocol(pkt[6], payload)
	return dst, proto, ok
}

// ipv6UpperProtocol checks extension header bounds and returns the upper
// layer protocol. Non-initial fragments have only their fragment header.
func ipv6UpperProtocol(next byte, payload []byte) (byte, bool) {
	first := true
	for {
		switch next {
		case ipProtoHopByHop, ipProtoRouting, ipProtoFragment, ipProtoAuth, ipProtoDestination:
		default:
			return next, true
		}
		if len(payload) < 8 || (next == ipProtoHopByHop && !first) {
			return 0, false
		}
		var size int
		switch next {
		case ipProtoFragment:
			if binary.BigEndian.Uint16(payload[2:4])>>3 != 0 {
				return ipProtoFragment, true
			}
			size = 8
		case ipProtoAuth:
			size = (int(payload[1]) + 2) * 4
		default:
			size = (int(payload[1]) + 1) * 8
		}
		if size > len(payload) {
			return 0, false
		}
		next, payload, first = payload[0], payload[size:], false
	}
}
