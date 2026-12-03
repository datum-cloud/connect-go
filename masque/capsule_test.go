// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"testing"

	"github.com/quic-go/quic-go/quicvarint"
)

func capsule(typ uint64, value []byte) []byte {
	b := quicvarint.Append(nil, typ)
	b = quicvarint.Append(b, uint64(len(value)))
	return append(b, value...)
}

func TestCapsuleRoundTrip(t *testing.T) {
	pkt := []byte{0x60, 1, 2, 3}
	stream := appendDatagramCapsule(nil, pkt)

	assign := quicvarint.Append(nil, 0) // request ID 0: unsolicited
	assign = append(assign, 6)
	assign = append(assign, netip.MustParseAddr("fd00:0:1:0:ff00:1::").AsSlice()...)
	assign = append(assign, 96)
	stream = append(stream, capsule(capsuleAddressAssign, assign)...)

	route := []byte{6}
	route = append(route, netip.MustParseAddr("fd00:0:1::").AsSlice()...)
	route = append(route, netip.MustParseAddr("fd00:0:1::ffff:ffff:ffff:ffff").AsSlice()...)
	route = append(route, 0)
	stream = append(stream, capsule(capsuleRouteAdvertisement, route)...)

	cr := newCapsuleReader(bytes.NewReader(stream))

	typ, v, err := cr.next()
	if err != nil || typ != capsuleDatagram {
		t.Fatalf("first capsule = %d, %v", typ, err)
	}
	id, got, err := parseDatagram(v)
	if err != nil || id != 0 || !bytes.Equal(got, pkt) {
		t.Fatalf("datagram = context %d, %x, %v; want 0, %x", id, got, err, pkt)
	}

	typ, v, err = cr.next()
	if err != nil || typ != capsuleAddressAssign {
		t.Fatalf("second capsule = %d, %v", typ, err)
	}
	prefixes, err := parseAddressAssign(v)
	want := netip.MustParsePrefix("fd00:0:1:0:ff00:1::/96")
	if err != nil || len(prefixes) != 1 || prefixes[0] != want {
		t.Fatalf("ADDRESS_ASSIGN = %v, %v; want [%s]", prefixes, err, want)
	}

	typ, v, err = cr.next()
	if err != nil || typ != capsuleRouteAdvertisement {
		t.Fatalf("third capsule = %d, %v", typ, err)
	}
	ranges, err := parseRouteAdvertisement(v)
	if err != nil || len(ranges) != 1 {
		t.Fatalf("ROUTE_ADVERTISEMENT = %v, %v", ranges, err)
	}
	if got, err := rangesToPrefixes(ranges); err != nil || len(got) != 1 || got[0] != netip.MustParsePrefix("fd00:0:1::/64") {
		t.Fatalf("routes = %v, %v, want [fd00:0:1::/64]", got, err)
	}

	if _, _, err := cr.next(); err != io.EOF {
		t.Fatalf("end of stream = %v, want EOF", err)
	}
}

func TestCapsuleTruncated(t *testing.T) {
	full := capsule(capsuleDatagram, []byte{0, 1, 2, 3})
	cr := newCapsuleReader(bytes.NewReader(full[:len(full)-1]))
	if _, _, err := cr.next(); err != io.ErrUnexpectedEOF {
		t.Fatalf("truncated capsule = %v, want unexpected EOF", err)
	}
}

func TestCapsuleReaderRejectsOversized(t *testing.T) {
	// Only the header: an oversized capsule fails before its value is read.
	hdr := quicvarint.Append(nil, capsuleDatagram)
	hdr = quicvarint.Append(hdr, maxCapsuleValue+1)
	cr := newCapsuleReader(bytes.NewReader(hdr))
	if _, _, err := cr.next(); !errors.Is(err, errMalformedCapsule) {
		t.Fatalf("oversized capsule = %v, want errMalformedCapsule", err)
	}
}

func TestParseAddressAssignRejectsShort(t *testing.T) {
	v := quicvarint.Append(nil, 0)
	v = append(v, 6, 0xfd, 0x20) // IPv6 address cut short
	if _, err := parseAddressAssign(v); err == nil {
		t.Fatal("short ADDRESS_ASSIGN parsed without error")
	}
}
