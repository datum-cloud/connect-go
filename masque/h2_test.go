// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/net/http2"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"

	connect "go.datum.net/connect-go/internal/core"
)

var (
	testSrc = netip.MustParseAddr("fd00:0:1::1")
	testDst = netip.MustParseAddr("fd20:0:ff::1")
)

// ipv6Packet is an IPv6 packet of size bytes from testSrc to testDst with
// the given hop limit and no next header.
func ipv6Packet(size int, hopLimit byte) []byte {
	b := make([]byte, size)
	b[0] = 6 << 4
	binary.BigEndian.PutUint16(b[4:6], uint16(size-ipv6HeaderLen))
	b[6] = 59 // no next header
	b[7] = hopLimit
	src, dst := testSrc.As16(), testDst.As16()
	copy(b[8:24], src[:])
	copy(b[24:40], dst[:])
	for i := ipv6HeaderLen; i < size; i++ {
		b[i] = byte(i)
	}
	return b
}

// testH2Session is an h2Session on a stream to a peer that hands each DATA
// payload to the returned channel.
func testH2Session(t *testing.T) (*h2Session, <-chan []byte) {
	t.Helper()
	stream, peer := openTestStream(t, t.Context(), testTiming)
	data := make(chan []byte, 16)
	go peer.serve(false, data)
	return &h2Session{
		stream:  stream,
		done:    make(chan struct{}),
		network: connect.Network{Prefix: netip.MustParsePrefix("fd00:0:1::/96")},                                                     // holds testSrc
		ranges:  []ipRange{{start: netip.MustParseAddr("fd20::"), end: netip.MustParseAddr("fd20:0:ffff:ffff:ffff:ffff:ffff:ffff")}}, // holds testDst
	}, data
}

// sentPacket waits for the next DATAGRAM capsule the peer receives and
// returns its packet.
func sentPacket(t *testing.T, data <-chan []byte) []byte {
	t.Helper()
	select {
	case v := <-data:
		cr := newCapsuleReader(bytes.NewReader(v))
		typ, payload, err := cr.next()
		if err != nil || typ != capsuleDatagram {
			t.Fatalf("capsule type %d, err %v", typ, err)
		}
		id, pkt, err := parseDatagram(payload)
		if err != nil || id != 0 {
			t.Fatalf("datagram context %d, err %v", id, err)
		}
		return pkt
	case <-time.After(3 * time.Second):
		t.Fatal("the peer got no packet")
		return nil
	}
}

func TestH2WritePacketDecrementsHopLimit(t *testing.T) {
	s, data := testH2Session(t)

	if icmp, err := s.WritePacket(ipv6Packet(100, 1)); icmp != nil || err != nil {
		t.Fatalf("hop limit 1: icmp %x, err %v; want it dropped", icmp, err)
	}
	pkt := ipv6Packet(100, 64)
	if icmp, err := s.WritePacket(pkt); icmp != nil || err != nil {
		t.Fatalf("WritePacket: icmp %x, err %v", icmp, err)
	}
	got := sentPacket(t, data) // the first packet sent, so hop limit 1 wasn't
	if got[7] != 63 {
		t.Errorf("sent hop limit %d, want 63", got[7])
	}
	if pkt[7] != 64 {
		t.Errorf("the caller's hop limit changed to %d", pkt[7])
	}
	want := bytes.Clone(pkt)
	want[7] = 63
	if !bytes.Equal(got, want) {
		t.Error("the sent packet differs beyond its hop limit")
	}
}

func TestH2WritePacketEnforcesSourceAndRoutes(t *testing.T) {
	s, data := testH2Session(t)

	outside := ipv6Packet(100, 64)
	copy(outside[8:24], netip.MustParseAddr("fd00:0:2::1").AsSlice()) // not the assigned prefix
	unrouted := ipv6Packet(100, 64)
	copy(unrouted[24:40], netip.MustParseAddr("fd30::1").AsSlice()) // no advertised route
	for name, pkt := range map[string][]byte{"source": outside, "destination": unrouted} {
		if reply, err := s.WritePacket(pkt); reply != nil || err != nil {
			t.Fatalf("%s outside policy: reply %x, err %v; want it dropped", name, reply, err)
		}
	}
	if reply, err := s.WritePacket(ipv6Packet(80, 64)); reply != nil || err != nil {
		t.Fatalf("WritePacket: reply %x, err %v", reply, err)
	}
	if got := sentPacket(t, data); len(got) != 80 { // the first packet sent, so neither dropped one was
		t.Errorf("the provider got a %d-byte packet, want 80", len(got))
	}
}

func TestH2WritePacketTooBig(t *testing.T) {
	s, data := testH2Session(t)

	pkt := ipv6Packet(maxH2Packet+100, 64)
	orig := bytes.Clone(pkt)
	reply, err := s.WritePacket(pkt)
	if err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	if !bytes.Equal(pkt, orig) {
		t.Error("WritePacket changed the caller's packet")
	}
	if len(reply) != InnerMTU {
		t.Fatalf("ICMPv6 reply is %d bytes, want %d", len(reply), InnerMTU)
	}
	if reply[0]>>4 != 6 || reply[6] != 58 || int(binary.BigEndian.Uint16(reply[4:6])) != len(reply)-ipv6HeaderLen {
		t.Errorf("bad IPv6 header % x", reply[:8])
	}
	from, _ := netip.AddrFromSlice(reply[8:24])
	to, _ := netip.AddrFromSlice(reply[24:40])
	if from != testDst || to != testSrc {
		t.Errorf("reply %s -> %s, want %s -> %s", from, to, testDst, testSrc)
	}
	msg, err := icmp.ParseMessage(58, reply[ipv6HeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	ptb, ok := msg.Body.(*icmp.PacketTooBig)
	if msg.Type != ipv6.ICMPTypePacketTooBig || !ok {
		t.Fatalf("ICMPv6 type %v, want Packet Too Big", msg.Type)
	}
	if ptb.MTU != InnerMTU {
		t.Errorf("MTU = %d, want %d", ptb.MTU, InnerMTU)
	}
	if !bytes.Equal(ptb.Data, orig[:InnerMTU-ipv6HeaderLen-8]) {
		t.Errorf("quoted %d bytes, want the packet's first %d", len(ptb.Data), InnerMTU-ipv6HeaderLen-8)
	}
	if !validICMPv6Checksum(reply) {
		t.Error("bad ICMPv6 checksum")
	}

	// Nothing went to the provider; the next packet is the first it sees.
	if _, err := s.WritePacket(ipv6Packet(80, 64)); err != nil {
		t.Fatal(err)
	}
	if got := sentPacket(t, data); len(got) != 80 {
		t.Errorf("the provider got a %d-byte packet, want 80", len(got))
	}
}

// fixtureSession is an h2Session reading capsules from r.
func fixtureSession(t *testing.T, r io.Reader) *h2Session {
	t.Helper()
	// readLoop closes the stream when it ends; this one sends its frames
	// to a peer that discards them.
	conn, peer := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, peer) }()
	t.Cleanup(func() { _ = peer.Close() })
	bw := bufio.NewWriter(conn)
	s := &h2Session{
		stream:   &h2Stream{conn: conn, bw: bw, fr: http2.NewFramer(bw, conn), done: make(chan struct{})},
		network:  connect.Network{Prefix: netip.MustParsePrefix("fd00:0:1::/96")}, // holds testSrc
		packets:  make(chan []byte, 16),
		done:     make(chan struct{}),
		haveAddr: make(chan struct{}),
		haveRt:   make(chan struct{}),
	}
	go s.readLoop(newCapsuleReader(r))
	return s
}

// sessionErr waits for s to end and returns its error.
func sessionErr(t *testing.T, s *h2Session) error {
	t.Helper()
	select {
	case <-s.done:
		return s.err
	case <-time.After(time.Second):
		t.Fatal("the session didn't end")
		return nil
	}
}

// stalledReader blocks every read until release closes, and records that it
// was read.
type stalledReader struct {
	read    atomic.Bool
	release <-chan struct{}
}

func (r *stalledReader) Read([]byte) (int, error) {
	r.read.Store(true)
	<-r.release
	return 0, io.EOF
}

// stalledAfter returns a reader that yields b, then stalls until the test
// ends.
func stalledAfter(t *testing.T, b []byte) (io.Reader, *stalledReader) {
	t.Helper()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	rest := &stalledReader{release: release}
	return io.MultiReader(bytes.NewReader(b), rest), rest
}

// datagramValue is a DATAGRAM capsule value carrying pkt on context id.
func datagramValue(id uint64, pkt []byte) []byte {
	return append(quicvarint.Append(nil, id), pkt...)
}

func TestH2MalformedCapsuleEndsSession(t *testing.T) {
	full := capsule(capsuleDatagram, datagramValue(0, ipv6Packet(60, 64)))
	tests := []struct {
		name   string
		stream []byte
		want   error
	}{
		{"DATAGRAM without a context ID", capsule(capsuleDatagram, nil), errMalformedCapsule},
		{"DATAGRAM with a truncated context ID", capsule(capsuleDatagram, []byte{0x40}), errMalformedCapsule},
		{"stream ends inside a DATAGRAM", full[:len(full)-1], io.ErrUnexpectedEOF},
		{"ADDRESS_ASSIGN with a short address", capsule(capsuleAddressAssign, []byte{0, 6, 0xfd}), errMalformedCapsule},
		{"ROUTE_ADVERTISEMENT with a short address", capsule(capsuleRouteAdvertisement, []byte{6, 0xfd}), errMalformedCapsule},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := fixtureSession(t, bytes.NewReader(tt.stream))
			if err := sessionErr(t, s); !errors.Is(err, tt.want) {
				t.Errorf("session error = %v, want %v", err, tt.want)
			}
			if n, err := s.ReadPacket(make([]byte, 2000)); n != 0 || err == nil {
				t.Errorf("ReadPacket = %d, %v; want the session's error", n, err)
			}
		})
	}
}

func TestH2OversizedCapsuleEndsSession(t *testing.T) {
	for _, typ := range []uint64{capsuleDatagram, capsuleAddressAssign, 0x2a} {
		t.Run(fmt.Sprintf("type %#x", typ), func(t *testing.T) {
			hdr := quicvarint.Append(nil, typ)
			hdr = quicvarint.Append(hdr, maxCapsuleValue+1)
			r, value := stalledAfter(t, hdr) // the value never arrives
			s := fixtureSession(t, r)
			if err := sessionErr(t, s); !errors.Is(err, errMalformedCapsule) {
				t.Errorf("session error = %v, want errMalformedCapsule", err)
			}
			if value.read.Load() {
				t.Error("the session read the oversized value")
			}
		})
	}
}

func TestH2IgnoredCapsulesKeepSession(t *testing.T) {
	want := reply(ipv6Packet(60, 64))
	var stream []byte
	stream = append(stream, capsule(0x2a, make([]byte, maxCapsuleValue))...)
	stream = append(stream, capsule(capsuleDatagram, datagramValue(1, ipv6Packet(80, 64)))...)
	stream = append(stream, capsule(capsuleDatagram, datagramValue(0, want))...)
	r, _ := stalledAfter(t, stream)
	s := fixtureSession(t, r)

	select {
	case got := <-s.packets:
		if !bytes.Equal(got, want) {
			t.Errorf("first packet delivered is %d bytes, want the %d-byte packet on context 0", len(got), len(want))
		}
	case <-s.done:
		t.Fatalf("the session ended: %v", s.err)
	case <-time.After(time.Second):
		t.Fatal("no packet delivered")
	}
}

// reply swaps the source and destination of the IPv6 packet b, so that it
// is addressed to the session.
func reply(b []byte) []byte {
	var src [16]byte
	copy(src[:], b[8:24])
	copy(b[8:24], b[24:40])
	copy(b[24:40], src[:])
	return b
}

// A session whose routes did not arrive within the grace period starts with
// none, and treats the first advertisement that arrives later as the initial
// one rather than as a change.
func TestH2FirstRoutesAfterGraceAreInitial(t *testing.T) {
	s := &h2Session{done: make(chan struct{}), haveRt: make(chan struct{}), lateRoutes: make(chan struct{})}
	if err := s.finishNetwork(t.Context()); err != nil {
		t.Fatalf("finishNetwork after the grace period: %v", err)
	}
	if got := s.Network().Routes; len(got) != 0 {
		t.Fatalf("network has %d routes before any advertisement, want 0", len(got))
	}
	ranges := []ipRange{{start: netip.MustParseAddr("fd20::"), end: netip.MustParseAddr("fd20::ffff")}}
	if err := s.acceptRoutes(ranges); err != nil {
		t.Fatalf("first advertisement: %v", err)
	}
	if len(s.ranges) != 1 {
		t.Errorf("recorded %d ranges, want 1", len(s.ranges))
	}
	if got, want := s.Network().Routes, []netip.Prefix{netip.MustParsePrefix("fd20::/112")}; !slices.Equal(got, want) {
		t.Errorf("network routes = %v, want %v", got, want)
	}
	select {
	case <-networkUpdates(s):
	default:
		t.Error("late routes did not announce a network update")
	}
	if err := s.acceptRoutes(ranges); err != nil {
		t.Errorf("repeated advertisement: %v", err)
	}
	if err := s.acceptRoutes(nil); !errors.Is(err, errNetworkChanged) {
		t.Errorf("changed advertisement: %v, want network changed", err)
	}
}

// validICMPv6Checksum checks the ICMPv6 checksum of the IPv6 packet b.
func validICMPv6Checksum(b []byte) bool {
	body := b[ipv6HeaderLen:]
	var sum uint32
	add := func(p []byte) {
		for i := 0; i+1 < len(p); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(p[i:]))
		}
		if len(p)%2 == 1 {
			sum += uint32(p[len(p)-1]) << 8
		}
	}
	add(b[8:40])
	var tail [8]byte
	binary.BigEndian.PutUint32(tail[:4], uint32(len(body)))
	tail[7] = 58
	add(tail[:])
	add(body)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return sum == 0xffff
}
