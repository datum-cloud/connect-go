// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go/quicvarint"

	connect "go.datum.net/connect-go/internal/core"
)

// nopCarrier is a carrier that records the datagrams written to it.
type nopCarrier struct {
	mu     sync.Mutex
	writes [][]byte
	err    error
}

func (c *nopCarrier) writeDatagram(pkt []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writes = append(c.writes, bytes.Clone(pkt))
	return c.err
}

func (c *nopCarrier) close() error { return nil }

func (c *nopCarrier) written() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.writes)
}

// reportedTunnel is a tunnel whose provider assigned fd00:0:1::/96 and
// advertised fd20::/32, and whose network the caller already has.
func reportedTunnel(t *testing.T, policy *AssignmentPolicy) (*tunnel, *nopCarrier) {
	t.Helper()
	car := &nopCarrier{}
	tn := newTunnel(t.Context(), HTTPH3, car, policy)
	t.Cleanup(func() { _ = tn.Close() })
	if err := tn.assign([]netip.Prefix{netip.MustParsePrefix("fd00:0:1::/96")}); err != nil {
		t.Fatal(err)
	}
	if err := tn.advertise(testState().ranges); err != nil {
		t.Fatal(err)
	}
	if err := tn.awaitNetwork(t.Context()); err != nil {
		t.Fatal(err)
	}
	return tn, car
}

func updated(tn *tunnel) bool {
	select {
	case <-tn.networkUpdates():
		return true
	default:
		return false
	}
}

// TestTunnelNetworkUpdates covers the contract's Network updates: the
// network is rebuilt from a later capsule by the rules of the first, the
// caller is told only of a change, and the packet rules switch to the new
// network at once.
func TestTunnelNetworkUpdates(t *testing.T) {
	tn, car := reportedTunnel(t, nil)
	if updated(tn) {
		t.Fatal("the initial network counts as an update")
	}
	nw := tn.Network()
	if nw.Prefix != netip.MustParsePrefix("fd00:0:1::/96") || nw.Address != netip.MustParseAddr("fd00:0:1::1") ||
		!slices.Equal(nw.Routes, []netip.Prefix{netip.MustParsePrefix("fd20::/32")}) || nw.MTU != InnerMTU {
		t.Fatalf("network = %v", nw)
	}

	// Repeating the current network changes nothing.
	if err := tn.assign([]netip.Prefix{nw.Prefix}); err != nil {
		t.Fatal(err)
	}
	if err := tn.advertise(testState().ranges); err != nil {
		t.Fatal(err)
	}
	if updated(tn) {
		t.Error("a repeated assignment and advertisement count as an update")
	}

	// A new route is an update, and a packet to it is sent at once.
	pkt := ipv6Packet(80, 64)
	copy(pkt[24:40], netip.MustParseAddr("fd30::1").AsSlice())
	if sent, _, _ := tn.WritePacket(pkt); sent {
		t.Fatal("a packet to an unrouted destination was sent")
	}
	ranges := append(testState().ranges, ipRange{start: netip.MustParseAddr("fd30::"), end: netip.MustParseAddr("fd30::ffff")})
	if err := tn.advertise(ranges); err != nil {
		t.Fatal(err)
	}
	if !updated(tn) {
		t.Fatal("new routes were not announced")
	}
	if got := tn.Network().Routes; len(got) != 2 {
		t.Errorf("routes = %v, want both", got)
	}
	if sent, _, err := tn.WritePacket(pkt); !sent || err != nil {
		t.Errorf("a packet to a newly advertised destination: sent %v, err %v", sent, err)
	}
	if got := car.written(); len(got) != 1 {
		t.Errorf("%d packets reached the provider, want 1", len(got))
	}

	// A withdrawn route stops at once.
	if err := tn.advertise(testState().ranges); err != nil {
		t.Fatal(err)
	}
	if sent, _, _ := tn.WritePacket(pkt); sent {
		t.Error("a packet to a withdrawn destination was sent")
	}
	updated(tn)

	// A new prefix changes the address, and the old prefix is no longer the
	// source packets may carry.
	old := ipv6Packet(80, 64)
	if err := tn.assign([]netip.Prefix{netip.MustParsePrefix("fd00:0:2::/96")}); err != nil {
		t.Fatal(err)
	}
	if !updated(tn) {
		t.Fatal("a new assignment was not announced")
	}
	if got := tn.Network().Address; got != netip.MustParseAddr("fd00:0:2::1") {
		t.Errorf("address = %s, want fd00:0:2::1", got)
	}
	if sent, _, _ := tn.WritePacket(old); sent {
		t.Error("a packet from the old prefix was sent")
	}
	fresh := ipv6Packet(80, 64)
	copy(fresh[8:24], netip.MustParseAddr("fd00:0:2::1").AsSlice())
	if sent, _, err := tn.WritePacket(fresh); !sent || err != nil {
		t.Errorf("a packet from the new prefix: sent %v, err %v", sent, err)
	}

	// Moving only a range's protocol changes the packet rules, not what the
	// caller sees.
	tcp := append([]ipRange(nil), testState().ranges...)
	tcp[0].proto = 6
	if err := tn.advertise(tcp); err != nil {
		t.Fatal(err)
	}
	if updated(tn) {
		t.Error("a change of protocol alone was announced")
	}
}

func TestTunnelUpdateWithoutIPv6Ends(t *testing.T) {
	tn, _ := reportedTunnel(t, nil)
	for name, prefixes := range map[string][]netip.Prefix{
		"empty":  nil,
		"IPv4":   {netip.MustParsePrefix("192.0.2.0/24")},
		"refuse": {rejectedIPv6},
	} {
		if err := tn.assign(prefixes); !errors.Is(err, ErrNoAssignment) {
			t.Errorf("%s update: err = %v, want NoAssignment", name, err)
		}
	}
	if tn.Network().Prefix != netip.MustParsePrefix("fd00:0:1::/96") {
		t.Error("an update without an IPv6 prefix changed the network")
	}
}

func TestTunnelUpdateRejectedByPolicyKeepsNetwork(t *testing.T) {
	policy := &AssignmentPolicy{AllowedPrefixes: []netip.Prefix{netip.MustParsePrefix("fd00:0:1::/48")}}
	tn, _ := reportedTunnel(t, policy)
	if err := tn.assign([]netip.Prefix{netip.MustParsePrefix("fd00:9::/96")}); err == nil {
		t.Fatal("an assignment outside the policy was accepted")
	}
	if tn.Network().Prefix != netip.MustParsePrefix("fd00:0:1::/96") {
		t.Error("a rejected assignment changed the network")
	}
	tooMany := make([]ipRange, maxRoutePrefixes+1)
	if err := tn.advertise(tooMany); !errors.Is(err, errRouteBudget) {
		t.Errorf("an advertisement over the route budget: err = %v", err)
	}
	if len(tn.Network().Routes) != 1 {
		t.Error("a rejected advertisement changed the routes")
	}
}

// Routes that arrive after the grace period are an update to the reported
// network, not a change that ends the session.
func TestTunnelRoutesAfterGraceAreAnUpdate(t *testing.T) {
	old := routeGrace
	routeGrace = 10 * time.Millisecond
	t.Cleanup(func() { routeGrace = old })

	tn := newTunnel(t.Context(), HTTPH2, &nopCarrier{}, nil)
	t.Cleanup(func() { _ = tn.Close() })
	if err := tn.assign([]netip.Prefix{netip.MustParsePrefix("fd00:0:1::/96")}); err != nil {
		t.Fatal(err)
	}
	if err := tn.awaitNetwork(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := tn.Network().Routes; len(got) != 0 {
		t.Fatalf("routes before any advertisement = %v", got)
	}
	if err := tn.advertise(testState().ranges); err != nil {
		t.Fatal(err)
	}
	if !updated(tn) {
		t.Error("late routes were not announced")
	}
	if got := tn.Network().Routes; !slices.Equal(got, []netip.Prefix{netip.MustParsePrefix("fd20::/32")}) {
		t.Errorf("routes = %v", got)
	}
}

func TestTunnelAwaitNetworkWithoutAssignment(t *testing.T) {
	old := assignmentWait
	assignmentWait = 10 * time.Millisecond
	t.Cleanup(func() { assignmentWait = old })

	tn := newTunnel(t.Context(), HTTPH2, &nopCarrier{}, nil)
	t.Cleanup(func() { _ = tn.Close() })
	// An assignment with only an IPv4 prefix keeps the session waiting.
	if err := tn.assign([]netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}); err != nil {
		t.Fatal(err)
	}
	if err := tn.awaitNetwork(t.Context()); !errors.Is(err, ErrNoAssignment) {
		t.Errorf("err = %v, want NoAssignment", err)
	}
}

func TestSessionEndCapsule(t *testing.T) {
	tests := []struct {
		name  string
		value []byte
		want  uint64
	}{
		{"replaced", []byte{1}, connect.EndReplaced},
		{"credential", []byte{2}, connect.EndCredential},
		{"newer session", []byte{3}, connect.EndNewerSession},
		{"no reason", []byte{0}, connect.EndNoReason},
		{"empty", nil, connect.EndNoReason},
		{"unknown", []byte{0x40, 0x2a}, 42},
		{"bytes after the reason are ignored", []byte{1, 0xde, 0xad, 0xbe, 0xef}, connect.EndReplaced},
		{"a reason in a longer encoding", []byte{0x40, 0x01}, connect.EndReplaced},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stream []byte
			stream = quicvarint.Append(stream, capsuleSessionEnd)
			stream = quicvarint.Append(stream, uint64(len(tt.value)))
			stream = append(stream, tt.value...)
			s := fixtureSession(t, bytes.NewReader(stream))
			err := sessionErr(t, s)
			se, ok := errors.AsType[*connect.SessionEndedError](err)
			if !ok || se.Reason != tt.want {
				t.Fatalf("session error = %v, want SESSION_END reason %d", err, tt.want)
			}
			if errors.Is(err, connect.ErrReplaced) != (tt.want == connect.EndReplaced) {
				t.Errorf("errors.Is(err, ErrReplaced) = %v for reason %d", !(tt.want == connect.EndReplaced), tt.want)
			}
		})
	}
}

// The type is read as any variable-length integer encoding, so a capsule
// whose type or length uses more bytes than it needs still parses.
func TestCapsulesAcceptEveryVarintEncoding(t *testing.T) {
	// ADDRESS_ASSIGN with an 8-byte type and a 4-byte length.
	value := addressAssignValue(netip.MustParsePrefix("fd00:0:1::/96"))
	var stream []byte
	stream = append(stream, 0xc0, 0, 0, 0, 0, 0, 0, capsuleAddressAssign)
	stream = append(stream, 0x80, 0, 0, byte(len(value)))
	stream = append(stream, value...)
	// DATAGRAM with a 2-byte type, then SESSION_END as the contract's example.
	stream = append(stream, 0x40, capsuleDatagram, 0x40, 3, 0, 1, 2)
	stream = append(stream, 0xc0, 0x00, 0x00, 0x00, 0x67, 0x61, 0x6c, 0x02, 0x01, 0x01)
	s := newTunnel(t.Context(), HTTPH2, &nopCarrier{}, nil)
	t.Cleanup(func() { _ = s.Close() })
	go s.readCapsules(newCapsuleReader(bytes.NewReader(stream)))
	err := sessionErr(t, s)
	if se, ok := errors.AsType[*connect.SessionEndedError](err); !ok || se.Reason != connect.EndReplaced {
		t.Fatalf("session error = %v, want SESSION_END reason 1", err)
	}
	if got := s.Network().Prefix; got != netip.MustParsePrefix("fd00:0:1::/96") {
		t.Errorf("prefix = %s", got)
	}
}

func addressAssignValue(p netip.Prefix) []byte {
	v := quicvarint.Append(nil, 0)
	v = append(v, 6)
	v = append(v, p.Addr().AsSlice()...)
	return append(v, byte(p.Bits()))
}

// TestTunnelReceiveRule covers the packet rule for received packets: those
// addressed to the assigned prefix are delivered, the rest are dropped and
// counted, and datagrams on other contexts are neither.
func TestTunnelReceiveRule(t *testing.T) {
	tn, _ := reportedTunnel(t, nil)
	var mu sync.Mutex
	dropped := 0
	tn.setDropCounter(func() { mu.Lock(); dropped++; mu.Unlock() })

	toSession := reply(ipv6Packet(60, 64)) // addressed to testSrc, inside the prefix
	elsewhere := reply(ipv6Packet(60, 64))
	copy(elsewhere[24:40], netip.MustParseAddr("fd00:0:2::1").AsSlice())

	tn.inbound(0, elsewhere)
	tn.inbound(0, []byte("not an IP packet"))
	tn.inbound(7, elsewhere) // a context that carries no packets
	tn.inbound(0, toSession)

	buf := make([]byte, 2000)
	n, err := tn.ReadPacket(buf)
	if err != nil || !bytes.Equal(buf[:n], toSession) {
		t.Fatalf("ReadPacket = %d bytes, %v; want the packet to the prefix", n, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if dropped != 2 {
		t.Errorf("dropped %d received packets, want 2", dropped)
	}
}

func TestTunnelDropsBeforeTheCounterIsSetAreCounted(t *testing.T) {
	tn, _ := reportedTunnel(t, nil)
	elsewhere := reply(ipv6Packet(60, 64))
	copy(elsewhere[24:40], netip.MustParseAddr("fd00:0:2::1").AsSlice())
	tn.inbound(0, elsewhere)
	n := 0
	tn.setDropCounter(func() { n++ })
	if n != 1 {
		t.Errorf("counted %d earlier drops, want 1", n)
	}
}

func TestTunnelReadPacketRejectsPartialAndClosedReads(t *testing.T) {
	tn, _ := reportedTunnel(t, nil)
	pkt := reply(ipv6Packet(60, 64))
	tn.packets <- pkt
	if n, err := tn.ReadPacket(make([]byte, len(pkt)-1)); n != 0 || err != io.ErrShortBuffer {
		t.Errorf("short read = %d, %v, want 0, short buffer", n, err)
	}
	tn.packets <- pkt
	_ = tn.Close()
	if n, err := tn.ReadPacket(make([]byte, len(pkt))); n != 0 || err == nil {
		t.Errorf("closed read = %d, %v, want 0 and an error", n, err)
	}
	if sent, _, err := tn.WritePacket(ipv6Packet(80, 64)); sent || err == nil {
		t.Errorf("write after close: sent %v, err %v", sent, err)
	}
}

func TestTunnelWriteDoesNotChangeThePacket(t *testing.T) {
	tn, car := reportedTunnel(t, nil)
	pkt := ipv6Packet(100, 64)
	orig := bytes.Clone(pkt)
	if sent, _, err := tn.WritePacket(pkt); !sent || err != nil {
		t.Fatalf("sent %v, err %v", sent, err)
	}
	if !bytes.Equal(pkt, orig) {
		t.Error("WritePacket changed the caller's packet")
	}
	if got := car.written(); len(got) != 1 || got[0][7] != 63 {
		t.Errorf("provider got %v, want one packet with hop limit 63", got)
	}
}

func TestTunnelCarrierFailureEndsSession(t *testing.T) {
	tn, car := reportedTunnel(t, nil)
	car.err = errors.New("stream reset")
	if sent, _, err := tn.WritePacket(ipv6Packet(100, 64)); sent || err == nil {
		t.Fatalf("sent %v, err %v; want the carrier's failure", sent, err)
	}
	if err := sessionErr(t, tn); err == nil {
		t.Error("the session didn't end")
	}
}

// TestDatagramErrorWaitsForTheStreamsSessionEnd checks that a failed datagram
// read doesn't end an HTTP/3 session before the stream's reader reports the
// SESSION_END that came with the stream's end. The provider sends SESSION_END
// and closes the stream, so the datagram read fails as the stream's reader is
// still reading the capsule.
func TestDatagramErrorWaitsForTheStreamsSessionEnd(t *testing.T) {
	tn, _ := reportedTunnel(t, nil)

	stream := &gatedReader{chunks: make(chan []byte, 1)}
	go tn.readCapsules(newCapsuleReader(stream))
	read := make(chan struct{})
	go tn.readH3Datagrams(failingDatagrams{err: io.EOF, called: read})

	<-read
	select {
	case <-tn.done:
		t.Fatal("the datagram error ended the session before the stream's reader")
	case <-time.After(50 * time.Millisecond):
	}

	var end []byte
	end = quicvarint.Append(end, capsuleSessionEnd)
	end = quicvarint.Append(end, 1)
	end = append(end, byte(connect.EndCredential))
	stream.chunks <- end
	close(stream.chunks)

	<-tn.done
	var se *connect.SessionEndedError
	if err := tn.err; !errors.As(err, &se) || se.Reason != connect.EndCredential {
		t.Fatalf("the session ended with %v, want the provider's SESSION_END", tn.err)
	}
}

// gatedReader is a stream whose bytes the test sends on chunks, ending after
// the last chunk.
type gatedReader struct {
	chunks chan []byte
	buf    []byte
}

func (r *gatedReader) Read(p []byte) (int, error) {
	for len(r.buf) == 0 {
		chunk, ok := <-r.chunks
		if !ok {
			return 0, io.EOF
		}
		r.buf = chunk
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

// failingDatagrams is an HTTP/3 datagram source whose every read fails. It
// signals called before it returns the error.
type failingDatagrams struct {
	err    error
	called chan<- struct{}
}

func (f failingDatagrams) ReceiveDatagram(context.Context) ([]byte, error) {
	f.called <- struct{}{}
	return nil, f.err
}
