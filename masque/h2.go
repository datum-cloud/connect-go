// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"

	connect "go.datum.net/connect-go/internal/core"
)

// maxH2Packet is the largest inner packet the provider accepts in one
// DATAGRAM capsule over HTTP/2.
const maxH2Packet = 1500

// ipv6HeaderLen is the length of the fixed IPv6 header.
const ipv6HeaderLen = 40

// h2Session is a CONNECT-IP tunnel over HTTP/2 Extended CONNECT (RFC 8441),
// carrying packets in DATAGRAM capsules on the request stream (RFC 9297).
type h2Session struct {
	stream *h2Stream
	stop   func() bool // stops closing the stream when the dial context ends

	wmu  sync.Mutex
	wbuf []byte

	packets chan []byte
	done    chan struct{}
	errOnce sync.Once
	err     error

	assignmentPolicy *AssignmentPolicy

	nmu        sync.Mutex
	assignment []netip.Prefix
	ranges     []ipRange
	routes     []netip.Prefix
	routesSet  bool
	reported   bool // the network was fixed after the route grace period
	haveAddr   chan struct{}
	haveRt     chan struct{}
	lateRoutes chan struct{} // closed when routes arrive after the network was reported
	network    connect.Network
}

func dialH2(ctx context.Context, cfg Config, credential string) (Session, error) {
	dialCtx, cancelDial := context.WithTimeout(ctx, cfg.DialTimeout)
	defer cancelDial()
	nc, err := (&tls.Dialer{NetDialer: &net.Dialer{}, Config: cfg.tlsConfig(http2.NextProtoTLS)}).
		DialContext(dialCtx, "tcp", cfg.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("masque: TLS dial %s: %w", cfg.Endpoint, err)
	}
	tc := nc.(*tls.Conn)
	if p := tc.ConnectionState().NegotiatedProtocol; p != http2.NextProtoTLS {
		_ = tc.Close()
		return nil, fmt.Errorf("masque: provider negotiated ALPN %q, want h2", p)
	}
	// The stream is spoken directly over HTTP/2 frames; see h2Stream for
	// why net/http can't send this request.
	stream, status, err := openH2Stream(dialCtx, tc, "connect-ip", cfg.Authority, templatePath, map[string]string{
		"capsule-protocol": "?1",
		"authorization":    "Bearer " + credential,
		"galactic-vpc":     cfg.VPC,
	}, defaultH2Timing)
	if err != nil {
		return nil, fmt.Errorf("masque: CONNECT-IP over HTTP/2: %w", err)
	}
	if stream == nil {
		return nil, &StatusError{Transport: TransportH2, Code: status}
	}

	s := &h2Session{
		stream:           stream,
		packets:          make(chan []byte, 256),
		done:             make(chan struct{}),
		assignmentPolicy: cfg.AssignmentPolicy,
		haveAddr:         make(chan struct{}),
		haveRt:           make(chan struct{}),
		lateRoutes:       make(chan struct{}),
	}
	// The session lives as long as ctx, as an HTTP request would.
	s.stop = context.AfterFunc(ctx, func() { s.close(ctx.Err()) })
	go s.readLoop(newCapsuleReader(stream))
	if err := s.awaitNetwork(ctx); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// readLoop parses capsules until the stream ends: packets go to the packet
// channel, address assignments and routes to the session's network. A
// malformed or oversized capsule ends the session; capsules of unknown types
// and datagrams on contexts other than 0 are dropped.
func (s *h2Session) readLoop(cr *capsuleReader) {
	defer s.stream.Close()
	for {
		typ, v, err := cr.next()
		if err != nil {
			s.fail(err)
			return
		}
		switch typ {
		case capsuleDatagram:
			id, pkt, err := parseDatagram(v)
			if err != nil {
				s.fail(err)
				return
			}
			if id != 0 || !validInboundIPv6(pkt, s.network.Prefix) {
				continue // unknown contexts, such as MTU probes, and packets outside the session are dropped
			}
			select {
			case s.packets <- pkt:
			case <-s.done:
				return
			default:
				// Keep reading control capsules if the packet consumer falls behind.
			}
		case capsuleAddressAssign:
			prefixes, err := parseAddressAssign(v)
			if err != nil {
				s.fail(fmt.Errorf("%w: %w", errMalformedCapsule, err))
				return
			}
			if err := s.acceptAssignment(prefixes); err != nil {
				s.fail(err)
				return
			}
		case capsuleRouteAdvertisement:
			ranges, err := parseRouteAdvertisement(v)
			if err != nil {
				s.fail(fmt.Errorf("%w: %w", errMalformedCapsule, err))
				return
			}
			if err := s.acceptRoutes(ranges); err != nil {
				s.fail(err)
				return
			}
		}
	}
}

// acceptAssignment records the initial IPv6 assignment. A changed assignment
// requires a new session so the caller can install the new network.
func (s *h2Session) acceptAssignment(prefixes []netip.Prefix) error {
	s.nmu.Lock()
	defer s.nmu.Unlock()
	if s.network.Prefix.IsValid() {
		if !slices.Equal(s.assignment, prefixes) {
			return fmt.Errorf("masque: HTTP/2 address assignment: %w", errNetworkChanged)
		}
		return nil
	}
	for _, p := range prefixes {
		if p.Addr().Is6() && !p.Addr().Is4In6() {
			network, err := networkFromAssignment(p, s.assignmentPolicy)
			if err != nil {
				return err
			}
			s.assignment = prefixes
			s.network = network
			close(s.haveAddr)
			break
		}
	}
	return nil
}

// acceptRoutes compares the full advertisement, including protocol
// restrictions that have no representation in the local route table. The
// first advertisement is the initial one even after the grace period: it is
// then added to the reported network and announced on lateRoutes.
func (s *h2Session) acceptRoutes(ranges []ipRange) error {
	s.nmu.Lock()
	defer s.nmu.Unlock()
	if s.routesSet {
		if !slices.Equal(s.ranges, ranges) {
			return fmt.Errorf("masque: HTTP/2 route advertisement: %w", errNetworkChanged)
		}
		return nil
	}
	routes, err := rangesToPrefixes(ranges)
	if err != nil {
		return err
	}
	s.routesSet = true
	s.ranges = ranges
	s.routes = routes
	close(s.haveRt)
	if s.reported {
		s.network.Routes = routes
		close(s.lateRoutes)
	}
	return nil
}

func (s *h2Session) awaitNetwork(ctx context.Context) error {
	select {
	case <-s.haveAddr:
	case <-s.done:
		return fmt.Errorf("%w: %v", ErrNoAssignment, s.err)
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(assignmentWait):
		return ErrNoAssignment
	}
	select {
	case <-s.haveRt:
	case <-s.done:
		return s.err
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(routeGrace):
	}
	return s.finishNetwork(ctx)
}

// finishNetwork fixes the network the session reports once the routes arrived
// or the grace period ended.
func (s *h2Session) finishNetwork(ctx context.Context) error {
	s.nmu.Lock()
	defer s.nmu.Unlock()
	select {
	case <-s.done:
		return s.err
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	// If the grace period expired, the network starts with no routes and
	// routesSet stays false: the first advertisement that arrives later is
	// still the initial one, and acceptRoutes adds it to the network.
	s.network.Routes = s.routes
	s.reported = true
	return nil
}

func (s *h2Session) fail(err error) {
	s.errOnce.Do(func() {
		if errors.Is(err, io.EOF) {
			err = net.ErrClosed
		}
		s.err = err
		close(s.done)
	})
}

func (s *h2Session) ReadPacket(b []byte) (int, error) {
	select {
	case pkt := <-s.packets:
		select {
		case <-s.done:
			return 0, s.err
		default:
		}
		if len(b) < len(pkt) {
			return 0, io.ErrShortBuffer
		}
		return copy(b, pkt), nil
	case <-s.done:
		return 0, s.err
	}
}

// WritePacket sends b in a DATAGRAM capsule. As connect-ip-go does over
// HTTP/3 (RFC 9484, section 4.3), it decrements an IPv6 packet's hop limit
// in the copy it sends, drops a packet whose hop limit would reach zero, and
// answers an IPv6 packet too large for the provider with an ICMPv6 Packet
// Too Big reporting InnerMTU. b itself is never modified.
func (s *h2Session) WritePacket(b []byte) ([]byte, error) {
	// As over HTTP/3, only send packets from the assigned prefix to a
	// destination in the advertised routes.
	s.nmu.Lock()
	ranges := s.ranges
	s.nmu.Unlock()
	if !sourcedFrom(b, s.network.Prefix) || !allowedOutboundIPv6(b, ranges) {
		return nil, nil
	}
	v6 := len(b) >= ipv6HeaderLen && b[0]>>4 == 6
	if v6 && b[7] <= 1 {
		return nil, nil // the hop limit would reach zero
	}
	if len(b) > maxH2Packet {
		if v6 {
			return packetTooBig(b), nil
		}
		return nil, nil // the provider would discard it
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	select {
	case <-s.done:
		return nil, s.err
	default:
	}
	s.wbuf = appendDatagramCapsule(s.wbuf[:0], b)
	if v6 {
		s.wbuf[len(s.wbuf)-len(b)+7]--
	}
	if _, err := s.stream.Write(s.wbuf); err != nil {
		s.fail(err)
		return nil, err
	}
	return nil, nil
}

// packetTooBig builds an ICMPv6 Packet Too Big (RFC 4443, section 3.2) for
// the IPv6 packet b, from b's destination back to its source, reporting
// InnerMTU and quoting as much of b as fits in InnerMTU bytes. It returns
// nil if the message can't be built; the packet is dropped either way.
func packetTooBig(b []byte) []byte {
	const quote = InnerMTU - ipv6HeaderLen - 8 // the IPv6 and ICMPv6 headers
	src, dst := b[24:40], b[8:24]
	msg := icmp.Message{
		Type: ipv6.ICMPTypePacketTooBig,
		Body: &icmp.PacketTooBig{MTU: InnerMTU, Data: b[:min(len(b), quote)]},
	}
	body, err := msg.Marshal(icmp.IPv6PseudoHeader(src, dst))
	if err != nil {
		return nil
	}
	pkt := make([]byte, ipv6HeaderLen, ipv6HeaderLen+len(body))
	pkt[0] = 6 << 4
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(body)))
	pkt[6] = 58 // ICMPv6
	pkt[7] = 64 // hop limit
	copy(pkt[8:24], src)
	copy(pkt[24:40], dst)
	return append(pkt, body...)
}

func (s *h2Session) Network() connect.Network {
	s.nmu.Lock()
	defer s.nmu.Unlock()
	return s.network
}

func (s *h2Session) networkUpdates() <-chan struct{} { return s.lateRoutes }

func (s *h2Session) Transport() Transport { return TransportH2 }

func (s *h2Session) Close() error {
	if s.stop != nil {
		s.stop()
	}
	return s.close(net.ErrClosed)
}

func (s *h2Session) close(err error) error {
	s.fail(err)
	return s.stream.Close()
}
