// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	connect "go.datum.net/connect-go/internal/core"
)

// errPacketTooBig is what a carrier's writeDatagram returns for a packet the
// path can't carry.
var errPacketTooBig = errors.New("masque: packet too big for the path")

// carrier is what differs between HTTP versions in a session: how an IP
// packet is written to the provider, and how the session is closed. Reading
// the session's capsules is the same on both, and packets arrive through
// [tunnel.inbound].
type carrier interface {
	// writeDatagram sends one IPv6 packet, its hop limit already
	// decremented, on context ID 0. It returns [errPacketTooBig] when the
	// path can't carry it. Calls don't overlap.
	writeDatagram(pkt []byte) error
	// close ends the session's stream and connection.
	close() error
}

// rejectedIPv6 is the prefix an ADDRESS_ASSIGN uses to refuse a request for
// an IPv6 address (RFC 9484 section 4.7.1).
var rejectedIPv6 = netip.PrefixFrom(netip.IPv6Unspecified(), 128)

// netState is one immutable snapshot of a session's network: what the
// caller sees, and the advertised ranges the packet rules check, with the
// protocol each range allows.
type netState struct {
	network connect.Network
	ranges  []ipRange
}

// tunnel is one CONNECT-IP session, over either HTTP version: it keeps the
// network the provider assigned, follows the provider's updates to it,
// applies the contract's packet rules to what the device sends and the
// provider delivers, and ends with the reason the provider gave or the
// error that broke it. It is a [Session].
//
// The network is one immutable snapshot, replaced whole, so a packet is
// checked against a prefix and routes that belong together.
type tunnel struct {
	http   HTTP
	car    carrier
	policy *AssignmentPolicy
	ctx    context.Context
	cancel context.CancelCauseFunc

	state   atomic.Pointer[netState] // nil until the provider assigns an address
	updates chan struct{}            // a signal that the network changed after the session was reported
	packets chan []byte

	// mu guards the fields below, and the publication of state.
	mu         sync.Mutex
	assigned   bool
	ranges     []ipRange
	routes     []netip.Prefix // the IPv6 prefixes that cover ranges
	routesSeen bool
	reported   bool // the network was reported; later changes are updates
	haveAddr   chan struct{}
	haveRoutes chan struct{}

	wmu sync.Mutex // serializes writes to the carrier

	done     chan struct{} // closed once the session has ended; err is set first
	closed   chan struct{} // closed once the carrier is closed; closeErr is set first
	errOnce  sync.Once
	err      error
	closeErr error

	// capsulesDone is closed once the stream's capsule reader returns. Over
	// HTTP/3 the datagram reader fails only after the stream's read has, and
	// the SESSION_END that came with the stream's end is why the session
	// ended: the datagram reader waits for the capsule reader to report it.
	capsulesDone chan struct{}

	dmu       sync.Mutex
	dropFn    func()
	dropCount int // drops before dropFn was set
}

// newTunnel returns the tunnel for a session on car. Nothing reads the
// session yet: the caller starts reading its capsules, and datagrams if
// they don't come as capsules, and then calls [tunnel.awaitNetwork]. The
// session ends when ctx does.
func newTunnel(ctx context.Context, h HTTP, car carrier, policy *AssignmentPolicy) *tunnel {
	ctx, cancel := context.WithCancelCause(ctx)
	t := &tunnel{
		http:         h,
		car:          car,
		policy:       policy,
		ctx:          ctx,
		cancel:       cancel,
		updates:      make(chan struct{}, 1),
		packets:      make(chan []byte, 256),
		haveAddr:     make(chan struct{}),
		haveRoutes:   make(chan struct{}),
		done:         make(chan struct{}),
		closed:       make(chan struct{}),
		capsulesDone: make(chan struct{}),
	}
	context.AfterFunc(ctx, func() { t.fail(context.Cause(ctx)) })
	return t
}

var (
	_ Session        = (*tunnel)(nil)
	_ networkUpdater = (*tunnel)(nil)
	_ dropReporter   = (*tunnel)(nil)
)

// readCapsules parses capsules until the session ends, and ends it on a
// malformed one. Packets go to [tunnel.inbound], address assignments and
// routes to the network, and SESSION_END ends the session with its reason.
// Capsules of unknown types are ignored.
func (t *tunnel) readCapsules(cr *capsuleReader) {
	defer close(t.capsulesDone)
	for {
		typ, v, err := cr.next()
		if err != nil {
			t.fail(err)
			return
		}
		switch typ {
		case capsuleDatagram:
			id, pkt, err := parseDatagram(v)
			if err != nil {
				t.fail(err)
				return
			}
			t.inbound(id, pkt)
		case capsuleAddressAssign:
			prefixes, err := parseAddressAssign(v)
			if err != nil {
				t.fail(fmt.Errorf("%w: %w", errMalformedCapsule, err))
				return
			}
			if err := t.assign(prefixes); err != nil {
				t.fail(err)
				return
			}
		case capsuleRouteAdvertisement:
			ranges, err := parseRouteAdvertisement(v)
			if err != nil {
				t.fail(fmt.Errorf("%w: %w", errMalformedCapsule, err))
				return
			}
			if err := t.advertise(ranges); err != nil {
				t.fail(err)
				return
			}
		case capsuleSessionEnd:
			t.fail(&connect.SessionEndedError{Reason: parseSessionEnd(v)})
			return
		}
	}
}

// inbound handles one datagram's payload from the provider on context id.
// Datagrams on other contexts than 0, such as the provider's MTU probes, are
// not packets and are ignored. A packet to an address outside the assigned
// prefix is dropped and counted. The rest wait for ReadPacket; when the
// reader falls behind they are dropped uncounted, so control capsules keep
// flowing.
func (t *tunnel) inbound(id uint64, pkt []byte) {
	if id != 0 {
		return
	}
	n := t.state.Load()
	if n == nil || !validInboundIPv6(pkt, n.network.Prefix) {
		t.countDrop()
		return
	}
	select {
	case t.packets <- pkt:
	case <-t.done:
	default:
	}
}

// assign applies an ADDRESS_ASSIGN: the network's prefix is the first IPv6
// one. Before the first assignment, a capsule without one is ignored, and
// the session waits for another within assignmentWait. After it, one ends
// the session, which the client then reconnects.
func (t *tunnel) assign(prefixes []netip.Prefix) error {
	var prefix netip.Prefix
	for _, p := range prefixes {
		if p.Addr().Is6() && !p.Addr().Is4In6() && p != rejectedIPv6 {
			prefix = p
			break
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !prefix.IsValid() {
		if t.assigned {
			return fmt.Errorf("%w: the provider's update assigned no IPv6 prefix", ErrNoAssignment)
		}
		return nil
	}
	n, err := networkFromAssignment(prefix, t.policy)
	if err != nil {
		return err
	}
	n.Routes = t.routes
	t.publishLocked(n, t.ranges)
	if !t.assigned {
		t.assigned = true
		close(t.haveAddr)
	}
	return nil
}

// advertise applies a ROUTE_ADVERTISEMENT: the routes are the IPv6 ranges it
// lists, as the smallest set of prefixes that covers them. The protocol of
// each range is dropped: the provider enforces it.
func (t *tunnel) advertise(ranges []ipRange) error {
	routes, err := rangesToPrefixes(ranges)
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ranges, t.routes = ranges, routes
	if !t.routesSeen {
		t.routesSeen = true
		close(t.haveRoutes)
	}
	if cur := t.state.Load(); cur != nil {
		n := cur.network
		n.Routes = routes
		t.publishLocked(n, ranges)
	}
	return nil
}

// publishLocked makes n and ranges the session's network, so the packet
// rules apply to them at once. When the caller-visible network changed and
// the session was already reported, it tells the driver, once however many
// changes are pending: a change that only moves a range's protocol, or that
// repeats the current network, tells it nothing.
func (t *tunnel) publishLocked(n connect.Network, ranges []ipRange) {
	cur := t.state.Load()
	if cur != nil && sameNetwork(cur.network, n) && slices.Equal(cur.ranges, ranges) {
		return
	}
	t.state.Store(&netState{network: n, ranges: ranges})
	if cur != nil && sameNetwork(cur.network, n) {
		return
	}
	if t.reported {
		select {
		case t.updates <- struct{}{}:
		default: // one is already pending; it reads the latest network
		}
	}
}

// sameNetwork reports whether a and b are the same network.
func sameNetwork(a, b connect.Network) bool {
	return a.Prefix == b.Prefix && a.Address == b.Address && a.MTU == b.MTU && slices.Equal(a.Routes, b.Routes)
}

// Waits that bound a new session's network. They are variables so tests can
// shorten them.
var (
	// assignmentWait bounds how long a session waits for ADDRESS_ASSIGN.
	assignmentWait = 10 * time.Second
	// routeGrace bounds how much longer it waits for ROUTE_ADVERTISEMENT
	// after that. A network without routes is valid.
	routeGrace = 2 * time.Second
)

// awaitNetwork waits for the provider to assign an address and, briefly, to
// advertise routes. Once it returns nil the session is reported: later
// changes to the network are updates. A session that ends first returns the
// reason it ended with: a [*connect.SessionEndedError], or the error that
// broke it, wrapping [ErrNoAssignment] when it ended before an assignment.
func (t *tunnel) awaitNetwork(ctx context.Context) error {
	timer := time.NewTimer(assignmentWait)
	defer timer.Stop()
	select {
	case <-t.haveAddr:
	case <-t.done:
		return t.endedBeforeNetwork()
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-timer.C:
		return ErrNoAssignment
	}
	timer.Reset(routeGrace)
	select {
	case <-t.haveRoutes:
	case <-t.done:
		return t.endedBeforeNetwork()
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-timer.C:
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	select {
	case <-t.done:
		return t.err
	default:
	}
	t.reported = true
	return nil
}

func (t *tunnel) endedBeforeNetwork() error {
	if _, ok := errors.AsType[*connect.SessionEndedError](t.err); ok {
		return t.err
	}
	select {
	case <-t.haveAddr:
		return t.err
	default:
		return fmt.Errorf("%w: %w", ErrNoAssignment, t.err)
	}
}

// ReadPacket implements [Session].
func (t *tunnel) ReadPacket(b []byte) (int, error) {
	if len(b) < ipv6HeaderLen {
		return 0, io.ErrShortBuffer
	}
	select {
	case pkt := <-t.packets:
		select {
		case <-t.done:
			return 0, t.err
		default:
		}
		if len(b) < len(pkt) {
			return 0, io.ErrShortBuffer
		}
		return copy(b, pkt), nil
	case <-t.done:
		return 0, t.err
	}
}

// WritePacket implements [Session]. It sends b only when it is an IPv6
// packet from the assigned prefix to a destination in the routes, and drops
// it, reporting sent false, when it isn't. As RFC 9484 section 4.3 requires,
// it decrements the packet's hop limit in the copy it sends, never in b, and
// drops a packet whose hop limit would reach zero. A packet too large for
// the path isn't sent either, and comes back as the ICMPv6 Packet Too Big
// to deliver to the sender, reporting InnerMTU.
func (t *tunnel) WritePacket(b []byte) (sent bool, icmp []byte, err error) {
	select {
	case <-t.done:
		return false, nil, t.err
	default:
	}
	n := t.state.Load()
	if n == nil || !sourcedFrom(b, n.network.Prefix) || !allowedOutboundIPv6(b, n.ranges) {
		return false, nil, nil
	}
	if b[7] <= 1 {
		return false, nil, nil // the hop limit would reach zero
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	buf := make([]byte, len(b))
	copy(buf, b)
	buf[7]--
	switch err := t.car.writeDatagram(buf); {
	case err == nil:
		return true, nil, nil
	case errors.Is(err, errPacketTooBig):
		return false, packetTooBig(b), nil
	default:
		t.fail(err)
		return false, nil, err
	}
}

// Network implements [Session].
func (t *tunnel) Network() connect.Network {
	n := t.state.Load()
	if n == nil {
		return connect.Network{}
	}
	out := n.network
	out.Routes = slices.Clone(out.Routes)
	return out
}

// HTTP implements [Session].
func (t *tunnel) HTTP() HTTP { return t.http }

// networkUpdates implements networkUpdater.
func (t *tunnel) networkUpdates() <-chan struct{} { return t.updates }

// setDropCounter implements dropReporter.
func (t *tunnel) setDropCounter(f func()) {
	t.dmu.Lock()
	t.dropFn = f
	n := t.dropCount
	t.dropCount = 0
	t.dmu.Unlock()
	for range n {
		f()
	}
}

// countDrop counts one received packet the session dropped.
func (t *tunnel) countDrop() {
	t.dmu.Lock()
	f := t.dropFn
	if f == nil {
		t.dropCount++
	}
	t.dmu.Unlock()
	if f != nil {
		f()
	}
}

// fail ends the session with err, if it hasn't ended, and closes the
// carrier. The first error is the session's: a later one, such as the
// stream's end after a SESSION_END, changes nothing.
func (t *tunnel) fail(err error) {
	t.errOnce.Do(func() {
		if errors.Is(err, io.EOF) {
			err = net.ErrClosed
		}
		t.err = err
		t.cancel(err)
		close(t.done)
		t.closeErr = t.car.close()
		close(t.closed)
	})
}

// Close implements [Session].
func (t *tunnel) Close() error {
	t.fail(net.ErrClosed)
	<-t.closed
	return t.closeErr
}
