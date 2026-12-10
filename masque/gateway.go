// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// The provider balances clients across its replicas by the client's IP
// address, so that a client's HTTP/3 and HTTP/2 sessions reach the same
// replica. A session that reaches another replica than the session before
// it is refused until the first replica releases the client. On a
// dual-stack host, Go's own dialers pick different families for the two
// versions: quic.DialAddr resolves to the first IPv4 address, while a
// net.Dialer on "tcp" prefers what the resolver lists first, usually IPv6.
// The provider then sees two client addresses.
//
// So the client picks the gateway address itself, the same way for both
// versions:
//
//   - It resolves the endpoint's host once per connection attempt cycle (the
//     HTTP/3 attempt and the HTTP/2 fallback after it, or one move back to
//     HTTP/3) and keeps the resolver's order, which sorts by RFC 6724 and so
//     puts IPv6 first only on a host that can reach IPv6. The family of the
//     first address is the one a plain dual-stack TCP dial would use.
//   - The address that last completed a QUIC or TLS handshake goes first,
//     on reconnects and on fallback between versions, for as long as the
//     resolver still returns it. A refusal such as a 503 comes after the
//     handshake, so it keeps the address; only a failed handshake lets
//     another address win.
//   - The other addresses follow, alternating families, starting with the
//     first address's family (RFC 8305). Each attempt has
//     gatewayAttemptDelay to itself before the next one starts alongside it,
//     or the next starts at once when it fails, so a black-holed address
//     costs that delay rather than the whole dial timeout. The delay is per
//     address, not per family. At most gatewayMaxAttempts run at once;
//     while that many hang and addresses remain untried, the oldest is
//     cancelled after gatewayAttemptLimit to make room for the next. With
//     the defaults and every attempt hanging, the first three addresses
//     start at 0, 1 and 2 s, the next three at 5, 6 and 7 s, and the three
//     after them at 10, 11 and 12 s, so the default 15 s dial timeout
//     reaches the ninth address. The attempts started once no address is
//     left untried run until the dial timeout. The first handshake to
//     finish wins and the rest are cancelled, or closed if they connected,
//     before any request is sent on them.
//
// An endpoint that is an IP address is dialed as it is.

// gatewayAttemptDelay is how long an attempt to one gateway address runs on
// its own before the next address is tried alongside it. It covers the whole
// handshake, not only the TCP connect, so it is longer than net.Dialer's
// 300 ms: a slow but working path should not lose to the other family,
// which would move the client to another replica. A variable so tests can
// shorten it.
var gatewayAttemptDelay = time.Second

// gatewayMaxAttempts is how many attempts may run at once, so that a long
// address list does not open many connections together. A further address
// waits for one of them to fail or to reach gatewayAttemptLimit.
const gatewayMaxAttempts = 3

// gatewayAttemptLimit is how long an attempt may run while it holds one of
// the gatewayMaxAttempts slots that an untried address is waiting for. It
// matches QUIC's default handshake idle timeout, so an HTTP/3 attempt that
// would succeed has usually done so by then, and an HTTP/2 attempt to a
// black-holed address, which would otherwise hang until the dial timeout,
// gives way. An attempt is never cut off for this once no address is left
// untried. A variable so tests can shorten it.
var gatewayAttemptLimit = 5 * time.Second

// gatewayStaleUse is how long a driver keeps using its last resolution of
// the gateway when a new lookup fails.
const gatewayStaleUse = 10 * time.Minute

// gatewayReuse bounds how long one resolution serves the attempts of one
// cycle.
const gatewayReuse = time.Minute

// lookupFunc resolves a host name to its addresses, in the resolver's order.
type lookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

func defaultLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// gatewayBook is what a driver remembers about the gateway's addresses
// across its sessions: the last resolution and the address that last
// completed a handshake. Its methods are safe on a nil book, which
// remembers nothing; Dial on its own uses none.
type gatewayBook struct {
	mu         sync.Mutex
	host       string
	addrs      []netip.Addr // the last resolution, normalized, in the resolver's order
	resolvedAt time.Time
	fresh      bool // addrs serve the current attempt cycle, which took them at cycleAt
	cycleAt    time.Time
	last       netip.Addr // the address that last completed a handshake
	// epoch counts forget calls. A lookup or a handshake that began before
	// the latest one belongs to the old network, and the book drops what
	// it learned.
	epoch uint64
}

// newCycle starts a connection attempt cycle: its first dial resolves the
// host again.
func (b *gatewayBook) newCycle() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.fresh = false
	b.mu.Unlock()
}

// forget drops everything the book learned, as when the host's network
// changed.
func (b *gatewayBook) forget() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.addrs, b.resolvedAt, b.fresh, b.last = nil, time.Time{}, false, netip.Addr{}
	b.epoch++
	b.mu.Unlock()
}

// connected records that a handshake with a completed, for a dial whose
// addresses resolve returned with epoch.
func (b *gatewayBook) connected(a netip.Addr, epoch uint64) {
	if b == nil {
		return
	}
	b.mu.Lock()
	if b.epoch == epoch {
		b.last = a
	}
	b.mu.Unlock()
}

// currentEpoch is the epoch to dial an IP address endpoint with.
func (b *gatewayBook) currentEpoch() uint64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.epoch
}

// remembered is the address that last completed a handshake, if any.
func (b *gatewayBook) remembered() netip.Addr {
	if b == nil {
		return netip.Addr{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.last
}

// resolve returns host's addresses and the address to try first, from this
// cycle's resolution if there is one and a new lookup otherwise, and the
// epoch to pass to connected.
func (b *gatewayBook) resolve(ctx context.Context, host string, lookup lookupFunc) ([]netip.Addr, netip.Addr, uint64, error) {
	if b == nil {
		addrs, err := lookupGateway(ctx, host, lookup)
		return addrs, netip.Addr{}, 0, err
	}
	b.mu.Lock()
	if b.host != host {
		b.host, b.addrs, b.resolvedAt, b.fresh, b.last = host, nil, time.Time{}, false, netip.Addr{}
	}
	epoch := b.epoch
	if b.fresh && time.Since(b.cycleAt) < gatewayReuse {
		addrs, last := b.addrs, b.last
		b.mu.Unlock()
		return addrs, last, epoch, nil
	}
	b.mu.Unlock()

	addrs, err := lookupGateway(ctx, host, lookup)

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.epoch != epoch {
		// The network changed during the lookup, which may have used the
		// old one. This dial uses the answer; the book keeps none of it.
		return addrs, netip.Addr{}, epoch, err
	}
	if err != nil {
		if len(b.addrs) > 0 && time.Since(b.resolvedAt) < gatewayStaleUse && ctx.Err() == nil {
			// The resolver is down; the gateway probably hasn't moved. The
			// rest of this cycle doesn't ask the resolver again.
			b.fresh, b.cycleAt = true, time.Now()
			return b.addrs, b.last, epoch, nil
		}
		return nil, netip.Addr{}, epoch, err
	}
	now := time.Now()
	b.addrs, b.resolvedAt, b.fresh, b.cycleAt = addrs, now, true, now
	if b.last.IsValid() && !slices.Contains(addrs, b.last) {
		// The gateway no longer has this address.
		b.last = netip.Addr{}
	}
	return addrs, b.last, epoch, nil
}

// lookupGateway resolves host and normalizes the result: IPv4-mapped
// addresses as IPv4, without duplicates, in the resolver's order.
func lookupGateway(ctx context.Context, host string, lookup lookupFunc) ([]netip.Addr, error) {
	if lookup == nil {
		lookup = defaultLookup
	}
	found, err := lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	addrs := make([]netip.Addr, 0, len(found))
	for _, a := range found {
		if a = a.Unmap(); a.IsValid() && !slices.Contains(addrs, a) {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("lookup %s: no addresses", host)
	}
	return addrs, nil
}

// orderGateway returns the order to try addrs in: first, if it is one of
// them, or else the first address; then the rest, alternating families,
// starting with first's family.
func orderGateway(addrs []netip.Addr, first netip.Addr, port uint16) []netip.AddrPort {
	if !first.IsValid() || !slices.Contains(addrs, first) {
		first = addrs[0]
	}
	primary := []netip.Addr{first}
	var other []netip.Addr
	for _, a := range addrs {
		switch {
		case a == first:
		case a.Is4() == first.Is4():
			primary = append(primary, a)
		default:
			other = append(other, a)
		}
	}
	out := make([]netip.AddrPort, 0, len(addrs))
	for i := 0; i < len(primary) || i < len(other); i++ {
		if i < len(primary) {
			out = append(out, netip.AddrPortFrom(primary[i], port))
		}
		if i < len(other) {
			out = append(out, netip.AddrPortFrom(other[i], port))
		}
	}
	return out
}

// gatewayAddrs returns the addresses to dial for c.Endpoint, in the order to
// try them, and the book's epoch to record the winner with. An IP address
// is the only one.
func (c Config) gatewayAddrs(ctx context.Context) ([]netip.AddrPort, uint64, error) {
	host, portText, err := net.SplitHostPort(c.Endpoint)
	if err != nil {
		return nil, 0, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, 0, fmt.Errorf("port %q: %w", portText, err)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.AddrPort{netip.AddrPortFrom(a.Unmap(), uint16(port))}, c.gateway.currentEpoch(), nil
	}
	addrs, first, epoch, err := c.gateway.resolve(ctx, host, c.lookup)
	if err != nil {
		return nil, 0, err
	}
	return orderGateway(addrs, first, uint16(port)), epoch, nil
}

// dialGatewayQUIC opens a QUIC connection to the gateway on a UDP socket of
// the chosen address's family. ServerName, not the address, is what TLS
// sends and verifies.
func dialGatewayQUIC(ctx context.Context, cfg Config, tlsConf *tls.Config, qconf *quic.Config) (*quic.Conn, error) {
	addrs, epoch, err := cfg.gatewayAddrs(ctx)
	if err != nil {
		return nil, err
	}
	qconn, a, err := raceGateway(ctx, addrs, func(ctx context.Context, a netip.AddrPort) (*quic.Conn, error) {
		network := "udp4"
		if a.Addr().Is6() {
			network = "udp6"
		}
		pc, err := net.ListenUDP(network, nil)
		if err != nil {
			return nil, err
		}
		qconn, err := quic.Dial(ctx, pc, net.UDPAddrFromAddrPort(a), tlsConf.Clone(), qconf.Clone())
		if err != nil {
			_ = pc.Close()
			return nil, err
		}
		// quic.Dial leaves the socket to its caller; it closes once the
		// connection has sent its last packet.
		context.AfterFunc(qconn.Context(), func() { _ = pc.Close() })
		return qconn, nil
	}, func(qconn *quic.Conn) { _ = qconn.CloseWithError(0, "") })
	if err != nil {
		return nil, err
	}
	cfg.gateway.connected(a.Addr(), epoch)
	return qconn, nil
}

// dialGatewayTLS opens a TLS connection over TCP to the gateway. ServerName,
// not the address, is what TLS sends and verifies.
func dialGatewayTLS(ctx context.Context, cfg Config, tlsConf *tls.Config) (*tls.Conn, error) {
	addrs, epoch, err := cfg.gatewayAddrs(ctx)
	if err != nil {
		return nil, err
	}
	tc, a, err := raceGateway(ctx, addrs, func(ctx context.Context, a netip.AddrPort) (*tls.Conn, error) {
		nc, err := (&net.Dialer{}).DialContext(ctx, "tcp", a.String())
		if err != nil {
			return nil, err
		}
		tc := tls.Client(nc, tlsConf.Clone())
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = nc.Close()
			return nil, err
		}
		return tc, nil
	}, func(tc *tls.Conn) { _ = tc.Close() })
	if err != nil {
		return nil, err
	}
	cfg.gateway.connected(a.Addr(), epoch)
	return tc, nil
}

// raceGateway dials addrs in order and returns the first connection
// established and the address it reached. Each attempt has
// gatewayAttemptDelay to itself before the next address starts alongside
// it, and the next starts at once when an attempt fails. At most
// gatewayMaxAttempts run at once; while that many run and addresses remain
// untried, the oldest is cancelled once it has run for gatewayAttemptLimit,
// so that the next address can start. The attempts started last, when no
// address is left untried, run until ctx ends. Before it returns,
// raceGateway cancels every other attempt, waits for each to end, and closes
// any connection one of them established. With one address, its error is
// the dial's own.
func raceGateway[C any](ctx context.Context, addrs []netip.AddrPort, dial func(context.Context, netip.AddrPort) (C, error), discard func(C)) (C, netip.AddrPort, error) {
	var zero C
	if len(addrs) == 1 {
		c, err := dial(ctx, addrs[0])
		return c, addrs[0], err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	type attempt struct {
		addr    netip.AddrPort
		started time.Time
		cancel  context.CancelFunc
	}
	type result struct {
		att  *attempt
		conn C
		err  error
	}
	delay, limit := gatewayAttemptDelay, gatewayAttemptLimit
	results := make(chan result, len(addrs))
	var (
		wg        sync.WaitGroup
		next      int
		lastStart time.Time
		// running holds the attempts not yet failed or given up, oldest
		// first. Given-up attempts still send their result.
		running []*attempt
	)
	start := func(now time.Time) {
		actx, acancel := context.WithCancel(ctx)
		att := &attempt{addrs[next], now, acancel}
		next++
		lastStart = now
		running = append(running, att)
		wg.Go(func() {
			c, err := dial(actx, att.addr)
			results <- result{att, c, err}
		})
	}
	// finish cancels what still runs, waits for every attempt to end, and
	// closes the connections the losers established.
	finish := func() {
		cancel()
		wg.Wait()
		close(results)
		for r := range results {
			if r.err == nil {
				discard(r.conn)
			}
		}
	}

	timer := time.NewTimer(delay)
	defer timer.Stop()
	start(time.Now())
	var errs []error
	for {
		// Wake for the next start: the stagger with a free slot, or the
		// oldest attempt's limit with none. With no address left untried,
		// nothing is given up and only a result or ctx ends the wait.
		var wake <-chan time.Time
		if next < len(addrs) {
			at := lastStart.Add(delay)
			if len(running) >= gatewayMaxAttempts {
				at = running[0].started.Add(limit)
			}
			timer.Reset(time.Until(at))
			wake = timer.C
		}
		select {
		case <-ctx.Done():
			finish()
			return zero, netip.AddrPort{}, errors.Join(append(errs, context.Cause(ctx))...)
		case now := <-wake:
			if len(running) >= gatewayMaxAttempts {
				if now.Before(running[0].started.Add(limit)) {
					continue
				}
				old := running[0]
				running = running[1:]
				old.cancel()
				errs = append(errs, fmt.Errorf("%s: no handshake within %v", old.addr, limit))
			} else if now.Before(lastStart.Add(delay)) {
				continue
			}
			start(now)
		case r := <-results:
			r.att.cancel()
			i := slices.Index(running, r.att)
			if i < 0 {
				// An attempt given up already, which may have
				// connected before it saw the cancel.
				if r.err == nil {
					discard(r.conn)
				}
				continue
			}
			running = slices.Delete(running, i, i+1)
			if r.err == nil {
				finish()
				return r.conn, r.att.addr, nil
			}
			errs = append(errs, fmt.Errorf("%s: %w", r.att.addr, r.err))
			if next < len(addrs) {
				start(time.Now())
			} else if len(running) == 0 {
				finish()
				return zero, netip.AddrPort{}, errors.Join(errs...)
			}
		}
	}
}
