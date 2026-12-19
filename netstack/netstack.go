// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Package netstack provides a connect.Device with a network stack inside
// the program, so the client runs without a TUN interface and without root
// or administrator rights. The stack is gVisor's userspace TCP/IP stack.
//
// Only the program's own connections use the tunnel, and only those it
// opens through the [Device]: [Device.DialContext], [Device.ListenTCP],
// [Device.ListenUDP], [Device.Ping] and the [Device.Resolver]. The host's
// sockets, routes and other programs are unaffected. To route the whole
// host through the tunnel, use a TUN interface from the tun package with
// netconfig instead.
//
// Create a Device with [New], pass it to the client's Run, and call
// [Device.Apply] with the network of each Up or Fallback event, as a TUN
// interface gets netconfig.ApplyWithPolicy:
//
//	dev, err := netstack.New(netstack.Options{})
//	...
//	case connect.StateUp, connect.StateFallback:
//		err := dev.Apply(ev.Network)
//
// The provider picks the address, so the device has none until the first
// Apply. Dials made before then wait for it. A Down event needs nothing:
// the device keeps its address while the client reconnects, and the
// client gets the same address back, so open connections carry on once the
// tunnel is up again. An Apply with a different address removes the old
// one, and connections, listeners and sockets bound to the old address
// fail at once rather than hang.
//
// The device carries IPv6 only, as the tunnel does. It sends to the
// routes of the applied network; a destination outside them is
// unreachable.
//
// The device belongs to the application. The client never closes it: when
// the client stops, the device stays open, with its connections and
// address, and can be passed to the next Run. Only [Device.Close] ends it.
// The client stops reading it through [Device.ReadContext].
package netstack

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/netconfig"
)

// DefaultMTU is the MTU a Device has until a network with an MTU is
// applied: the tunnel's inner MTU.
const DefaultMTU = 1280

// The MTUs a Device accepts. IPv6 needs at least 1280 bytes, and 65535 is
// the largest packet without a jumbogram.
const (
	minMTU = 1280
	maxMTU = 65535
)

// nicID is the stack's one interface.
const nicID tcpip.NICID = 1

// queueLen is how many packets the stack queues for the client to read.
// When the client falls behind, the stack drops newer packets, as a full
// TUN queue does.
const queueLen = 1024

// dnsPort is the port of the DNS servers in Options.DNSServers.
const dnsPort = 53

// Options configures a Device. The zero value is usable.
type Options struct {
	// MTU is the device's MTU until a network with an MTU is applied. Zero
	// means DefaultMTU; otherwise it must be 1280 to 65535.
	MTU int
	// DNSServers are the IPv6 addresses of DNS servers in the VPC, which
	// the device's Resolver, and DialContext for a host name, query
	// through the tunnel on port 53. The provider assigns no DNS servers,
	// so they come from the caller. Empty means names can't be resolved,
	// and only addresses can be dialed.
	DNSServers []netip.Addr
	// Policy, when set, limits the address and routes Apply accepts, as
	// netconfig.ApplyWithPolicy does for a TUN interface. Set its bounds
	// from trusted configuration. Nil accepts any IPv6 assignment and
	// routes, the default route included: they steer only the program's
	// own connections through the device.
	Policy *netconfig.RoutePolicy
}

// anyNetwork is the policy Apply uses when Options.Policy is nil.
var anyNetwork = netconfig.RoutePolicy{
	AllowedAddressPrefixes: []netip.Prefix{netip.MustParsePrefix("::/0")},
	AllowedPrefixes:        []netip.Prefix{netip.MustParsePrefix("::/0")},
	AllowDefaultRoute:      true,
}

// Device is a connect.Device backed by a userspace network stack. Its zero
// value is not usable; call [New].
//
// Apply, Network, the dial, listen, ping and resolver methods, and Close
// are the application's. Read, ReadContext, Write and the other methods
// of connect.Device are the client's. Every method is safe for concurrent
// use.
type Device struct {
	ep       *channel.Endpoint
	stack    *stack.Stack
	policy   netconfig.RoutePolicy
	dns      []netip.Addr
	dnsNext  atomic.Uint32 // which DNS server the next query uses
	resolver *net.Resolver

	closed    chan struct{}
	closeOnce sync.Once
	ready     chan struct{} // closed by the first Apply
	readyOnce sync.Once

	mu sync.Mutex
	nw connect.Network // the applied network, or the zero Network
}

var _ connect.Device = (*Device)(nil)

// errClosed is what every method returns once Close was called.
var errClosed = fmt.Errorf("netstack: device closed: %w", os.ErrClosed)

// New returns an open Device with no address. It fails for an MTU outside
// 1280 to 65535 or a DNS server that isn't an unscoped IPv6 address.
func New(opts Options) (*Device, error) {
	mtu := opts.MTU
	if mtu == 0 {
		mtu = DefaultMTU
	}
	if mtu < minMTU || mtu > maxMTU {
		return nil, fmt.Errorf("netstack: MTU %d is outside %d to %d", mtu, minMTU, maxMTU)
	}
	for _, a := range opts.DNSServers {
		if !a.Is6() || a.Is4In6() || a.Zone() != "" || a.IsUnspecified() {
			return nil, fmt.Errorf("netstack: DNS server %s is not an unscoped IPv6 address", a)
		}
	}
	policy := anyNetwork
	if opts.Policy != nil {
		policy = *opts.Policy
	}

	s := stack.New(stack.Options{
		// The zero ipv6.Options send no router solicitations, MLD reports
		// or duplicate address probes: the tunnel has no link to probe.
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol6},
		HandleLocal:        true,
	})
	sack := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		s.Close()
		return nil, fmt.Errorf("netstack: enabling TCP SACK: %s", err)
	}
	ep := channel.New(queueLen, uint32(mtu), "")
	if err := s.CreateNIC(nicID, ep); err != nil {
		ep.Close()
		s.Close()
		return nil, fmt.Errorf("netstack: creating the interface: %s", err)
	}
	d := &Device{
		ep:     ep,
		stack:  s,
		policy: policy,
		dns:    slices.Clone(opts.DNSServers),
		closed: make(chan struct{}),
		ready:  make(chan struct{}),
	}
	d.resolver = &net.Resolver{PreferGo: true, Dial: d.dialDNS}
	return d, nil
}

// Apply gives the device the network the client reported: its address,
// routes and MTU. Call it with the Network of each Up and Fallback event.
// An MTU of 0 leaves the MTU as it is.
//
// Apply checks nw against Options.Policy first and changes nothing when
// it fails. Applying the address the device already has keeps its
// connections; a different address replaces the old one, and aborts the
// connections, listeners and sockets bound to the old address, so they
// fail at once rather than wait out a timeout. The routes replace the
// earlier ones.
func (d *Device) Apply(nw connect.Network) error {
	if err := d.policy.Check(nw); err != nil {
		return fmt.Errorf("netstack: %w", err)
	}
	routes := make([]tcpip.Route, 0, len(nw.Routes))
	for _, r := range nw.Routes {
		r = r.Masked()
		subnet, err := tcpip.NewSubnet(addr(r.Addr()), tcpip.MaskFromBytes(net.CIDRMask(r.Bits(), 128)))
		if err != nil {
			return fmt.Errorf("netstack: route %s: %w", r, err)
		}
		routes = append(routes, tcpip.Route{Destination: subnet, NIC: nicID})
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.isClosed() {
		return errClosed
	}
	if old := d.nw.Address; old != nw.Address {
		pa := tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: addr(nw.Address).WithPrefix()}
		if err := d.stack.AddProtocolAddress(nicID, pa, stack.AddressProperties{}); err != nil {
			return fmt.Errorf("netstack: adding address %s: %s", nw.Address, err)
		}
		if old.IsValid() {
			if err := d.stack.RemoveAddress(nicID, addr(old)); err != nil {
				_ = d.stack.RemoveAddress(nicID, addr(nw.Address))
				return fmt.Errorf("netstack: removing address %s: %s", old, err)
			}
			d.abortBoundTo(addr(old))
		}
	}
	d.stack.SetRouteTable(routes)
	if nw.MTU != 0 {
		d.ep.SetMTU(uint32(nw.MTU))
	}
	nw.Routes = slices.Clone(nw.Routes)
	d.nw = nw
	d.readyOnce.Do(func() { close(d.ready) })
	return nil
}

// abortBoundTo aborts every connection, listener and socket bound to a,
// an address the device no longer has. Without it they would hang until
// they time out, since the client drops packets from an address outside
// its assignment. A TCP connection fails with a reset.
func (d *Device) abortBoundTo(a tcpip.Address) {
	for _, e := range d.stack.RegisteredEndpoints() {
		ep, ok := e.(tcpip.Endpoint)
		if !ok {
			continue
		}
		if info, ok := ep.Info().(*stack.TransportEndpointInfo); ok && info.ID.LocalAddress == a {
			e.Abort()
		}
	}
}

// Network returns the network last applied and true, or false before the
// first Apply.
func (d *Device) Network() (connect.Network, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	nw := d.nw
	nw.Routes = slices.Clone(nw.Routes)
	return nw, nw.Address.IsValid()
}

// wait returns once a network is applied, ctx ends or the device closes,
// with ctx's error or one wrapping os.ErrClosed in the latter cases.
func (d *Device) wait(ctx context.Context) error {
	select {
	case <-d.ready:
		if d.isClosed() {
			return errClosed
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-d.closed:
		return errClosed
	}
}

// DialContext connects to address on the named network through the
// tunnel, as net.Dialer.DialContext does. network is "tcp", "tcp6", "udp"
// or "udp6"; the device has no IPv4. address is "host:port", where host is
// an IPv6 address or a name the device's Resolver looks up. Dial tries each
// address the name has, in order, until one connects.
//
// Before the first Apply, DialContext waits for it, or for ctx to end.
func (d *Device) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp6", "udp", "udp6":
	default:
		return nil, &net.OpError{Op: "dial", Net: network, Err: net.UnknownNetworkError(network)}
	}
	host, service, err := net.SplitHostPort(address)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	port, err := lookupPort(ctx, network, service)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	addrs, err := d.lookup(ctx, host)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	var first error
	for _, a := range addrs {
		c, err := d.dial(ctx, network, netip.AddrPortFrom(a, port))
		if err == nil {
			return c, nil
		}
		if first == nil {
			first = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, first
}

// Dial is DialContext with a background context.
func (d *Device) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

// dial connects to one address: TCP for network "tcp" or "tcp6", UDP
// otherwise.
func (d *Device) dial(ctx context.Context, network string, to netip.AddrPort) (net.Conn, error) {
	if err := d.wait(ctx); err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	fa := fullAddr(to)
	switch network {
	case "tcp", "tcp6":
		return gonet.DialContextTCP(ctx, d.stack, fa, ipv6.ProtocolNumber)
	default:
		return gonet.DialUDP(d.stack, nil, &fa, ipv6.ProtocolNumber)
	}
}

// ListenTCP listens for TCP connections through the tunnel on addr. An
// invalid or unspecified address listens on whatever address the device
// has. Peers in the VPC reach the listener at the device's address.
func (d *Device) ListenTCP(addr netip.AddrPort) (net.Listener, error) {
	if err := checkLocal(addr); err != nil {
		return nil, &net.OpError{Op: "listen", Net: "tcp", Err: err}
	}
	if d.isClosed() {
		return nil, &net.OpError{Op: "listen", Net: "tcp", Err: errClosed}
	}
	return gonet.ListenTCP(d.stack, fullAddr(addr), ipv6.ProtocolNumber)
}

// ListenUDP opens an unconnected UDP socket through the tunnel on addr. An
// invalid or unspecified address listens on whatever address the device
// has, and port 0 picks a free port.
func (d *Device) ListenUDP(addr netip.AddrPort) (net.PacketConn, error) {
	if err := checkLocal(addr); err != nil {
		return nil, &net.OpError{Op: "listen", Net: "udp", Err: err}
	}
	if d.isClosed() {
		return nil, &net.OpError{Op: "listen", Net: "udp", Err: errClosed}
	}
	fa := fullAddr(addr)
	return gonet.DialUDP(d.stack, &fa, nil, ipv6.ProtocolNumber)
}

// checkLocal accepts an invalid address, meaning any, or an unscoped IPv6
// one.
func checkLocal(ap netip.AddrPort) error {
	a := ap.Addr()
	if a.IsValid() && (!a.Is6() || a.Is4In6() || a.Zone() != "") {
		return fmt.Errorf("netstack: %s is not an unscoped IPv6 address", a)
	}
	return nil
}

// Ping sends one ICMPv6 echo request to dst through the tunnel and waits
// for the reply, or for ctx to end. It returns the round-trip time.
//
// Before the first Apply, Ping waits for it, or for ctx to end.
func (d *Device) Ping(ctx context.Context, dst netip.Addr) (time.Duration, error) {
	if !dst.Is6() || dst.Is4In6() || dst.Zone() != "" {
		return 0, fmt.Errorf("netstack: ping %s: not an unscoped IPv6 address", dst)
	}
	if err := d.wait(ctx); err != nil {
		return 0, fmt.Errorf("netstack: ping %s: %w", dst, err)
	}
	var wq waiter.Queue
	ep, terr := d.stack.NewEndpoint(icmp.ProtocolNumber6, ipv6.ProtocolNumber, &wq)
	if terr != nil {
		return 0, fmt.Errorf("netstack: ping %s: %s", dst, terr)
	}
	conn := gonet.NewUDPConn(&wq, ep)
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	// The stack sets the identifier and checksum; the sequence number and
	// data tell this reply from a late one to an earlier ping.
	var token [8]byte
	_, _ = rand.Read(token[:])
	seq := binary.BigEndian.Uint16(token[:2])
	req := make([]byte, icmpEchoLen+len(token))
	req[0] = icmpEchoRequest
	binary.BigEndian.PutUint16(req[6:8], seq)
	copy(req[icmpEchoLen:], token[:])

	start := time.Now()
	if _, err := conn.WriteTo(req, &net.UDPAddr{IP: dst.AsSlice()}); err != nil {
		return 0, fmt.Errorf("netstack: ping %s: %w", dst, err)
	}
	buf := make([]byte, icmpEchoLen+len(token)+64)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				err = ctx.Err()
			}
			return 0, fmt.Errorf("netstack: ping %s: %w", dst, err)
		}
		r := buf[:n]
		if len(r) == len(req) && r[0] == icmpEchoReply &&
			binary.BigEndian.Uint16(r[6:8]) == seq && string(r[icmpEchoLen:]) == string(token[:]) {
			return time.Since(start), nil
		}
	}
}

// ICMPv6 echo messages (RFC 4443 section 4).
const (
	icmpEchoRequest = 128
	icmpEchoReply   = 129
	icmpEchoLen     = 8 // type, code, checksum, identifier, sequence number
)

// Resolver returns a resolver that queries Options.DNSServers through the
// tunnel, in turn. Its lookups wait for the first Apply. Without DNS
// servers, every lookup that reaches DNS fails.
//
// It is Go's own resolver, so it still answers from the host's hosts file
// and applies the host's search domains, but it sends every query through
// the tunnel.
func (d *Device) Resolver() *net.Resolver { return d.resolver }

// dialDNS connects the resolver to the next DNS server, whatever server
// the resolver asked for.
func (d *Device) dialDNS(ctx context.Context, network, _ string) (net.Conn, error) {
	if len(d.dns) == 0 {
		return nil, errors.New("netstack: no DNS servers configured")
	}
	i := int(d.dnsNext.Add(1)-1) % len(d.dns)
	return d.dial(ctx, network, netip.AddrPortFrom(d.dns[i], dnsPort))
}

// lookup returns host's IPv6 addresses: host itself when it is an
// address, or what the resolver finds for the name.
func (d *Device) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		if !a.Is6() || a.Is4In6() || a.Zone() != "" {
			return nil, fmt.Errorf("netstack: %s is not an unscoped IPv6 address", a)
		}
		return []netip.Addr{a}, nil
	}
	if len(d.dns) == 0 {
		return nil, &net.DNSError{Err: "netstack: no DNS servers configured", Name: host}
	}
	return d.resolver.LookupNetIP(ctx, "ip6", host)
}

// lookupPort parses a port number or looks up a service name.
func lookupPort(ctx context.Context, network, service string) (uint16, error) {
	if p, err := strconv.ParseUint(service, 10, 16); err == nil {
		return uint16(p), nil
	}
	p, err := net.DefaultResolver.LookupPort(ctx, network, service)
	if err != nil {
		return 0, err
	}
	return uint16(p), nil
}

func addr(a netip.Addr) tcpip.Address { return tcpip.AddrFrom16(a.As16()) }

// fullAddr converts ap; an invalid or unspecified address becomes the
// stack's empty address, meaning any.
func fullAddr(ap netip.AddrPort) tcpip.FullAddress {
	fa := tcpip.FullAddress{NIC: nicID, Port: ap.Port()}
	if a := ap.Addr(); a.IsValid() && !a.IsUnspecified() {
		fa.Addr = addr(a)
	}
	return fa
}

// Close closes the device and its stack, ending every connection and
// listener made through it. Calls blocked in any method return an error
// wrapping os.ErrClosed, as do later calls, and the client reports that as
// a device failure, which ends its current attempt. A client keeps
// retrying with a closed device, so stop the client too. Close is
// idempotent and always returns nil.
func (d *Device) Close() error {
	d.closeOnce.Do(func() {
		d.mu.Lock()
		close(d.closed)
		d.mu.Unlock()
		d.stack.RemoveNIC(nicID)
		d.stack.Close()
		d.ep.Close() // ends a ReadContext waiting for a packet
		d.stack.Wait()
	})
	return nil
}

func (d *Device) isClosed() bool {
	select {
	case <-d.closed:
		return true
	default:
		return false
	}
}

// Read implements connect.Device for the client: it waits for a packet the
// stack sends and copies it to bufs[0][offset:]. A packet that doesn't fit
// there is dropped; the client's driver always reads with room for the
// largest packet.
func (d *Device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	return d.ReadContext(context.Background(), bufs, sizes, offset)
}

// ReadContext is Read that also returns ctx's error once ctx ends. The
// client's driver reads through it, so stopping the client releases its
// read at once. A packet the stack sent just as ctx ended may be dropped,
// and TCP sends it again.
func (d *Device) ReadContext(ctx context.Context, bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	for {
		if d.isClosed() {
			return 0, errClosed
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		pkt := d.ep.ReadContext(ctx)
		if pkt == nil {
			continue // ctx ended or the device closed; the loop says which
		}
		v := pkt.ToView()
		pkt.DecRef()
		n := v.Size()
		if n > len(bufs[0])-offset {
			v.Release()
			continue
		}
		sizes[0] = copy(bufs[0][offset:], v.AsSlice())
		v.Release()
		return 1, nil
	}
}

// Write implements connect.Device for the client: it hands each packet in
// bufs, from offset on, to the stack. It never blocks. It drops a packet
// that isn't IPv6, and the stack drops one that isn't for the device's
// address.
func (d *Device) Write(bufs [][]byte, offset int) (int, error) {
	if d.isClosed() {
		return 0, errClosed
	}
	for _, b := range bufs {
		p := b[offset:]
		if len(p) == 0 || p[0]>>4 != 6 {
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
		d.ep.InjectInbound(ipv6.ProtocolNumber, pkt)
		pkt.DecRef()
	}
	return len(bufs), nil
}

// BatchSize implements connect.Device: Read returns one packet at a time.
func (d *Device) BatchSize() int { return 1 }

// MTU implements connect.Device: the MTU the device has now.
func (d *Device) MTU() (int, error) { return int(d.ep.MTU()), nil }

// Name implements connect.Device. A Device is not an interface, so it has
// no name, and Name returns an error wrapping errors.ErrUnsupported.
func (d *Device) Name() (string, error) {
	return "", fmt.Errorf("netstack: a userspace device has no interface name: %w", errors.ErrUnsupported)
}

// File implements connect.Device. A Device has no file and returns nil.
func (d *Device) File() *os.File { return nil }

// Events implements connect.Device. A Device sends no events and returns
// nil.
func (d *Device) Events() <-chan wgtun.Event { return nil }
