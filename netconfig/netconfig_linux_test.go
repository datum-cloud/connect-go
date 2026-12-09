// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netconfig_test

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/netconfig"
	"go.datum.net/connect-go/tun"
)

var (
	policy = netconfig.RoutePolicy{
		AllowedAddressPrefixes: []netip.Prefix{netip.MustParsePrefix("fd00:0:1::/48")},
		AllowedPrefixes: []netip.Prefix{
			netip.MustParsePrefix("fd00:0:1::/48"),
			netip.MustParsePrefix("fd20::/32"),
		},
	}
	first = connect.Network{
		Prefix:  netip.MustParsePrefix("fd00:0:1::1:0:0/96"),
		Address: netip.MustParseAddr("fd00:0:1::1:0:1"),
		Routes: []netip.Prefix{
			netip.MustParsePrefix("fd00:0:1::/48"),
			netip.MustParsePrefix("fd20:0:99::/64"),
		},
		MTU: 1280,
	}
	// second is the network after a reconnect: a new address, one route
	// kept, one gone and one new.
	second = connect.Network{
		Prefix:  netip.MustParsePrefix("fd00:0:1::2:0:0/96"),
		Address: netip.MustParseAddr("fd00:0:1::2:0:7"),
		Routes: []netip.Prefix{
			netip.MustParsePrefix("fd00:0:1::/48"),
			netip.MustParsePrefix("fd20:0:42::/64"),
		},
		MTU: 1300,
	}
)

// TestApplyRefuses checks the errors Apply returns before it changes
// anything. It needs no privileges.
func TestApplyRefuses(t *testing.T) {
	v4 := first
	v4.Address = netip.MustParseAddr("192.0.2.1")
	v4Route := first
	v4Route.Routes = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for name, nw := range map[string]connect.Network{
		"no address":   {Routes: first.Routes},
		"IPv4 address": v4,
		"IPv4 route":   v4Route,
	} {
		if err := netconfig.Apply("lo", nw); err == nil {
			t.Errorf("%s: Apply succeeded", name)
		}
	}
	if err := netconfig.Apply("lo", first); err == nil {
		t.Error("Apply succeeded with routes and no route policy")
	}
	if err := netconfig.ApplyWithPolicy("no-such-tun", first, policy); err == nil {
		t.Error("Apply to a missing interface succeeded")
	}
}

// TestApplyLinux applies a network to a real TUN interface, then a second
// one as after a reconnect, and checks the kernel's view of the interface
// each time, including that packets flow through the device.
func TestApplyLinux(t *testing.T) {
	requirePrivileged(t)
	dev, err := tun.Create("cnnet%d", 1500)
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			dev.Close()
		}
	}()
	name, err := dev.Name()
	if err != nil {
		t.Fatalf("Name: %v", err)
	}

	if err := netconfig.ApplyWithPolicy(name, first, policy); err != nil {
		t.Fatalf("Apply first: %v", err)
	}
	checkApplied(t, name, first)
	ping(t, dev, first)

	// Config that Apply didn't make and must leave alone: a link-local
	// address and a route with another protocol.
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	ll := &netlink.Addr{IPNet: mustIPNet("fe80::1234/64"), Flags: unix.IFA_F_NODAD}
	if err := netlink.AddrAdd(link, ll); err != nil {
		t.Fatalf("add link-local address: %v", err)
	}
	static := &netlink.Route{LinkIndex: link.Attrs().Index, Dst: mustIPNet("fd20:0:77::/64"), Protocol: unix.RTPROT_STATIC}
	if err := netlink.RouteAdd(static); err != nil {
		t.Fatalf("add static route: %v", err)
	}

	// An explicit allowlist does not authorize replacing an existing route.
	conflict := second
	conflict.Routes = append(slices.Clone(second.Routes), netip.MustParsePrefix(static.Dst.String()))
	if err := netconfig.ApplyWithPolicy(name, conflict, policy); err == nil {
		t.Fatal("Apply succeeded with an existing static route")
	}
	checkApplied(t, name, first)

	// Approving VPC routes does not approve a provider-chosen local address.
	outsidePolicy := second
	outsidePolicy.Address = netip.MustParseAddr("2001:db8:2::1")
	if err := netconfig.ApplyWithPolicy(name, outsidePolicy, policy); err == nil {
		t.Fatal("Apply succeeded with an unapproved client address")
	}
	checkApplied(t, name, first)

	checkForeignConfig := func() {
		t.Helper()
		addrs, err := netlink.AddrList(link, netlink.FAMILY_V6)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(addrs, func(a netlink.Addr) bool { return a.IPNet.String() == ll.IPNet.String() }) {
			t.Errorf("missing link-local address %s: %v", ll.IPNet, addrs)
		}
		routes, err := netlink.RouteListFiltered(netlink.FAMILY_V6, static, netlink.RT_FILTER_OIF|netlink.RT_FILTER_DST)
		if err != nil {
			t.Fatal(err)
		}
		if len(routes) != 1 {
			t.Errorf("missing static route to %s: %v", static.Dst, routes)
		}
	}

	// Twice, as Apply must be idempotent.
	for i := range 2 {
		if err := netconfig.ApplyWithPolicy(name, second, policy); err != nil {
			t.Fatalf("Apply second (%d): %v", i+1, err)
		}
		checkApplied(t, name, second)
		checkForeignConfig()
	}
	ping(t, dev, second)

	for range 2 {
		if err := netconfig.Clear(name, second); err != nil {
			t.Fatalf("Clear: %v", err)
		}
	}
	checkApplied(t, name, connect.Network{MTU: second.MTU})
	checkForeignConfig()

	trusted := first
	trusted.Routes = nil
	if err := netconfig.Apply(name, trusted); err != nil {
		t.Fatalf("Apply a locally trusted address: %v", err)
	}
	checkApplied(t, name, trusted)

	closed = true
	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := netlink.LinkByName(name); err != nil {
			var notFound netlink.LinkNotFoundError
			if !errors.As(err, &notFound) {
				t.Fatalf("look up %s after Close: %v", name, err)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("interface %s still exists after Close", name)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// checkApplied checks that the interface name has exactly nw's config: its
// MTU, up, nw.Address as its only global address, and a route to every one
// of nw.Routes, and no other, sourced from that address.
func checkApplied(t *testing.T, name string, nw connect.Network) {
	t.Helper()
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if got := link.Attrs().MTU; got != nw.MTU {
		t.Errorf("MTU = %d, want %d", got, nw.MTU)
	}
	if link.Attrs().Flags&net.FlagUp == 0 {
		t.Errorf("link %s is down", name)
	}

	addrs, err := netlink.AddrList(link, netlink.FAMILY_V6)
	if err != nil {
		t.Fatal(err)
	}
	var global []string
	for _, a := range addrs {
		if !a.IP.IsLinkLocalUnicast() {
			global = append(global, a.IPNet.String())
			if a.Flags&unix.IFA_F_NODAD == 0 {
				t.Errorf("address %s has no NODAD flag", a.IPNet)
			}
		}
	}
	var wantAddrs []string
	if nw.Address.IsValid() {
		wantAddrs = append(wantAddrs, netip.PrefixFrom(nw.Address, 128).String())
	}
	if !slices.Equal(global, wantAddrs) {
		t.Errorf("global addresses = %v, want %v", global, wantAddrs)
	}

	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V6,
		&netlink.Route{LinkIndex: link.Attrs().Index}, netlink.RT_FILTER_OIF)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range routes {
		// Kernel and independently configured static routes have no preferred source.
		if r.Src == nil {
			continue
		}
		got = append(got, r.Dst.String())
		if src, _ := netip.AddrFromSlice(r.Src); src != nw.Address {
			t.Errorf("route %s has source %s, want %s", r.Dst, r.Src, nw.Address)
		}
	}
	var want []string
	for _, p := range nw.Routes {
		want = append(want, p.String())
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("routes = %v, want %v", got, want)
	}
}

// offset is the headroom the device needs before each packet: the virtio
// header on Linux.
const offset = 16

const (
	pingTimeout  = 5 * time.Second
	pingInterval = 100 * time.Millisecond
)

// ping writes an ICMPv6 echo request into the device, from an address in
// the network's first route to its address, and waits for the kernel's
// echo reply to come out of the device.
//
// It sends the request at once and again every pingInterval until the
// deadline. A tunnel interface that Apply has just configured drops the
// first packets it receives while the kernel finishes bringing it up, so a
// single request can go unanswered on an interface that answers the next one.
func ping(t *testing.T, dev connect.Device, nw connect.Network) {
	t.Helper()
	remote := nw.Routes[0].Addr().Next().Next()
	const id, seq = 0x4242, 1
	request := func() {
		if _, err := dev.Write([][]byte{echo(offset, remote, nw.Address, 128, id, seq)}, offset); err != nil {
			t.Fatalf("write echo request: %v", err)
		}
	}
	request()

	got := make(chan error, 1)
	go func() {
		n := dev.BatchSize()
		bufs := make([][]byte, n)
		for i := range bufs {
			bufs[i] = make([]byte, offset+65535)
		}
		sizes := make([]int, n)
		for {
			count, err := dev.Read(bufs, sizes, offset)
			if err != nil {
				got <- err
				return
			}
			for i := range count {
				if isReply(bufs[i][offset:offset+sizes[i]], nw.Address, remote, id, seq) {
					got <- nil
					return
				}
			}
		}
	}()
	deadline := time.NewTimer(pingTimeout)
	defer deadline.Stop()
	retry := time.NewTicker(pingInterval)
	defer retry.Stop()
	for {
		select {
		case err := <-got:
			if err != nil {
				t.Fatalf("read echo reply: %v", err)
			}
			return
		case <-retry.C:
			request()
		case <-deadline.C:
			// The test's deferred Close unblocks the reader.
			t.Fatalf("no echo reply from %s within %v: %s", nw.Address, pingTimeout, interfaceState(dev))
		}
	}
}

// interfaceState describes the interface behind dev, for a ping that timed
// out to say whether the address and routes were configured.
func interfaceState(dev connect.Device) string {
	name, err := dev.Name()
	if err != nil {
		return fmt.Sprintf("interface name: %v", err)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Sprintf("interface %s: %v", name, err)
	}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V6)
	if err != nil {
		return fmt.Sprintf("interface %s addresses: %v", name, err)
	}
	var as []string
	for _, a := range addrs {
		as = append(as, fmt.Sprintf("%s (flags %#x)", a.IPNet, a.Flags))
	}
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V6,
		&netlink.Route{LinkIndex: link.Attrs().Index}, netlink.RT_FILTER_OIF)
	if err != nil {
		return fmt.Sprintf("interface %s routes: %v", name, err)
	}
	var rs []string
	for _, r := range routes {
		rs = append(rs, fmt.Sprintf("%s (src %v, protocol %d)", r.Dst, r.Src, r.Protocol))
	}
	return fmt.Sprintf("interface %s up=%v mtu=%d addresses=%v routes=%v",
		name, link.Attrs().Flags&net.FlagUp != 0, link.Attrs().MTU, as, rs)
}

// echo builds an IPv6 ICMPv6 echo packet of the given type after headroom
// bytes of headroom.
func echo(headroom int, src, dst netip.Addr, typ byte, id, seq uint16) []byte {
	payload := []byte("connect netconfig test")
	icmp := make([]byte, 8+len(payload))
	icmp[0] = typ
	binary.BigEndian.PutUint16(icmp[4:], id)
	binary.BigEndian.PutUint16(icmp[6:], seq)
	copy(icmp[8:], payload)
	binary.BigEndian.PutUint16(icmp[2:], checksum(src, dst, icmp))

	pkt := make([]byte, headroom+40+len(icmp))
	ip := pkt[headroom:]
	ip[0] = 6 << 4
	binary.BigEndian.PutUint16(ip[4:], uint16(len(icmp)))
	ip[6] = unix.IPPROTO_ICMPV6
	ip[7] = 64
	s, d := src.As16(), dst.As16()
	copy(ip[8:], s[:])
	copy(ip[24:], d[:])
	copy(ip[40:], icmp)
	return pkt
}

// isReply reports whether pkt is the echo reply from src to dst for id
// and seq.
func isReply(pkt []byte, src, dst netip.Addr, id, seq uint16) bool {
	if len(pkt) < 48 || pkt[0]>>4 != 6 || pkt[6] != unix.IPPROTO_ICMPV6 {
		return false
	}
	s, _ := netip.AddrFromSlice(pkt[8:24])
	d, _ := netip.AddrFromSlice(pkt[24:40])
	icmp := pkt[40:]
	return s == src && d == dst && icmp[0] == 129 &&
		binary.BigEndian.Uint16(icmp[4:]) == id && binary.BigEndian.Uint16(icmp[6:]) == seq
}

// checksum computes the ICMPv6 checksum of msg, whose checksum field is
// zero, over the IPv6 pseudo-header.
func checksum(src, dst netip.Addr, msg []byte) uint16 {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	s, d := src.As16(), dst.As16()
	add(s[:])
	add(d[:])
	var lenNext [8]byte
	binary.BigEndian.PutUint32(lenNext[:4], uint32(len(msg)))
	lenNext[7] = unix.IPPROTO_ICMPV6
	add(lenNext[:])
	add(msg)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func TestChecksum(t *testing.T) {
	src := netip.MustParseAddr("fd00:0:1::2")
	dst := netip.MustParseAddr("fd00:0:1::1:0:1")
	pkt := echo(0, src, dst, 128, 1, 2)
	// A packet with a correct checksum sums to zero, checksum included.
	if got := checksum(src, dst, pkt[40:]); got != 0 {
		t.Fatalf("checksum over a checksummed message = %#x, want 0", got)
	}
	if !isReply(echo(0, src, dst, 129, 1, 2), src, dst, 1, 2) {
		t.Fatal("isReply refused an echo reply")
	}
	if isReply(pkt, src, dst, 1, 2) {
		t.Fatal("isReply accepted an echo request")
	}
}

// TestPingResends checks that ping keeps sending the request until the
// device answers. A tunnel interface Apply has just configured can drop the
// first packet it receives, which a single request would read as a failure.
func TestPingResends(t *testing.T) {
	dev := newSettleDevice()
	defer dev.Close()
	ping(t, dev, first)
	if got := dev.writeCount(); got < 2 {
		t.Fatalf("writes = %d, want the request sent again after the first was dropped", got)
	}
}

// settleDevice is a device whose kernel drops the first request written to
// it and answers the ones after it.
type settleDevice struct {
	// connect.Device is nil: ping and Close use only the methods below.
	connect.Device
	mu      sync.Mutex
	writes  int
	replies chan []byte
	closed  chan struct{}
}

func newSettleDevice() *settleDevice {
	return &settleDevice{replies: make(chan []byte, 4), closed: make(chan struct{})}
}

func (d *settleDevice) writeCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.writes
}

func (d *settleDevice) Name() (string, error) { return "settle0", nil }
func (d *settleDevice) BatchSize() int        { return 1 }
func (d *settleDevice) Close() error          { close(d.closed); return nil }

func (d *settleDevice) Write(bufs [][]byte, offset int) (int, error) {
	d.mu.Lock()
	d.writes++
	first := d.writes == 1
	d.mu.Unlock()
	if first {
		// The kernel drops a packet written as the interface comes up.
		return len(bufs), nil
	}
	// Answer as the kernel does: an echo reply from the request's
	// destination back to its source.
	pkt := bufs[0]
	src, _ := netip.AddrFromSlice(pkt[offset+8 : offset+24])
	dst, _ := netip.AddrFromSlice(pkt[offset+24 : offset+40])
	id := binary.BigEndian.Uint16(pkt[offset+44:])
	seq := binary.BigEndian.Uint16(pkt[offset+46:])
	d.replies <- echo(offset, dst, src, 129, id, seq)
	return len(bufs), nil
}

func (d *settleDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case pkt := <-d.replies:
		sizes[0] = copy(bufs[0][offset:], pkt[offset:])
		return 1, nil
	case <-d.closed:
		return 0, net.ErrClosed
	}
}

func mustIPNet(s string) *net.IPNet {
	ip, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	n.IP = ip
	return n
}
