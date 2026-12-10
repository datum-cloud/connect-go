// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netconfig_test

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/netconfig"
	"go.datum.net/connect-go/tun"
)

// loopback is the loopback interface, which TestApplyRefuses names.
const loopback = "lo0"

// TestApplyDarwin applies a network to a real utun interface, then a
// second one as after a reconnect, and checks the kernel's view of the
// interface each time, including that packets flow through the device.
//
// The ping fails when the Application Firewall's stealth mode drops
// ICMPv6 echo requests; turn it off for the test.
func TestApplyDarwin(t *testing.T) {
	requirePrivileged(t)
	dev, err := tun.Create("utun", 1500)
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

	// A route Apply did not make, on another utun, which Apply must
	// neither replace nor remove.
	other, err := tun.Create("utun", 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	otherName, err := other.Name()
	if err != nil {
		t.Fatal(err)
	}
	// The kernel adds an IPv6 route only through an interface with an
	// IPv6 address, so the other utun gets one first, outside every route
	// the test applies.
	if err := netconfig.Apply(otherName, connect.Network{
		Address: netip.MustParseAddr("fd20:0:76::1"),
		MTU:     1280,
	}); err != nil {
		t.Fatalf("Apply on the other utun: %v", err)
	}
	foreign := netip.MustParsePrefix("fd20:0:77::/64")
	addForeignRoute(t, otherName, foreign)

	conflict := second
	conflict.Routes = append(slices.Clone(second.Routes), foreign)
	if err := netconfig.ApplyWithPolicy(name, conflict, policy); err == nil {
		t.Fatal("Apply succeeded with an existing route of another owner")
	}
	checkApplied(t, name, first)

	// Approving VPC routes does not approve a provider-chosen local address.
	outsidePolicy := second
	outsidePolicy.Address = netip.MustParseAddr("2001:db8:2::1")
	if err := netconfig.ApplyWithPolicy(name, outsidePolicy, policy); err == nil {
		t.Fatal("Apply succeeded with an unapproved client address")
	}
	checkApplied(t, name, first)

	// Twice, as Apply must be idempotent.
	for i := range 2 {
		if err := netconfig.ApplyWithPolicy(name, second, policy); err != nil {
			t.Fatalf("Apply second (%d): %v", i+1, err)
		}
		checkApplied(t, name, second)
	}
	ping(t, dev, second)

	for range 2 {
		if err := netconfig.Clear(name, second); err != nil {
			t.Fatalf("Clear: %v", err)
		}
	}
	checkApplied(t, name, connect.Network{MTU: second.MTU})
	if !slices.Contains(interfaceRoutes(t, otherName), foreign) {
		t.Errorf("the route to %s on %s is gone", foreign, otherName)
	}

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
		if _, err := net.InterfaceByName(name); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("interface %s still exists after Close", name)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := netconfig.Clear(name, trusted); err != nil {
		t.Errorf("Clear after the interface is gone: %v", err)
	}
}

// addForeignRoute adds a route to p out of the interface name, the way
// "route add -inet6 P -interface NAME" does, without the flag that marks
// netconfig's routes.
func addForeignRoute(t *testing.T, name string, p netip.Prefix) {
	t.Helper()
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	mask := net.CIDRMask(p.Bits(), 128)
	m := route.RouteMessage{
		Version: unix.RTM_VERSION,
		Type:    unix.RTM_ADD,
		Flags:   unix.RTF_UP | unix.RTF_STATIC,
		Seq:     1,
		Addrs: []route.Addr{
			unix.RTAX_DST:     &route.Inet6Addr{IP: p.Addr().As16()},
			unix.RTAX_GATEWAY: &route.LinkAddr{Index: ifi.Index, Name: name},
			unix.RTAX_NETMASK: &route.Inet6Addr{IP: [16]byte(mask)},
		},
	}
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if _, err := unix.Write(fd, b); err != nil {
		t.Fatalf("add route %s on %s: %v", p, name, err)
	}
}

// kernelRoute is an IPv6 route of the routing table, as the tests read it.
type kernelRoute struct {
	prefix netip.Prefix
	index  int
	flags  int
}

func kernelRoutes(t *testing.T) []kernelRoute {
	t.Helper()
	rib, err := route.FetchRIB(unix.AF_INET6, route.RIBTypeRoute, 0)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		t.Fatal(err)
	}
	var out []kernelRoute
	for _, msg := range msgs {
		m, ok := msg.(*route.RouteMessage)
		if !ok || len(m.Addrs) <= unix.RTAX_DST {
			continue
		}
		dst, ok := m.Addrs[unix.RTAX_DST].(*route.Inet6Addr)
		if !ok {
			continue
		}
		bits := 128
		if m.Flags&unix.RTF_HOST == 0 && len(m.Addrs) > unix.RTAX_NETMASK {
			if mask, ok := m.Addrs[unix.RTAX_NETMASK].(*route.Inet6Addr); ok {
				bits, _ = net.IPMask(mask.IP[:]).Size()
			}
		}
		out = append(out, kernelRoute{netip.PrefixFrom(netip.AddrFrom16(dst.IP), bits).Masked(), m.Index, m.Flags})
	}
	return out
}

// interfaceRoutes returns the unscoped routes out of the interface name.
func interfaceRoutes(t *testing.T, name string) []netip.Prefix {
	t.Helper()
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	var out []netip.Prefix
	for _, r := range kernelRoutes(t) {
		if r.index == ifi.Index && r.flags&unix.RTF_IFSCOPE == 0 && r.prefix.Addr().IsGlobalUnicast() {
			out = append(out, r.prefix)
		}
	}
	return out
}

// checkApplied checks that the interface name has exactly nw's config: its
// MTU, up, nw.Address as its only global address, and a route marked as
// netconfig's to every one of nw.Routes, and no other.
func checkApplied(t *testing.T, name string, nw connect.Network) {
	t.Helper()
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if ifi.MTU != nw.MTU {
		t.Errorf("MTU = %d, want %d", ifi.MTU, nw.MTU)
	}
	if nw.Address.IsValid() && ifi.Flags&net.FlagUp == 0 {
		t.Errorf("interface %s is down", name)
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	var global []string
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() == nil && n.IP.IsGlobalUnicast() {
			global = append(global, n.String())
		}
	}
	var wantAddrs []string
	if nw.Address.IsValid() {
		wantAddrs = append(wantAddrs, netip.PrefixFrom(nw.Address, 128).String())
	}
	if !slices.Equal(global, wantAddrs) {
		t.Errorf("global addresses = %v, want %v", global, wantAddrs)
	}

	// A host route the kernel cloned from one of the routes, as it does
	// for the ping's peer, carries the route's flags but is not one of
	// them.
	var got, want []string
	for _, r := range kernelRoutes(t) {
		if r.index == ifi.Index && r.flags&unix.RTF_PROTO1 != 0 && r.flags&unix.RTF_WASCLONED == 0 {
			got = append(got, r.prefix.String())
		}
	}
	for _, p := range nw.Routes {
		want = append(want, p.String())
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("routes = %v, want %v", got, want)
		for _, r := range kernelRoutes(t) {
			if r.prefix.Addr().IsGlobalUnicast() {
				t.Logf("kernel route %v index %d flags %#x", r.prefix, r.index, r.flags)
			}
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
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return fmt.Sprintf("interface %s: %v", name, err)
	}
	addrs, _ := ifi.Addrs()
	return fmt.Sprintf("interface %s flags=%v mtu=%d addresses=%v (stealth mode drops echo requests)",
		name, ifi.Flags, ifi.MTU, addrs)
}
