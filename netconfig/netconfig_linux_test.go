// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netconfig_test

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/netconfig"
	"go.datum.net/connect-go/tun"
)

// loopback is the loopback interface, which TestApplyRefuses names.
const loopback = "lo"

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

func mustIPNet(s string) *net.IPNet {
	ip, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	n.IP = ip
	return n
}
