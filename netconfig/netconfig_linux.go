// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netconfig

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/connect-go"
)

// Apply configures the interface ifname for nw: it enables IPv6 on it, sets
// the MTU, assigns the client's address as a /128, brings the link up and
// replaces a route to every advertised destination through it, sourced from
// that address.
//
// Apply reconciles the interface rather than only adding to it: it removes
// global IPv6 addresses on the link other than nw.Address, and the routes
// through the link that it would have added but that nw.Routes no longer
// lists. Link-local addresses and the kernel's own routes stay. Apply is
// idempotent, so it can run again after a reconnect, with the same network
// or a new one.
func Apply(ifname string, nw connect.Network) error {
	if !nw.Address.IsValid() {
		return errors.New("netconfig: network has no address")
	}
	if !nw.Address.Is6() || nw.Address.Is4In6() {
		return fmt.Errorf("netconfig: address %s is not IPv6", nw.Address)
	}
	for _, p := range nw.Routes {
		if !p.Addr().Is6() || p.Addr().Is4In6() {
			return fmt.Errorf("netconfig: route %s is not IPv6", p)
		}
	}
	if err := enableIPv6(ifname); err != nil {
		return err
	}
	link, err := netlink.LinkByName(ifname)
	if err != nil {
		return fmt.Errorf("netconfig: %s: %w", ifname, err)
	}
	if nw.MTU > 0 {
		if err := netlink.LinkSetMTU(link, nw.MTU); err != nil {
			return fmt.Errorf("netconfig: MTU: %w", err)
		}
	}
	addr := &netlink.Addr{
		IPNet: &net.IPNet{IP: net.IP(nw.Address.AsSlice()), Mask: net.CIDRMask(128, 128)},
		// No duplicate address detection: nothing else is on this link,
		// and DAD would hold the address tentative for a second.
		Flags: unix.IFA_F_NODAD,
	}
	if err := netlink.AddrReplace(link, addr); err != nil {
		return fmt.Errorf("netconfig: address %s: %w", nw.Address, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("netconfig: link up: %w", err)
	}
	index := link.Attrs().Index
	src := net.IP(nw.Address.AsSlice())
	for _, p := range nw.Routes {
		route := &netlink.Route{LinkIndex: index, Dst: ipNet(p.Masked()), Src: src, Scope: netlink.SCOPE_LINK}
		if err := netlink.RouteReplace(route); err != nil {
			return fmt.Errorf("netconfig: route %s: %w", p, err)
		}
	}

	// Remove what an earlier Apply left behind. Routes go first, while
	// their source address still exists.
	routes, err := retryDump(func() ([]netlink.Route, error) {
		return netlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{LinkIndex: index}, netlink.RT_FILTER_OIF)
	})
	if err != nil {
		return fmt.Errorf("netconfig: list routes: %w", err)
	}
	for _, r := range staleRoutes(routes, index, nw.Routes) {
		if err := netlink.RouteDel(&r); err != nil && !errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("netconfig: remove route %s: %w", r.Dst, err)
		}
	}
	addrs, err := retryDump(func() ([]netlink.Addr, error) {
		return netlink.AddrList(link, netlink.FAMILY_V6)
	})
	if err != nil {
		return fmt.Errorf("netconfig: list addresses: %w", err)
	}
	for _, a := range staleAddrs(addrs, nw.Address) {
		if err := netlink.AddrDel(link, &a); err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) {
			return fmt.Errorf("netconfig: remove address %s: %w", a.IPNet, err)
		}
	}
	return nil
}

// staleAddrs returns the addresses in addrs that Apply removes: global IPv6
// addresses other than want. Link-local and other non-global addresses
// stay. want stays whatever its prefix length: the kernel keeps one entry
// per IPv6 address on a link, which AddrReplace has just updated, so
// removing it would remove the network's address.
func staleAddrs(addrs []netlink.Addr, want netip.Addr) []netlink.Addr {
	var stale []netlink.Addr
	for _, a := range addrs {
		if a.IPNet == nil || a.Scope != unix.RT_SCOPE_UNIVERSE {
			continue
		}
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok || !ip.Is6() || ip.Is4In6() || !ip.IsGlobalUnicast() || ip == want {
			continue
		}
		stale = append(stale, a)
	}
	return stale
}

// staleRoutes returns the routes in routes that Apply removes: the routes
// it would have added, IPv6 unicast routes through the link at index in
// the main table with the default protocol, whose destination want no
// longer lists. Kernel routes, such as the link-local prefix, and
// link-local and multicast destinations stay.
func staleRoutes(routes []netlink.Route, index int, want []netip.Prefix) []netlink.Route {
	keep := make(map[netip.Prefix]bool, len(want))
	for _, p := range want {
		keep[p.Masked()] = true
	}
	var stale []netlink.Route
	for _, r := range routes {
		if r.LinkIndex != index || r.Dst == nil || r.Family != netlink.FAMILY_V6 ||
			r.Protocol != unix.RTPROT_BOOT || r.Type != unix.RTN_UNICAST ||
			(r.Table != 0 && r.Table != unix.RT_TABLE_MAIN) {
			continue
		}
		ip, ok := netip.AddrFromSlice(r.Dst.IP)
		if !ok || !ip.Is6() || ip.Is4In6() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
			continue
		}
		ones, bits := r.Dst.Mask.Size()
		if bits != 128 {
			continue
		}
		if keep[netip.PrefixFrom(ip, ones).Masked()] {
			continue
		}
		stale = append(stale, r)
	}
	return stale
}

// ipNet converts p to a *net.IPNet.
func ipNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: net.IP(p.Addr().AsSlice()), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// retryDump runs a netlink dump, retrying it when the kernel reports that
// the dump was interrupted by a concurrent change and so may be
// inconsistent.
func retryDump[T any](dump func() ([]T, error)) ([]T, error) {
	var (
		v   []T
		err error
	)
	for range 5 {
		v, err = dump()
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			return v, err
		}
	}
	return v, err
}

// enableIPv6 clears disable_ipv6 for the interface. Container runtimes
// often start with IPv6 disabled, and an interface without IPv6 refuses
// the address.
func enableIPv6(ifname string) error {
	path := filepath.Join("/proc/sys/net/ipv6/conf", ifname, "disable_ipv6")
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("netconfig: IPv6 is unavailable on %s: %w", ifname, err)
	}
	if len(b) > 0 && b[0] == '0' {
		return nil
	}
	if err := os.WriteFile(path, []byte("0"), 0o644); err != nil {
		return fmt.Errorf("netconfig: IPv6 is disabled on %s and can't be enabled (%w); "+
			"run the container with --sysctl net.ipv6.conf.all.disable_ipv6=0", ifname, err)
	}
	return nil
}
