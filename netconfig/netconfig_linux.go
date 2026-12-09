// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netconfig

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"unicode"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/connect-go"
)

// routeProtocol identifies routes installed by this package on the tunnel
// interface. Other route managers should use their own protocol value.
const routeProtocol netlink.RouteProtocol = 253

// apply reads the interface's state, then changes it one step at a time.
// If a step fails, apply reverses the steps already taken, in reverse order,
// and returns the step's error joined with any error from reversing them.
func apply(ifname string, nw connect.Network) (err error) {
	applyMu.Lock()
	defer applyMu.Unlock()
	link, err := resolveLink(ifname)
	if err != nil {
		return err
	}

	// Read everything before the first change.
	index := link.Attrs().Index
	routes, err := retryDump(func() ([]netlink.Route, error) {
		return ops.routeList(netlink.FAMILY_V6)
	})
	if err != nil {
		return fmt.Errorf("netconfig: list routes: %w", err)
	}
	existing, stale, err := planRoutes(routes, index, nw.Routes)
	if err != nil {
		return err
	}
	addrs, err := retryDump(func() ([]netlink.Addr, error) {
		return ops.addrList(link, netlink.FAMILY_V6)
	})
	if err != nil {
		return fmt.Errorf("netconfig: list addresses: %w", err)
	}
	ipv6Off, err := ops.ipv6Disabled(ifname)
	if err != nil {
		return fmt.Errorf("netconfig: IPv6 is unavailable on %s: %w", ifname, err)
	}

	var undo undoLog
	defer func() {
		if err != nil {
			err = undo.rollback(err)
		}
	}()

	// Container runtimes often start with IPv6 disabled, and an interface
	// without IPv6 refuses the address.
	if ipv6Off {
		if err := ops.setIPv6Disabled(ifname, false); err != nil {
			return fmt.Errorf("netconfig: IPv6 is disabled on %s and can't be enabled (%w); "+
				"run the container with --sysctl net.ipv6.conf.all.disable_ipv6=0", ifname, err)
		}
		undo.add("enable IPv6", func() error { return ops.setIPv6Disabled(ifname, true) })
	}
	if oldMTU := link.Attrs().MTU; nw.MTU > 0 && nw.MTU != oldMTU {
		if err := ops.linkSetMTU(link, nw.MTU); err != nil {
			return fmt.Errorf("netconfig: MTU: %w", err)
		}
		undo.add(fmt.Sprintf("set MTU %d", nw.MTU), func() error { return ops.linkSetMTU(link, oldMTU) })
	}
	addr := tunnelAddress(nw.Address)
	if err := ops.addrReplace(link, addr); err != nil {
		return fmt.Errorf("netconfig: address %s: %w", nw.Address, err)
	}
	if i := slices.IndexFunc(addrs, func(a netlink.Addr) bool { return a.IP.Equal(addr.IP) }); i >= 0 {
		old := addrs[i]
		// Replaying the dumped entry restores its prefix length, flags and
		// scope, and its lifetimes as they stood at the dump.
		undo.add("replace address "+old.IPNet.String(), func() error { return ops.addrReplace(link, &old) })
	} else {
		undo.add("add address "+addr.IPNet.String(), func() error {
			if err := ops.addrDel(link, addr); err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) {
				return err
			}
			return nil
		})
	}
	if link.Attrs().Flags&net.FlagUp == 0 {
		if err := ops.linkSetUp(link); err != nil {
			return fmt.Errorf("netconfig: link up: %w", err)
		}
		// A down link holds no routes, since the kernel refuses them, but it
		// can hold IPv6 addresses. Setting it down again removes them unless
		// keep_addr_on_down is set, so put back the ones it started with.
		undo.add("set link up", func() error {
			if err := ops.linkSetDown(link); err != nil {
				return err
			}
			var errs []error
			for _, a := range addrs {
				if err := ops.addrReplace(link, &a); err != nil {
					errs = append(errs, fmt.Errorf("address %s: %w", a.IPNet, err))
				}
			}
			return errors.Join(errs...)
		})
	}

	src := net.IP(nw.Address.AsSlice())
	for _, p := range slices.SortedFunc(maps.Keys(existing), netip.Prefix.Compare) {
		old := existing[p]
		if old.Src.Equal(src) {
			continue
		}
		// Replace by deleting the owned route and adding exclusively. A
		// concurrent route from another manager should never be overwritten.
		if old.LinkIndex != 0 {
			if err := ops.routeDel(&old); err != nil {
				return fmt.Errorf("netconfig: route %s: %w", p, err)
			}
			undo.add("remove route "+p.String(), func() error { return restoreRoute(old) })
		}
		route := netlink.Route{
			LinkIndex: index,
			Dst:       ipNet(p),
			Src:       src,
			Scope:     netlink.SCOPE_LINK,
			Protocol:  routeProtocol,
			Family:    netlink.FAMILY_V6,
			Table:     unix.RT_TABLE_MAIN,
		}
		if err := ops.routeAdd(&route); err != nil {
			return fmt.Errorf("netconfig: route %s: %w", p, err)
		}
		undo.add("add route "+p.String(), func() error { return withdrawRoute(route) })
	}

	// Remove stale routes before removing their source addresses.
	for _, r := range stale {
		if err := ops.routeDel(&r); err != nil {
			if errors.Is(err, unix.ESRCH) {
				continue
			}
			return fmt.Errorf("netconfig: remove route %s: %w", routePrefix(r), err)
		}
		undo.add("remove route "+routePrefix(r).String(), func() error { return restoreRoute(r) })
	}
	for _, a := range staleAddrs(addrs, nw.Address) {
		if err := ops.addrDel(link, &a); err != nil {
			if errors.Is(err, unix.EADDRNOTAVAIL) {
				continue
			}
			return fmt.Errorf("netconfig: remove address %s: %w", a.IPNet, err)
		}
		undo.add("remove address "+a.IPNet.String(), func() error {
			if err := ops.addrAdd(link, &a); err != nil && !errors.Is(err, unix.EEXIST) {
				return err
			}
			return nil
		})
	}
	return nil
}

// clearNetwork removes the routes this package installed on the interface
// and nw's address. See [Clear].
func clearNetwork(ifname string, nw connect.Network) error {
	applyMu.Lock()
	defer applyMu.Unlock()
	link, err := resolveLink(ifname)
	var notFound netlink.LinkNotFoundError
	if errors.As(err, &notFound) {
		return nil
	}
	if err != nil {
		return err
	}

	index := link.Attrs().Index
	routes, err := retryDump(func() ([]netlink.Route, error) {
		filter := &netlink.Route{LinkIndex: index, Protocol: routeProtocol}
		return ops.routeListFiltered(netlink.FAMILY_V6, filter, netlink.RT_FILTER_OIF|netlink.RT_FILTER_PROTOCOL)
	})
	if err != nil {
		return fmt.Errorf("netconfig: list routes: %w", err)
	}
	owned := slices.DeleteFunc(routes, func(r netlink.Route) bool {
		return !routePrefix(r).IsValid() || !ownedTunnelRoute(r, index)
	})
	if err := removeRoutes(owned); err != nil {
		return err
	}

	addrs, err := retryDump(func() ([]netlink.Addr, error) {
		return ops.addrList(link, netlink.FAMILY_V6)
	})
	if err != nil {
		return fmt.Errorf("netconfig: list addresses: %w", err)
	}
	want := tunnelAddress(nw.Address)
	for _, addr := range addrs {
		if addr.IPNet == nil || !addr.Equal(*want) || addr.Flags&unix.IFA_F_NODAD == 0 {
			continue
		}
		if err := ops.addrDel(link, &addr); err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) {
			return fmt.Errorf("netconfig: remove address %s: %w", addr.IPNet, err)
		}
		break
	}
	return nil
}

func tunnelAddress(addr netip.Addr) *netlink.Addr {
	return &netlink.Addr{
		IPNet: ipNet(netip.PrefixFrom(addr, 128)),
		// IPv6 duplicate address detection is unnecessary on this dedicated link.
		Flags: unix.IFA_F_NODAD,
	}
}

func resolveLink(ifname string) (netlink.Link, error) {
	if !validInterfaceName(ifname) {
		return nil, fmt.Errorf("netconfig: invalid interface name %q", ifname)
	}
	link, err := ops.linkByName(ifname)
	if err != nil {
		return nil, fmt.Errorf("netconfig: %s: %w", ifname, err)
	}
	if link.Attrs().Name != ifname {
		return nil, fmt.Errorf("netconfig: %q must be the primary interface name", ifname)
	}
	return link, nil
}

func removeRoutes(routes []netlink.Route) error {
	var errs []error
	for _, route := range routes {
		if err := ops.routeDel(&route); err != nil && !errors.Is(err, unix.ESRCH) {
			errs = append(errs, fmt.Errorf("netconfig: remove route %s: %w", routePrefix(route), err))
		}
	}
	return errors.Join(errs...)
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

func validInterfaceName(name string) bool {
	// all and default are namespace-wide sysctl entries. Linux interface
	// names cannot contain path separators, colons, or whitespace.
	switch name {
	case "", ".", "..", "all", "default":
		return false
	}
	return len(name) < unix.IFNAMSIZ && !strings.ContainsAny(name, "/:\x00") &&
		strings.IndexFunc(name, unicode.IsSpace) < 0
}

func planRoutes(routes []netlink.Route, index int, want []netip.Prefix) (map[netip.Prefix]netlink.Route, []netlink.Route, error) {
	keep := make(map[netip.Prefix]netlink.Route, len(want))
	for _, p := range want {
		keep[p.Masked()] = netlink.Route{}
	}
	var stale []netlink.Route
	for _, r := range routes {
		prefix := routePrefix(r)
		if !prefix.IsValid() {
			continue
		}
		owned := ownedTunnelRoute(r, index)
		previous, wanted := keep[prefix]
		switch {
		case wanted && (!owned || previous.LinkIndex != 0):
			return nil, nil, fmt.Errorf("netconfig: destination %s already has a route in the main table; routes left by an older SDK version are cleared by recreating the interface", prefix)
		case wanted:
			keep[prefix] = r
		case owned:
			stale = append(stale, r)
		}
	}
	return keep, stale, nil
}

func ownedTunnelRoute(route netlink.Route, index int) bool {
	return route.LinkIndex == index && route.Protocol == routeProtocol && route.Type == unix.RTN_UNICAST &&
		route.Gw == nil && len(route.MultiPath) == 0 && route.Via == nil && route.Encap == nil
}

func routePrefix(route netlink.Route) netip.Prefix {
	if route.Family != netlink.FAMILY_V6 || route.Table != unix.RT_TABLE_MAIN {
		return netip.Prefix{}
	}
	if route.Dst == nil {
		return netip.PrefixFrom(netip.IPv6Unspecified(), 0)
	}
	addr, _ := netip.AddrFromSlice(route.Dst.IP)
	ones, bits := route.Dst.Mask.Size()
	if bits != 128 {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(addr, ones).Masked()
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
