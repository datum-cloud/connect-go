// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netconfig

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"go.datum.net/connect-go"
)

// On macOS a route has no protocol field to mark its owner, as Linux
// routes do. This package marks its routes with routeFlagOwned instead:
// RTF_PROTO1 is a flag the kernel keeps on the route, reports in the
// routing table, and otherwise ignores (XNU calls it RTF_USETRAILERS and
// never sets or clears it). RTF_PROTO3 will not do: the IPv6 routing code
// uses it to mark routes it may expire and clears it from a route the
// first time it looks the route up. RTF_PROTO2 is RTF_ANNOUNCE, which
// turns on proxy neighbor discovery. A route counts as this package's only
// when it also goes straight out of the tunnel interface, with no gateway,
// was not cloned from another route, and is unscoped.
const routeFlagOwned = unix.RTF_PROTO1

// routeFlags are the flags of every route this package installs. RTF_HOST
// is added for a /128.
const routeFlags = unix.RTF_UP | unix.RTF_STATIC | routeFlagOwned

// link is what apply needs to know about an interface.
type link struct {
	name  string
	index int
	mtu   int
	up    bool
}

// routeEntry is one IPv6 route of the kernel's routing table.
type routeEntry struct {
	prefix netip.Prefix
	// index is the index of the interface the route goes out of.
	index int
	flags int
	// linkGateway is set when the gateway is the interface's link address,
	// as for a route to an interface rather than to a next hop.
	linkGateway bool
}

// scoped reports whether the route is bound to one interface. macOS
// keeps scoped routes apart from the unscoped ones that route the host's
// traffic, so they never conflict with a route this package adds.
func (r routeEntry) scoped() bool { return r.flags&unix.RTF_IFSCOPE != 0 }

// apply reads the interface's state, then changes it one step at a time.
// If a step fails, apply reverses the steps already taken, in reverse order,
// and returns the step's error joined with any error from reversing them.
func apply(ifname string, nw connect.Network) (err error) {
	applyMu.Lock()
	defer applyMu.Unlock()
	l, err := resolveLink(ifname)
	if err != nil {
		return err
	}

	// Read everything before the first change.
	routes, err := ops.routes()
	if err != nil {
		return fmt.Errorf("netconfig: list routes: %w", err)
	}
	// The kernel routes the assigned address to itself as soon as the
	// address is added, so a route to the address alone is not installed:
	// adding it would fail, and the kernel's route would then look like a
	// conflict on the next Apply.
	want := netip.PrefixFrom(nw.Address, 128)
	wantRoutes := slices.DeleteFunc(slices.Clone(nw.Routes), func(p netip.Prefix) bool { return p.Masked() == want })
	present, stale, err := planRoutes(routes, l.index, wantRoutes)
	if err != nil {
		return err
	}
	addrs, err := ops.addrs(l.index)
	if err != nil {
		return fmt.Errorf("netconfig: list addresses: %w", err)
	}

	var undo undoLog
	defer func() {
		if err != nil {
			err = undo.rollback(err)
		}
	}()

	if oldMTU := l.mtu; nw.MTU > 0 && nw.MTU != oldMTU {
		if err := ops.setMTU(l.name, nw.MTU); err != nil {
			return fmt.Errorf("netconfig: MTU: %w", err)
		}
		undo.add(fmt.Sprintf("set MTU %d", nw.MTU), func() error { return ops.setMTU(l.name, oldMTU) })
	}

	i := slices.IndexFunc(addrs, func(p netip.Prefix) bool { return p.Addr() == nw.Address })
	switch {
	case i >= 0 && addrs[i].Bits() == want.Bits():
		// Already there. Adding it again would change nothing.
	case i >= 0:
		// The kernel refuses to change an address's prefix length, so
		// replace the entry.
		old := addrs[i]
		if err := ops.delAddr(l.name, old.Addr()); err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) {
			return fmt.Errorf("netconfig: address %s: %w", old, err)
		}
		undo.add("remove address "+old.String(), func() error { return restoreAddr(l.name, old) })
		if err := ops.addAddr(l.name, want); err != nil {
			return fmt.Errorf("netconfig: address %s: %w", nw.Address, err)
		}
		undo.add("add address "+want.String(), func() error { return withdrawAddr(l.name, want) })
	default:
		if err := ops.addAddr(l.name, want); err != nil {
			return fmt.Errorf("netconfig: address %s: %w", nw.Address, err)
		}
		undo.add("add address "+want.String(), func() error { return withdrawAddr(l.name, want) })
	}

	// Adding an address can bring the interface up, so look again.
	if up, err := ops.isUp(l.index); err != nil {
		return fmt.Errorf("netconfig: interface flags: %w", err)
	} else if !up {
		if err := ops.setUp(l.name, l.index, true); err != nil {
			return fmt.Errorf("netconfig: link up: %w", err)
		}
		undo.add("set link up", func() error { return ops.setUp(l.name, l.index, false) })
	}

	for _, p := range slices.SortedFunc(maps.Keys(present), netip.Prefix.Compare) {
		if present[p] {
			continue
		}
		if err := ops.addRoute(l.name, l.index, p); err != nil {
			return fmt.Errorf("netconfig: route %s: %w", p, err)
		}
		undo.add("add route "+p.String(), func() error { return withdrawRoute(l.name, l.index, p) })
	}

	// Remove stale routes before removing their source addresses.
	for _, r := range stale {
		if err := ops.delRoute(l.name, l.index, r.prefix); err != nil {
			if errors.Is(err, unix.ESRCH) {
				continue
			}
			return fmt.Errorf("netconfig: remove route %s: %w", r.prefix, err)
		}
		undo.add("remove route "+r.prefix.String(), func() error { return restoreRoute(l.name, l.index, r.prefix) })
	}
	for _, a := range staleAddrs(addrs, nw.Address) {
		if err := ops.delAddr(l.name, a.Addr()); err != nil {
			if errors.Is(err, unix.EADDRNOTAVAIL) {
				continue
			}
			return fmt.Errorf("netconfig: remove address %s: %w", a, err)
		}
		undo.add("remove address "+a.String(), func() error { return restoreAddr(l.name, a) })
	}
	return nil
}

// clearNetwork removes the routes this package installed on the interface
// and nw's address. See [Clear].
func clearNetwork(ifname string, nw connect.Network) error {
	applyMu.Lock()
	defer applyMu.Unlock()
	l, err := resolveLink(ifname)
	if errors.Is(err, errNoLink) {
		return nil
	}
	if err != nil {
		return err
	}

	routes, err := ops.routes()
	if err != nil {
		return fmt.Errorf("netconfig: list routes: %w", err)
	}
	var errs []error
	for _, r := range routes {
		if !r.prefix.IsValid() || r.scoped() || !ownedRoute(r, l.index) {
			continue
		}
		if err := ops.delRoute(l.name, l.index, r.prefix); err != nil && !errors.Is(err, unix.ESRCH) {
			errs = append(errs, fmt.Errorf("netconfig: remove route %s: %w", r.prefix, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}

	addrs, err := ops.addrs(l.index)
	if err != nil {
		return fmt.Errorf("netconfig: list addresses: %w", err)
	}
	if slices.ContainsFunc(addrs, func(p netip.Prefix) bool { return p.Addr() == nw.Address }) {
		if err := ops.delAddr(l.name, nw.Address); err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) {
			return fmt.Errorf("netconfig: remove address %s: %w", nw.Address, err)
		}
	}
	return nil
}

// errNoLink is the error resolveLink wraps when there is no interface of
// the name.
var errNoLink = errors.New("no such interface")

func resolveLink(ifname string) (link, error) {
	if !validInterfaceName(ifname) {
		return link{}, fmt.Errorf("netconfig: invalid interface name %q", ifname)
	}
	l, err := ops.link(ifname)
	if err != nil {
		return link{}, fmt.Errorf("netconfig: %s: %w", ifname, err)
	}
	return l, nil
}

// validInterfaceName accepts a utun interface name: "utun" followed by a
// unit number, such as utun4, shorter than IFNAMSIZ. Apply sets the MTU of
// the interface it names and removes its other global addresses, so it
// refuses an Ethernet, bridge or loopback interface by name.
func validInterfaceName(name string) bool {
	unit, ok := strings.CutPrefix(name, "utun")
	if !ok || unit == "" || len(name) >= unix.IFNAMSIZ {
		return false
	}
	for _, c := range unit {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// planRoutes compares the routing table with the routes the network
// wants. present has a key for every wanted prefix, true when this
// package's route to it is already installed on the interface. stale are
// this package's routes on the interface that the network no longer wants.
// A wanted prefix that has an unscoped route of any other owner is an
// error: this package never replaces another route manager's route. A
// host route the kernel cloned from another route is no owner's; the
// kernel replaces it when this package adds its route.
func planRoutes(routes []routeEntry, index int, want []netip.Prefix) (map[netip.Prefix]bool, []routeEntry, error) {
	present := make(map[netip.Prefix]bool, len(want))
	for _, p := range want {
		present[p.Masked()] = false
	}
	var stale []routeEntry
	for _, r := range routes {
		if !r.prefix.IsValid() || r.scoped() || r.flags&unix.RTF_WASCLONED != 0 {
			continue
		}
		owned := ownedRoute(r, index)
		found, wanted := present[r.prefix]
		switch {
		case wanted && (!owned || found):
			return nil, nil, fmt.Errorf("netconfig: destination %s already has a route that this package does not manage", r.prefix)
		case wanted:
			present[r.prefix] = true
		case owned:
			stale = append(stale, r)
		}
	}
	return present, stale, nil
}

// ownedRoute reports whether r is a route this package installed on the
// interface with the given index.
func ownedRoute(r routeEntry, index int) bool {
	return r.index == index && r.flags&routeFlagOwned != 0 && r.flags&unix.RTF_GATEWAY == 0 &&
		r.flags&unix.RTF_WASCLONED == 0 && r.linkGateway
}

// staleAddrs returns the addresses in addrs that Apply removes: global IPv6
// addresses other than want. Link-local and other non-global addresses
// stay.
func staleAddrs(addrs []netip.Prefix, want netip.Addr) []netip.Prefix {
	var stale []netip.Prefix
	for _, p := range addrs {
		a := p.Addr()
		if !a.Is6() || a.Is4In6() || !a.IsGlobalUnicast() || a == want {
			continue
		}
		stale = append(stale, p)
	}
	return stale
}

// restoreAddr adds an address back. An address that is already there
// counts as restored.
func restoreAddr(name string, p netip.Prefix) error {
	if err := ops.addAddr(name, p); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	return nil
}

// withdrawAddr removes an address Apply added. An address that is already
// gone counts as withdrawn.
func withdrawAddr(name string, p netip.Prefix) error {
	if err := ops.delAddr(name, p.Addr()); err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) {
		return err
	}
	return nil
}

// restoreRoute adds a route back. A route that is already there counts as
// restored.
func restoreRoute(name string, index int, p netip.Prefix) error {
	if err := ops.addRoute(name, index, p); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	return nil
}

// withdrawRoute deletes a route Apply added. A route that is already gone
// counts as withdrawn.
func withdrawRoute(name string, index int, p netip.Prefix) error {
	if err := ops.delRoute(name, index, p); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	return nil
}
