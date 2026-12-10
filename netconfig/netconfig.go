// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package netconfig

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"go.datum.net/connect-go"
)

// Apply configures a dedicated tunnel interface with a locally trusted
// address. Use [ApplyWithPolicy] for a provider assignment and its routes.
// If a change fails, Apply reverses the changes it has made, as
// [ApplyWithPolicy] does.
func Apply(ifname string, nw connect.Network) error {
	if err := validateAddress(nw.Address); err != nil {
		return err
	}
	if err := validateMTU(nw.MTU); err != nil {
		return err
	}
	if len(nw.Routes) != 0 {
		return errors.New("netconfig: use ApplyWithPolicy to authorize routes")
	}
	return apply(ifname, nw)
}

// applyMu serializes the read and reconcile operations within this process.
var applyMu sync.Mutex

// ApplyWithPolicy configures a dedicated tunnel interface with the supplied
// MTU, client address, and approved routes. It reconciles its own routes and
// removes global IPv6 addresses on that interface left by previous assignments.
// It refuses to install a route whose destination already has a route
// owned by another interface or route manager: on Linux one in the main
// table, on macOS an unscoped one.
//
// The assignment and each advertised route must pass policy before the
// interface is changed. When nw.Prefix is omitted, the assignment is nw.Address/128.
//
// If a change fails, ApplyWithPolicy reverses the changes it has already
// made, newest first, so the interface keeps its earlier configuration. It
// returns the failure joined with any error from reversing a change.
func ApplyWithPolicy(ifname string, nw connect.Network, policy RoutePolicy) error {
	if err := validateAddress(nw.Address); err != nil {
		return err
	}
	if err := validateMTU(nw.MTU); err != nil {
		return err
	}
	if err := validateAllowedAssignment(nw.Address, nw.Prefix, policy.AllowedAddressPrefixes); err != nil {
		return err
	}
	if err := validateRoutes(nw.Routes, policy); err != nil {
		return err
	}
	return apply(ifname, nw)
}

// Clear removes every route this package owns on the dedicated tunnel
// interface, whichever network installed it and not only nw's routes, and
// nw's address, which should be that of the last successfully applied
// network. It succeeds if the configuration or interface has already been
// removed.
func Clear(ifname string, nw connect.Network) error {
	if err := validateAddress(nw.Address); err != nil {
		return err
	}
	return clearNetwork(ifname, nw)
}

func validateAddress(addr netip.Addr) error {
	if !addr.IsValid() {
		return errors.New("netconfig: network has no address")
	}
	if !addr.Is6() || addr.Is4In6() || addr.Zone() != "" || !addr.IsGlobalUnicast() {
		return fmt.Errorf("netconfig: address %s must be an unscoped IPv6 global unicast address", addr)
	}
	return nil
}

// The MTUs Apply sets. IPv6 needs at least 1280 bytes, and 65535 is the
// largest packet without a jumbogram.
const (
	minMTU = 1280
	maxMTU = 65535
)

// validateMTU accepts an MTU of 0, which leaves the interface's MTU as it
// is, or one from minMTU to maxMTU.
func validateMTU(mtu int) error {
	if mtu != 0 && (mtu < minMTU || mtu > maxMTU) {
		return fmt.Errorf("netconfig: MTU %d is outside %d to %d", mtu, minMTU, maxMTU)
	}
	return nil
}

func validateAllowedAssignment(addr netip.Addr, assignment netip.Prefix, allowed []netip.Prefix) error {
	if assignment == (netip.Prefix{}) {
		assignment = netip.PrefixFrom(addr, 128)
	}
	if !ipv6Prefix(assignment) || assignment != assignment.Masked() || !assignment.Contains(addr) {
		return fmt.Errorf("netconfig: invalid IPv6 assignment %s for address %s", assignment, addr)
	}
	for _, p := range allowed {
		if !ipv6Prefix(p) {
			return fmt.Errorf("netconfig: invalid allowed IPv6 address prefix %s", p)
		}
	}
	if !prefixAllowed(assignment, allowed) {
		return fmt.Errorf("netconfig: assigned prefix %s is outside the allowed address prefixes", assignment)
	}
	return nil
}

func validateRoutes(routes []netip.Prefix, policy RoutePolicy) error {
	for _, p := range policy.AllowedPrefixes {
		if !ipv6Prefix(p) {
			return fmt.Errorf("netconfig: invalid allowed IPv6 prefix %s", p)
		}
	}
	for _, p := range routes {
		if !ipv6Prefix(p) {
			return fmt.Errorf("netconfig: invalid IPv6 route %s", p)
		}
		if p.Bits() == 0 {
			if !policy.AllowDefaultRoute {
				return errors.New("netconfig: IPv6 default route requires explicit permission")
			}
			continue
		}
		if !prefixAllowed(p.Masked(), policy.AllowedPrefixes) {
			return fmt.Errorf("netconfig: route %s is outside the allowed prefixes", p)
		}
	}
	return nil
}

func ipv6Prefix(p netip.Prefix) bool {
	return p.IsValid() && p.Addr().Is6() && !p.Addr().Is4In6()
}

func prefixAllowed(prefix netip.Prefix, allowed []netip.Prefix) bool {
	for _, p := range allowed {
		if p.Bits() <= prefix.Bits() && p.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}
