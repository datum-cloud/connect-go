// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netconfig

import (
	"errors"
	"fmt"
	"net/netip"

	"go.datum.net/connect-go"
)

// RoutePolicy limits the client address and destinations ApplyWithPolicy
// may install. The caller should supply these bounds from trusted configuration.
type RoutePolicy struct {
	// AllowedAddressPrefixes must cover the entire client assignment.
	// An empty list allows no assignments.
	AllowedAddressPrefixes []netip.Prefix
	// AllowedPrefixes must contain each non-default route in full. An empty
	// list allows no non-default routes.
	AllowedPrefixes []netip.Prefix
	// AllowDefaultRoute explicitly permits the IPv6 default route.
	AllowDefaultRoute bool
}

// Check reports whether nw passes the policy: whether it has an unscoped
// IPv6 global unicast address, an MTU of 0 or 1280 to 65535, an assignment
// inside AllowedAddressPrefixes, and only routes the policy allows. When
// nw.Prefix is omitted, the assignment is nw.Address/128. ApplyWithPolicy
// makes the same checks before it changes the interface. Check changes
// nothing and works on every platform.
func (p RoutePolicy) Check(nw connect.Network) error {
	if err := validateAddress(nw.Address); err != nil {
		return err
	}
	if err := validateMTU(nw.MTU); err != nil {
		return err
	}
	if err := validateAllowedAssignment(nw.Address, nw.Prefix, p.AllowedAddressPrefixes); err != nil {
		return err
	}
	return validateRoutes(nw.Routes, p)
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
