// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netconfig

import "net/netip"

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
