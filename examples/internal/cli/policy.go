// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"go.datum.net/connect-go/netconfig"
)

// RoutePolicy builds the policy for a network from the comma-separated
// -allow-route and -allow-address lists. Addresses are required. A route
// of ::/0 allows the default route only.
func RoutePolicy(routes, addresses string) (netconfig.RoutePolicy, error) {
	allowedAddresses, err := ParsePrefixes("-allow-address", addresses)
	if err != nil {
		return netconfig.RoutePolicy{}, err
	}
	if len(allowedAddresses) == 0 {
		return netconfig.RoutePolicy{}, errors.New("-allow-address or MASQUE_ALLOWED_ADDRESSES is required")
	}
	allowedRoutes, err := ParsePrefixes("-allow-route", routes)
	if err != nil {
		return netconfig.RoutePolicy{}, err
	}
	policy := netconfig.RoutePolicy{AllowedAddressPrefixes: allowedAddresses}
	for _, prefix := range allowedRoutes {
		if prefix.Bits() == 0 {
			policy.AllowDefaultRoute = true
			continue
		}
		policy.AllowedPrefixes = append(policy.AllowedPrefixes, prefix)
	}
	return policy, nil
}

// ParsePrefixes parses a comma-separated list of canonical IPv6 prefixes.
// flagName names the flag in errors.
func ParsePrefixes(flagName, list string) ([]netip.Prefix, error) {
	if strings.TrimSpace(list) == "" {
		return nil, nil
	}
	var prefixes []netip.Prefix
	for _, value := range strings.Split(list, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil || !prefix.Addr().Is6() || prefix.Addr().Is4In6() || prefix != prefix.Masked() {
			return nil, fmt.Errorf("%s: %q must be a canonical IPv6 prefix", flagName, value)
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}
