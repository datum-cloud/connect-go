// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netconfig_test

import (
	"errors"
	"log"
	"net/netip"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/netconfig"
)

// ExampleApplyWithPolicy applies each network the client reports to the
// TUN interface. It is idempotent and removes what an earlier network left
// behind, so it is safe to call on every Up and Fallback event. On a
// platform it doesn't support, such as Windows, or inside a macOS
// NetworkExtension, apply the network another way.
func ExampleApplyWithPolicy() {
	var client *connect.Client // from connect.New
	const ifname = "masque0"   // from the device's Name method
	policy := netconfig.RoutePolicy{
		AllowedAddressPrefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:2::/48")},
		AllowedPrefixes:        []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48")},
	}

	var applied connect.Network
	for ev := range client.Events() {
		switch ev.State {
		case connect.StateUp, connect.StateFallback:
			err := netconfig.ApplyWithPolicy(ifname, ev.Network, policy)
			if errors.Is(err, errors.ErrUnsupported) {
				log.Fatal("apply the network with the OS's own VPN framework")
			}
			if err != nil {
				log.Fatal(err)
			}
			applied = ev.Network
		case connect.StateDown:
			if applied.Address.IsValid() {
				if err := netconfig.Clear(ifname, applied); err != nil {
					log.Fatal(err)
				}
				applied = connect.Network{}
			}
		}
	}
}
