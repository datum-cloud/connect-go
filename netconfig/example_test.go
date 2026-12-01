// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netconfig_test

import (
	"errors"
	"log"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/netconfig"
)

// ExampleApply applies each network the client reports to the TUN
// interface. Apply is idempotent and removes what an earlier network left
// behind, so it is safe to call on every Up and Fallback event. On a
// platform it doesn't support, apply the network another way, such as
// through NetworkExtension on macOS.
func ExampleApply() {
	var client *connect.Client // from connect.New
	const ifname = "masque0"   // from the device's Name method

	for ev := range client.Events() {
		if ev.State != connect.StateUp && ev.State != connect.StateFallback {
			continue
		}
		err := netconfig.Apply(ifname, ev.Network)
		if errors.Is(err, errors.ErrUnsupported) {
			log.Fatal("apply the network with the OS's own VPN framework")
		}
		if err != nil {
			log.Print(err)
		}
	}
}
