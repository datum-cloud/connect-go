// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package tun

import (
	"fmt"

	"golang.zx2c4.com/wintun"
	wgtun "golang.zx2c4.com/wireguard/tun"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/internal/wintundev"
)

// ringCapacity is the Wintun session's ring size, wireguard-go's: 8 MiB.
const ringCapacity = 0x800000

// createTUN creates or reuses the Wintun adapter named name, as
// wireguard-go's CreateTUN does, honoring its WintunTunnelType and
// WintunStaticRequestedGUID, and starts a session on it.
func createTUN(name string, mtu int) (connect.Device, error) {
	adapter, err := wintun.CreateAdapter(name, wgtun.WintunTunnelType, wgtun.WintunStaticRequestedGUID)
	if err != nil {
		return nil, fmt.Errorf("Error creating interface: %w", err)
	}
	session, err := adapter.StartSession(ringCapacity)
	if err != nil {
		adapter.Close()
		return nil, fmt.Errorf("Error starting session: %w", err)
	}
	return wintundev.New(adapter, session, name, mtu), nil
}
