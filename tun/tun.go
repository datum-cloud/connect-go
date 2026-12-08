// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Package tun opens a connect.Device backed by a TUN interface, using
// wireguard-go's tun package (MIT). The device is wireguard-go's own
// tun.Device, so a connect.Client can use it as is.
//
// Create works wherever wireguard-go supports TUN interfaces: Linux, macOS
// (utun), Windows (Wintun), FreeBSD and OpenBSD. FromFD is not available on
// Windows, which has no TUN file descriptors; there it returns an error
// wrapping errors.ErrUnsupported.
//
// Outside Windows, both return a device on a non-blocking descriptor whose
// File supports read deadlines. That lets a client end its read of the
// device when its Run returns, so the open device can be passed to the
// next Run without an old read taking its first packets. A Wintun device
// on Windows has no File, and a stopped client's read of it lasts until
// the device delivers a packet or is closed; see connect.Device.
package tun

import (
	"fmt"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"go.datum.net/connect-go"
)

// Create creates a TUN interface named name with the given MTU. On Linux it
// needs CAP_NET_ADMIN and /dev/net/tun; on macOS the name must be "utun" or
// "utunN". The device's Name method returns the interface name, for
// applying network config to it.
func Create(name string, mtu int) (connect.Device, error) {
	dev, err := wgtun.CreateTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("tun: create %s: %w", name, err)
	}
	return dev, nil
}
