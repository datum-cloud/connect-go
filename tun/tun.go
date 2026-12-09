// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Package tun opens a connect.Device backed by a TUN interface, using
// wireguard-go's tun package (MIT). Outside Windows the device is
// wireguard-go's own tun.Device, so a connect.Client can use it as is.
//
// Create works wherever wireguard-go supports TUN interfaces: Linux, macOS
// (utun), Windows (Wintun), FreeBSD and OpenBSD. FromFD is not available on
// Windows, which has no TUN file descriptors; there it returns an error
// wrapping errors.ErrUnsupported.
//
// Every device from Create or FromFD lets a client end its read of the
// device when its Run returns, so the open device can be passed to the
// next Run without an old read taking its first packets. Outside Windows,
// the device is on a non-blocking descriptor whose File supports read
// deadlines. On Windows, Create returns a Wintun device of this SDK's own,
// adapted from wireguard-go's: it reads and writes the Wintun session as
// wireguard-go's does, has the same LUID method, and adds a ReadContext
// method whose read ends, without taking a packet, once its context ends.
// It has no File. See connect.Device.
package tun

import (
	"fmt"

	"go.datum.net/connect-go"
)

// Create creates a TUN interface named name with the given MTU. On Linux it
// needs CAP_NET_ADMIN and /dev/net/tun; on macOS the name must be "utun" or
// "utunN". The device's Name method returns the interface name, for
// applying network config to it.
func Create(name string, mtu int) (connect.Device, error) {
	dev, err := createTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("tun: create %s: %w", name, err)
	}
	return dev, nil
}
