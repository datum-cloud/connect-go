// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package tun

import (
	"fmt"
	"os"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"go.datum.net/connect-go"
)

// FromFD wraps a TUN file descriptor that an OS VPN framework handed over,
// such as the utun descriptor of a macOS NetworkExtension.
func FromFD(fd int, mtu int) (connect.Device, error) {
	dev, err := wgtun.CreateTUNFromFile(os.NewFile(uintptr(fd), "tun"), mtu)
	if err != nil {
		return nil, fmt.Errorf("tun: from fd %d: %w", fd, err)
	}
	return dev, nil
}
