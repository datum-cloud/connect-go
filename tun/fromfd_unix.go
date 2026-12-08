// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package tun

import (
	"fmt"
	"os"
	"syscall"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"go.datum.net/connect-go"
)

// FromFD wraps a TUN file descriptor that an OS VPN framework handed over,
// such as the utun descriptor of a macOS NetworkExtension. The device owns
// fd from then on and closes it on Close.
//
// FromFD makes fd non-blocking, which affects every copy of the
// descriptor, so that Go's runtime polls it and the device's File supports
// read deadlines. A client ends its read of the device through them when
// its Run returns.
func FromFD(fd int, mtu int) (connect.Device, error) {
	// os.NewFile polls only a descriptor that is already non-blocking.
	if err := syscall.SetNonblock(fd, true); err != nil {
		return nil, fmt.Errorf("tun: from fd %d: set non-blocking: %w", fd, err)
	}
	dev, err := wgtun.CreateTUNFromFile(os.NewFile(uintptr(fd), "tun"), mtu)
	if err != nil {
		return nil, fmt.Errorf("tun: from fd %d: %w", fd, err)
	}
	return dev, nil
}
