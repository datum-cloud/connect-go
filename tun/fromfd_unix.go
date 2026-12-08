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
	f, err := pollableFile(fd)
	if err != nil {
		return nil, fmt.Errorf("tun: from fd %d: %w", fd, err)
	}
	dev, err := wgtun.CreateTUNFromFile(f, mtu)
	if err != nil {
		return nil, fmt.Errorf("tun: from fd %d: %w", fd, err)
	}
	return dev, nil
}

// pollableFile makes fd non-blocking and wraps it in an *os.File. os.NewFile
// hands only a descriptor that is already non-blocking to Go's runtime
// poller, and only a polled file supports read deadlines.
func pollableFile(fd int) (*os.File, error) {
	if err := syscall.SetNonblock(fd, true); err != nil {
		return nil, fmt.Errorf("set non-blocking: %w", err)
	}
	return os.NewFile(uintptr(fd), "tun"), nil
}
