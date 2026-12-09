// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package tun

import (
	wgtun "golang.zx2c4.com/wireguard/tun"

	"go.datum.net/connect-go"
)

func createTUN(name string, mtu int) (connect.Device, error) {
	return wgtun.CreateTUN(name, mtu)
}
