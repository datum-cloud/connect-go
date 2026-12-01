// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package tun

import (
	"errors"

	"go.datum.net/connect-go"
)

// FromFD is not available on Windows, which has no TUN file descriptors. It
// returns an error wrapping errors.ErrUnsupported; use Create.
func FromFD(fd int, mtu int) (connect.Device, error) {
	return nil, errors.Join(errors.New("tun: FromFD on windows"), errors.ErrUnsupported)
}
