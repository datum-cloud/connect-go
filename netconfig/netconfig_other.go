// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package netconfig

import (
	"errors"
	"fmt"
	"runtime"

	"go.datum.net/connect-go"
)

// Apply is not implemented on this platform. It returns an error wrapping
// errors.ErrUnsupported.
func Apply(ifname string, nw connect.Network) error {
	return fmt.Errorf("netconfig: applying a network on %s: %w", runtime.GOOS, errors.ErrUnsupported)
}
