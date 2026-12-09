// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin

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
	return ApplyWithPolicy(ifname, nw, RoutePolicy{})
}

// ApplyWithPolicy returns an error wrapping errors.ErrUnsupported on this platform.
func ApplyWithPolicy(ifname string, nw connect.Network, policy RoutePolicy) error {
	return fmt.Errorf("netconfig: applying a network on %s: %w", runtime.GOOS, errors.ErrUnsupported)
}

// Clear returns an error wrapping errors.ErrUnsupported on this platform.
func Clear(ifname string, nw connect.Network) error {
	return fmt.Errorf("netconfig: clearing a network on %s: %w", runtime.GOOS, errors.ErrUnsupported)
}
