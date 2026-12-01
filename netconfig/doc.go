// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Package netconfig applies a connect.Network to a network interface: MTU,
// address and routes. It is the only package in this module that changes
// OS state, and it is optional; an app can apply the network itself, or
// hand it to an OS VPN framework such as macOS NetworkExtension.
//
// Apply is implemented on Linux. On every other platform it returns an
// error wrapping errors.ErrUnsupported, so the package still builds there.
package netconfig
