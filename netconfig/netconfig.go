// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package netconfig

import (
	"errors"
	"sync"

	"go.datum.net/connect-go"
)

// Apply configures a dedicated tunnel interface with a locally trusted
// address. Use [ApplyWithPolicy] for a provider assignment and its routes.
// If a change fails, Apply reverses the changes it has made, as
// [ApplyWithPolicy] does.
func Apply(ifname string, nw connect.Network) error {
	if err := validateAddress(nw.Address); err != nil {
		return err
	}
	if err := validateMTU(nw.MTU); err != nil {
		return err
	}
	if len(nw.Routes) != 0 {
		return errors.New("netconfig: use ApplyWithPolicy to authorize routes")
	}
	return apply(ifname, nw)
}

// applyMu serializes the read and reconcile operations within this process.
var applyMu sync.Mutex

// ApplyWithPolicy configures a dedicated tunnel interface with the supplied
// MTU, client address, and approved routes. It reconciles its own routes and
// removes global IPv6 addresses on that interface left by previous assignments.
// It refuses to install a route whose destination already has a route
// owned by another interface or route manager: on Linux one in the main
// table, on macOS an unscoped one.
//
// The assignment and each advertised route must pass policy before the
// interface is changed. When nw.Prefix is omitted, the assignment is nw.Address/128.
//
// If a change fails, ApplyWithPolicy reverses the changes it has already
// made, newest first, so the interface keeps its earlier configuration. It
// returns the failure joined with any error from reversing a change.
func ApplyWithPolicy(ifname string, nw connect.Network, policy RoutePolicy) error {
	if err := policy.Check(nw); err != nil {
		return err
	}
	return apply(ifname, nw)
}

// Clear removes every route this package owns on the dedicated tunnel
// interface, whichever network installed it and not only nw's routes, and
// nw's address, which should be that of the last successfully applied
// network. It succeeds if the configuration or interface has already been
// removed.
func Clear(ifname string, nw connect.Network) error {
	if err := validateAddress(nw.Address); err != nil {
		return err
	}
	return clearNetwork(ifname, nw)
}
