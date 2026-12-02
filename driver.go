// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect

import "go.datum.net/connect-go/internal/core"

// Device is the host side of a tunnel: a TUN interface, such as one from
// the tun package. It is the wireguard-go library's tun.Device, which reads
// and writes batches at an offset that leaves room for TUN offload headers.
type Device = core.Device

// Path is how a tunnel reached the provider: its transport, "h3" or "h2",
// and whether it is a fallback because the preferred path failed or was
// skipped.
type Path = core.Path

// Network is what the provider assigned, for the caller to apply to the
// OS: the client's delegated IPv6 prefix, such as a /96, the address it
// sends from, the routes it may reach through the tunnel, and the inner
// packet size to configure on the device.
type Network = core.Network

// Error kinds. Test for them with errors.Is.
var (
	// ErrCredentialRefused means the provider refused the credential. The
	// Client refetches it once and connects again.
	ErrCredentialRefused = core.ErrCredentialRefused
	// ErrRevoked means the credential stays refused: a fresh one was
	// refused too, or the source returned the same one. Client.Run returns
	// an error wrapping it and stops.
	ErrRevoked = core.ErrRevoked
	// ErrReplaced means another session took over this client's identity.
	// Client.Run returns an error wrapping it and stops rather than fight
	// for the session.
	ErrReplaced = core.ErrReplaced
	// ErrNetworkChanged is wrapped by the error of the Down event that
	// [Client.NetworkChanged] causes when it ends a tunnel. The Client
	// reconnects at once; Run does not return it.
	ErrNetworkChanged = core.ErrNetworkChanged
	// ErrInvalidConfig is wrapped by every error [New] returns: the
	// configuration is incomplete or malformed. masque.Dial returns it
	// too. It is reported when the client is created and never retried.
	ErrInvalidConfig = core.ErrInvalidConfig
)
