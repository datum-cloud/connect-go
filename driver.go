// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect

import "go.datum.net/connect-go/internal/core"

// Device is the host side of a tunnel: a TUN interface, such as one from
// the tun package. It is the wireguard-go library's tun.Device, which reads
// and writes batches at an offset that leaves room for TUN offload headers.
//
// The device belongs to the caller; the client never closes it. When
// [Client.Run] returns, the client has also stopped reading the device, so
// the device can be passed to the next Run without an old read taking the
// first packets the host sends. The client ends its read in progress
// through the first of these the device offers:
//
//   - A method ReadContext(ctx context.Context, bufs [][]byte, sizes []int,
//     offset int) (int, error) that is Read but returns ctx's error,
//     without taking a packet, once ctx ends. A packetio.Device has one,
//     and so does the Wintun device tun.Create returns on Windows.
//   - A method SetReadDeadline(t time.Time) error after which a blocked
//     Read returns an error once t passes, as a net.Conn's does.
//   - A File method returning an *os.File whose SetReadDeadline works,
//     which takes a non-blocking descriptor that Go's runtime polls. Every
//     device from tun.Create or tun.FromFD on Linux, macOS and the BSDs
//     has one. A descriptor-backed device of your own qualifies when it
//     sets the descriptor non-blocking before calling os.NewFile, and its
//     Read reads that file.
//
// A Read that returns packets as it is ended, because it took them just as
// ctx ended or the deadline passed, loses none: the client keeps them, and
// the next Run on the same device sends them first.
//
// For the last two the client sets a read deadline in the past to end the
// Read, waits for the Read to return, and clears the deadline. Starting a
// run clears any read deadline already set on the device.
//
// The client waits at most about a second for the Read to end, then lets
// Run return anyway, leaving a deadline it set for the next run to clear.
// A device whose Read ends as above, as every device from the tun package
// does, returns well within that. The wait runs out only for a device that
// offers one of these without honoring it: a ReadContext that doesn't
// return once ctx ends, or a File other than the descriptor its Read reads
// from. Then the old Read outlives Run as if the device offered nothing:
// make the device end its Read as described, or treat it as one that
// can't.
//
// A device with none of these, such as one made by wireguard-go's own
// tun.CreateTUN on Windows, can't have its Read ended. Run still returns
// at once, but its reader stays in that Read until the device delivers a
// packet, which the reader drops, or is closed. To reuse such a device,
// expect to lose that first packet, or close it and open a new one.
type Device = core.Device

// Path is how a tunnel reached the provider: its transport path, "h3" or
// "h2" for MASQUE, and whether it is a fallback because the preferred path
// failed or was skipped.
type Path = core.Path

// Network is what the provider assigned, for the caller to apply to the
// OS: the client's delegated IPv6 prefix, such as a /96, the address it
// sends from, the routes it may reach through the tunnel, and the inner
// packet size to configure on the device.
type Network = core.Network

// IncompatibleContractError is the error of a session whose contract version
// the provider refused. It matches [ErrIncompatibleContract] and carries the
// versions the provider supports.
type IncompatibleContractError = core.IncompatibleContractError

// Error kinds. Test for them with errors.Is.
var (
	// ErrCredentialRefused means the provider refused the credential. The
	// Client refetches it once and connects again.
	ErrCredentialRefused = core.ErrCredentialRefused
	// ErrRevoked means the credential stays refused: a fresh one was
	// refused too, or the source returned the same one. Client.Run returns
	// an error wrapping it and stops.
	ErrRevoked = core.ErrRevoked
	// ErrReplaced means another client took over this connector: the
	// provider ended the session with SESSION_END reason 1. Client.Run
	// returns an error wrapping it and stops rather than fight for the
	// connector.
	ErrReplaced = core.ErrReplaced
	// ErrIncompatibleContract means the provider doesn't support the
	// contract version this SDK meets, [ContractVersion]. Client.Run
	// returns an error wrapping it and stops. Use errors.As with an
	// [*IncompatibleContractError] for the versions the provider supports.
	ErrIncompatibleContract = core.ErrIncompatibleContract
	// ErrNoAssignment means the provider admitted the session but assigned
	// no IPv6 address. The Client retries with backoff, reporting it in the
	// Down event.
	ErrNoAssignment = core.ErrNoAssignment
	// ErrProviderStatus is wrapped by the error of a session the provider
	// refused with an HTTP status no other kind covers, such as a 404 for
	// a configuration problem. The Client retries with backoff, reporting
	// it in the Down event.
	ErrProviderStatus = core.ErrProviderStatus
	// ErrNetworkChanged is wrapped by the error of the Down event that
	// [Client.NetworkChanged] causes when it ends a tunnel. The Client
	// reconnects at once; Run does not return it.
	ErrNetworkChanged = core.ErrNetworkChanged
	// ErrInvalidConfig is wrapped by every error [New] returns: the
	// configuration is incomplete or malformed. masque.Dial returns it
	// too. It is reported when the client is created and never retried.
	ErrInvalidConfig = core.ErrInvalidConfig
)
