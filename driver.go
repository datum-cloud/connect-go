// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"
)

// Device is the host side of a tunnel: a TUN interface today, a userspace
// network stack later. It is wireguard-go's tun.Device, so every driver, and
// wireguard-go itself, uses the same device type. It reads and writes
// batches at an offset, which leaves room for TUN offload headers.
type Device = tun.Device

// Driver runs one protocol's tunnel. Run connects once, reports the network
// it was assigned through r, and forwards packets between the tunnel and
// dev until the tunnel ends or ctx is done. A driver that hands the tunnel
// to the OS ignores dev, which may then be nil.
//
// Run returns an error wrapping [ErrCredentialRefused] when the remote end
// refused cred, [ErrRevoked] or [ErrReplaced] when it must not be retried,
// and any other error for a failure the [Client] retries with backoff.
type Driver interface {
	Run(ctx context.Context, dev Device, cred Credential, r Reporter) error
}

// Reporter is how a Driver tells the Client what happened during Run.
//
// Its methods are safe to call concurrently, from any goroutine the driver
// starts, and also shortly after Run returns, as a packet goroutine that
// is still winding down may: the counters still count, and an Up that
// arrives after Run returned is ignored.
type Reporter interface {
	// Up reports that the tunnel is forwarding, with the network it was
	// assigned and the path it took. A driver may call it more than once
	// in a Run, for example when it moves a live tunnel from a fallback
	// path back to the preferred one, or when the provider's first routes
	// arrive after the tunnel came up; each call emits an Up or Fallback
	// event with the current network and path. The backoff's stable
	// session window is measured from the first Up of a Run.
	Up(nw Network, path Path)
	// Sent counts one packet of n bytes sent into the tunnel.
	Sent(n int)
	// Received counts one packet of n bytes delivered to the device.
	Received(n int)
	// Dropped counts one device packet the driver did not send, such as
	// one from outside the assigned prefix.
	Dropped()
	// Logger is where the driver logs.
	Logger() *slog.Logger
}

// Path is how a tunnel reached the remote end.
type Path struct {
	// Transport names it, such as "h3" or "h2" for MASQUE.
	Transport string
	// Fallback is true when the preferred path failed and this one was
	// used instead.
	Fallback bool
}

// Network is what a driver was assigned, for the caller to apply to the
// OS.
type Network struct {
	// Prefix is the client's delegated prefix, such as a MASQUE
	// connector's /96.
	Prefix netip.Prefix
	// Address is the address the client sends from.
	Address netip.Addr
	// Routes are the destinations the client may reach through the tunnel.
	Routes []netip.Prefix
	// MTU is the inner packet size to configure on the device.
	MTU int
}

// String renders the network for logs.
func (n Network) String() string {
	return fmt.Sprintf("prefix=%s address=%s routes=%v mtu=%d", n.Prefix, n.Address, n.Routes, n.MTU)
}

var (
	// ErrCredentialRefused means the remote end refused the credential. The
	// Client refetches it once and runs the driver again.
	ErrCredentialRefused = errors.New("connect: credential refused")
	// ErrRevoked means the credential stays refused: a fresh one was
	// refused too, or the source returned the same one. Client.Run returns
	// an error wrapping it and stops.
	ErrRevoked = errors.New("connect: credential revoked")
	// ErrReplaced means another session took over this client's identity.
	// Client.Run returns an error wrapping it and stops rather than fight
	// for the session.
	ErrReplaced = errors.New("connect: session replaced by another client")
	// ErrNetworkChanged is wrapped by the error of the Down event that
	// [Client.NetworkChanged] causes when it ends a tunnel. The Client
	// reconnects at once; Run does not return it.
	ErrNetworkChanged = errors.New("connect: host network changed")
)
