// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Package core holds the types that the connect package and the masque
// package share. The connect package re-exports them under the same names,
// so connect.Network and core.Network are one type, and connect.ErrRevoked
// and core.ErrRevoked are one error value.
//
// The types live here, not in connect, because connect builds a client
// from a masque.Config and so imports masque. masque imports core instead
// of connect, which keeps the import graph acyclic.
//
// New error kinds that the masque package returns, such as the
// IncompatibleContract kind, are declared here and re-exported by connect.
package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

// Credential is what the client authenticates with: a [BearerToken]. The
// set is closed.
type Credential interface {
	// equal reports whether c is the same credential, so the client can
	// tell a rotated credential from the one that was just refused.
	equal(c Credential) bool
}

// Equal reports whether a and b are the same credential.
func Equal(a, b Credential) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.equal(b)
}

// CredentialSource supplies the credential for each connection attempt.
// The client asks again after a credential is refused, so a source that
// rereads a file or a keychain picks up a rotated credential.
type CredentialSource interface {
	Credential(ctx context.Context) (Credential, error)
}

// BearerToken is a credential sent as an HTTP bearer token.
type BearerToken string

func (t BearerToken) equal(c Credential) bool {
	o, ok := c.(BearerToken)
	return ok && o == t
}

// Device is the host side of a tunnel: a TUN interface. It is the
// wireguard-go library's tun.Device, which reads and writes batches at an
// offset that leaves room for TUN offload headers.
type Device = tun.Device

// Driver runs the tunnel for a client. Run connects once, reports the
// network it was assigned through r, and forwards packets between the
// tunnel and dev until the tunnel ends or ctx is done.
//
// Run returns an error wrapping [ErrCredentialRefused] when the provider
// refused cred, [ErrRevoked] or [ErrReplaced] when it must not be retried,
// and any other error for a failure the client retries with backoff.
//
// Release stops the driver's device reader once the client's Run has
// returned. It leaves the device open and the driver usable by a later
// Run.
type Driver interface {
	Run(ctx context.Context, dev Device, cred Credential, r Reporter) error
	Release()
}

// Reporter is how a Driver tells the client what happened during Run.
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

// Path is how a tunnel reached the provider.
type Path struct {
	// Transport names it: "h3" or "h2".
	Transport string
	// Fallback is true when the preferred path failed, or was skipped, and
	// this one was used instead.
	Fallback bool
}

// Network is what the provider assigned, for the caller to apply to the
// OS.
type Network struct {
	// Prefix is the client's delegated IPv6 prefix, such as a /96.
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
	// ErrCredentialRefused means the provider refused the credential. The
	// client refetches it once and runs the tunnel again.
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
	// Client.NetworkChanged causes when it ends a tunnel. The client
	// reconnects at once; Run does not return it.
	ErrNetworkChanged = errors.New("connect: host network changed")
	// ErrInvalidConfig is wrapped by every error that creating a client,
	// or dialing a MASQUE session, returns for a configuration that is
	// incomplete or malformed. It is never retried.
	ErrInvalidConfig = errors.New("connect: invalid configuration")
)

// InvalidConfig returns an error wrapping [ErrInvalidConfig] with a
// description of the problem.
func InvalidConfig(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidConfig, fmt.Sprintf(format, args...))
}

// NewDriverFunc builds the MASQUE driver from a masque.Config, passed as
// any because core can't import masque.
type NewDriverFunc func(cfg any) (Driver, error)

var (
	driverMu  sync.Mutex
	newDriver NewDriverFunc
)

// RegisterDriver records the MASQUE driver's constructor. The masque
// package calls it when it loads; connect imports masque, so it always has
// by the time connect.New runs.
func RegisterDriver(f NewDriverFunc) {
	driverMu.Lock()
	defer driverMu.Unlock()
	newDriver = f
}

// NewDriver builds the MASQUE driver from cfg, a masque.Config.
func NewDriver(cfg any) (Driver, error) {
	driverMu.Lock()
	f := newDriver
	driverMu.Unlock()
	if f == nil {
		return nil, errors.New("connect: the masque package is not linked in")
	}
	return f(cfg)
}
