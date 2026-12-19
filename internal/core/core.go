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
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// ContractVersion is the Datum Connect SDK contract version this SDK meets.
// The connect package re-exports it.
const ContractVersion = "0.3"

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

// AudienceSource is implemented by a CredentialSource whose credentials
// name the gateway they are meant for. The client calls CredentialFor in
// place of Credential, for every attempt and every refetch, and a driver
// that dials again during a run gets its credential the same way.
// audience is the host of the configured authority, in lowercase and
// without a port.
type AudienceSource interface {
	CredentialSource
	CredentialFor(ctx context.Context, audience string) (Credential, error)
}

// KeySource is implemented by an AudienceSource that signs a new credential
// with a key for every attempt, such as a Connector key. A provider may
// learn of a newly authorized key only some time after it was authorized,
// so the client treats the source's refusals differently from those of
// other sources:
//
//   - a 401 before the tunnel came up is retried with a new credential,
//     after waits of 1, 2, 4 and then 8 seconds, until Propagation after the
//     first 401 since the client started or a tunnel last came up. A 401 at
//     or after that deadline revokes the credential;
//   - a 403 revokes the credential at once, whether it refused the attempt's
//     session or a move's new session.
//
// The client is created only when the host of its authority is a name, not
// an IP address, and its VPC is the source's.
type KeySource interface {
	AudienceSource
	// VPC is the VPC the key is authorized for, as namespace/name.
	VPC() string
	// Propagation is how long after the first 401 the client keeps
	// retrying. It must be positive.
	Propagation() time.Duration
}

// RefusalPolicy is implemented by a Reporter whose credential source treats
// some refusals as final, as a KeySource does a 403. A driver that keeps a
// tunnel up when a move's new session refuses the credential asks
// FinalRefusal with the HTTP status, and when it reports true ends Run with
// an error wrapping [ErrCredentialRefused] instead.
type RefusalPolicy interface {
	FinalRefusal(status int) bool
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
//
// A driver ends its reads of a device when its run ends, through the first
// of these the device offers: a method ReadContext(ctx, bufs, sizes,
// offset) that returns ctx's error once ctx ends, a method
// SetReadDeadline(time.Time) error, or a File whose read deadline can be
// set, which takes a non-blocking descriptor. A device with none of them
// is read until its current Read returns.
type Device = tun.Device

// Driver runs the tunnel for a client. Run connects once, reports the
// network it was assigned through r, and forwards packets between the
// tunnel and dev until the tunnel ends or ctx is done. clientID is the
// client's galactic-client-id, the same for every Run of one client.
//
// Run returns an error wrapping [ErrCredentialRefused] when the provider
// refused cred, [ErrIncompatibleContract] when it refused the contract
// version, a [*SessionEndedError] when the provider ended the session on
// purpose, and any other error for a failure the client retries with
// backoff, such as [ErrNoAssignment] or [ErrProviderStatus].
//
// An error in that last group may carry the delay the provider asked for
// before the next attempt, such as a 503's Retry-After, through a method
// RetryAfter() time.Duration. The client then waits the longer of that
// delay and its backoff, capped at the backoff's maximum.
//
// Release stops the driver's device reader once the client's Run has
// returned. It leaves the device open and the driver usable by a later
// Run. For a device whose Read can be ended, as [Device] describes,
// Release returns only once the reader has stopped reading.
//
// A driver may also implement [NetworkChanger], which the client calls when
// the host's network changed.
type Driver interface {
	Run(ctx context.Context, dev Device, cred Credential, clientID string, r Reporter) error
	Release()
}

// NetworkChanger is implemented by a Driver that remembers what it learned
// about the host's network across Runs, such as a path to skip for a while.
// The client calls NetworkChanged when it acts on a host network change,
// before the next Run, so the driver can forget it.
type NetworkChanger interface {
	NetworkChanged()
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
	// Dropped counts one packet the driver did not forward: a device
	// packet from outside the assigned prefix or to a destination outside
	// the routes, a received packet to an address outside the prefix, or
	// one the transport's own rules drop.
	Dropped()
	// Logger is where the driver logs.
	Logger() *slog.Logger
}

// CredentialFetcher is implemented by a Reporter that can supply a fresh
// credential during Run. A driver that dials again while a tunnel is up,
// such as to move back to a preferred path, asks it for the credential each
// time, so a short-lived credential that expired since Run began is not
// sent. The client's Reporter asks its CredentialSource. A driver whose
// Reporter doesn't implement it uses the credential Run was given.
type CredentialFetcher interface {
	Credential(ctx context.Context) (Credential, error)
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
	// ErrIncompatibleContract means the provider doesn't support the
	// contract version this SDK meets. It is wrapped by an
	// [*IncompatibleContractError], which carries the versions the provider
	// supports. Client.Run returns an error wrapping it and stops.
	ErrIncompatibleContract = errors.New("connect: the provider doesn't support this SDK's contract version")
	// ErrNoAssignment means the provider admitted the session but assigned
	// no IPv6 address. The client retries with backoff.
	ErrNoAssignment = errors.New("connect: no address assignment from the provider")
	// ErrProviderStatus is wrapped by the error of a session the provider
	// refused with an HTTP status that no other kind covers, such as a 404
	// for a wrong path. The client retries with backoff.
	ErrProviderStatus = errors.New("connect: the provider refused the session")
)

// IncompatibleContractError is the error of a session whose contract
// version the provider refused. It matches [ErrIncompatibleContract].
type IncompatibleContractError struct {
	// Version is the contract version the SDK sent.
	Version string
	// Supported lists the versions the provider supports, as it reported
	// them. It may be empty.
	Supported []string
}

func (e *IncompatibleContractError) Error() string {
	return fmt.Sprintf("%v: sent %q, the provider supports %q", ErrIncompatibleContract, e.Version, e.Supported)
}

// Is reports whether target is [ErrIncompatibleContract].
func (e *IncompatibleContractError) Is(target error) bool { return target == ErrIncompatibleContract }

// Reasons a provider gives for ending a session with SESSION_END.
const (
	// EndNoReason is reason 0: no reason given.
	EndNoReason uint64 = 0
	// EndReplaced is reason 1: another client took over the connector.
	EndReplaced uint64 = 1
	// EndCredential is reason 2: the credential expired or was retired.
	EndCredential uint64 = 2
	// EndNewerSession is reason 3: a newer session of this client took over.
	EndNewerSession uint64 = 3
)

// SessionEndedError is the error of a session the provider ended with a
// SESSION_END capsule that the driver doesn't treat as part of a move. It
// matches [ErrReplaced] for reason 1.
type SessionEndedError struct {
	// Reason is the capsule's reason: one of the End constants, or a value
	// this SDK doesn't know.
	Reason uint64
}

func (e *SessionEndedError) Error() string {
	switch e.Reason {
	case EndReplaced:
		return "connect: the provider ended the session: another client took over the connector"
	case EndCredential:
		return "connect: the provider ended the session: the credential expired or was retired"
	case EndNewerSession:
		return "connect: the provider ended the session: a newer session of this client took over"
	case EndNoReason:
		return "connect: the provider ended the session"
	}
	return fmt.Sprintf("connect: the provider ended the session with unknown reason %d", e.Reason)
}

// Is reports whether target is [ErrReplaced] and the reason is 1.
func (e *SessionEndedError) Is(target error) bool {
	return target == ErrReplaced && e.Reason == EndReplaced
}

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
