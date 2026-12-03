// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"time"

	connect "go.datum.net/connect-go/internal/core"
)

// Session is one open CONNECT-IP tunnel.
type Session interface {
	// ReadPacket reads one IP packet from the provider. It returns
	// io.ErrShortBuffer when the packet does not fit in b.
	ReadPacket(b []byte) (int, error)
	// WritePacket sends one IP packet to the provider. A non-nil icmp is an
	// ICMP error to deliver back to the packet's sender.
	WritePacket(b []byte) (icmp []byte, err error)
	// Network is the assignment the provider made for this session. A
	// change to the provider's address assignment or routes ends the session.
	// When the provider's first routes arrive after Dial has returned, they
	// are added once, and a later call returns them.
	Network() connect.Network
	// Transport is how this session reached the provider.
	Transport() Transport
	// Close ends the session.
	Close() error
}

// networkUpdater is a Session that can add its first routes after Dial
// returned. networkUpdates closes when it does.
type networkUpdater interface {
	networkUpdates() <-chan struct{}
}

// networkUpdates returns the channel that closes when s adds late routes to
// its network, or nil when s never does.
func networkUpdates(s Session) <-chan struct{} {
	if u, ok := s.(networkUpdater); ok {
		return u.networkUpdates()
	}
	return nil
}

// StatusError is a request the provider refused.
type StatusError struct {
	Transport Transport
	Code      int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("masque: provider refused the %s request: %d %s", e.Transport, e.Code, http.StatusText(e.Code))
}

// ErrNoAssignment means the provider admitted the request but assigned no
// address in time.
var ErrNoAssignment = errors.New("masque: no address assignment from the provider")

var errNetworkChanged = errors.New("masque: provider changed the tunnel address assignment or routes")

// assignmentWait bounds how long a session waits for ADDRESS_ASSIGN, and
// routeGrace how much longer it waits for ROUTE_ADVERTISEMENT after that.
const (
	assignmentWait = 10 * time.Second
	routeGrace     = 2 * time.Second
)

// Dial opens one session over transport, which must be TransportH3 or
// TransportH2, with token as the bearer credential. Most callers use a
// connect.Client instead, which adds fallback, credential refresh and
// reconnects. A configuration error wraps connect.ErrInvalidConfig.
//
// Dial rejects advertisements with more than 1024 address ranges or
// advertisements whose ranges expand to more than 1024 IPv6 prefixes.
func Dial(ctx context.Context, cfg Config, transport Transport, token string) (Session, error) {
	cfg, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	switch transport {
	case TransportH3:
		return dialH3(ctx, cfg, token)
	case TransportH2:
		return dialH2(ctx, cfg, token)
	default:
		return nil, fmt.Errorf("masque: Dial needs h3 or h2, not %q", transport)
	}
}

func validAssignmentPrefix(prefix netip.Prefix) bool {
	return prefix.IsValid() && prefix == prefix.Masked() && prefix.Addr().Is6() && !prefix.Addr().Is4In6()
}

// networkFromAssignment checks the whole assigned prefix before deriving the
// client address. The client sends from the first address after the prefix's own.
func networkFromAssignment(prefix netip.Prefix, policy *AssignmentPolicy) (connect.Network, error) {
	if !validAssignmentPrefix(prefix) {
		return connect.Network{}, fmt.Errorf("masque: provider assigned %s, want a canonical IPv6 prefix", prefix)
	}
	if policy != nil && !slices.ContainsFunc(policy.AllowedPrefixes, func(p netip.Prefix) bool {
		return p.Bits() <= prefix.Bits() && p.Contains(prefix.Addr())
	}) {
		return connect.Network{}, fmt.Errorf("masque: assigned prefix %s is outside the assignment policy", prefix)
	}
	addr := prefix.Addr()
	if prefix.Bits() < 128 {
		addr = addr.Next()
	}
	if !addr.IsGlobalUnicast() {
		return connect.Network{}, fmt.Errorf("masque: provider assigned %s, want an IPv6 unicast address", prefix)
	}
	return connect.Network{Prefix: prefix, Address: addr, MTU: InnerMTU}, nil
}
