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
	"time"

	connect "go.datum.net/connect-go/internal/core"
)

// Session is one open CONNECT-IP tunnel.
type Session interface {
	// ReadPacket reads one IP packet from the provider.
	ReadPacket(b []byte) (int, error)
	// WritePacket sends one IP packet to the provider. A non-nil icmp is an
	// ICMP error to deliver back to the packet's sender.
	WritePacket(b []byte) (icmp []byte, err error)
	// Network is the assignment the provider made for this session.
	Network() connect.Network
	// Transport is how this session reached the provider.
	Transport() Transport
	// Close ends the session.
	Close() error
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

// networkFrom builds a Network from an assigned prefix and routes. The
// client sends from the first address after the prefix's own.
func networkFrom(prefix netip.Prefix, routes []netip.Prefix, mtu int) (connect.Network, error) {
	if !prefix.Addr().Is6() {
		return connect.Network{}, fmt.Errorf("masque: provider assigned %s, want an IPv6 prefix", prefix)
	}
	prefix = prefix.Masked()
	addr := prefix.Addr()
	if prefix.Bits() < 128 {
		addr = addr.Next()
	}
	return connect.Network{Prefix: prefix, Address: addr, Routes: routes, MTU: mtu}, nil
}
