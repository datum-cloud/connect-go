// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	connect "go.datum.net/connect-go/internal/core"
)

// h3Session is a CONNECT-IP tunnel over HTTP/3, carrying packets in HTTP
// Datagrams.
type h3Session struct {
	conn    *connectip.Conn
	qconn   *quic.Conn
	ctx     context.Context
	cancel  context.CancelCauseFunc
	network connect.Network // Routes is guarded by rmu once the session is dialed

	rmu        sync.RWMutex
	ranges     []ipRange
	routesSeen bool          // whether the provider has advertised routes yet
	reported   bool          // the network was fixed after the route grace period
	lateRoutes chan struct{} // closed when routes arrive after the network was reported

	closeOnce sync.Once
	closeErr  error
}

// h3QUICConfig is the QUIC configuration of an HTTP/3 session. The
// keep-alive holds an idle session open, and the idle timeout ends one
// whose provider has gone silent.
func h3QUICConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams:   true,
		InitialPacketSize: 1350,
		KeepAlivePeriod:   10 * time.Second,
		MaxIdleTimeout:    30 * time.Second,
	}
}

func dialH3(ctx context.Context, cfg Config, credential string) (Session, error) {
	tmpl, err := cfg.template()
	if err != nil {
		return nil, fmt.Errorf("masque: URI template: %w", err)
	}
	dialCtx, cancelDial := context.WithTimeout(ctx, cfg.DialTimeout)
	defer cancelDial()
	qconn, err := quic.DialAddr(dialCtx, cfg.Endpoint, cfg.tlsConfig(http3.NextProtoH3), h3QUICConfig())
	if err != nil {
		return nil, fmt.Errorf("masque: QUIC dial %s: %w", cfg.Endpoint, err)
	}
	cc, err := (&connectip.Transport{}).NewClientConn(qconn)
	if err != nil {
		_ = qconn.CloseWithError(0, "")
		return nil, fmt.Errorf("masque: %w", err)
	}

	// The request context lives as long as the session, not the dial.
	sessCtx, cancel := context.WithCancelCause(ctx)
	req, err := connectip.NewRequest(sessCtx, tmpl)
	if err != nil {
		cancel(err)
		_ = qconn.CloseWithError(0, "")
		return nil, fmt.Errorf("masque: request: %w", err)
	}
	req.Header().Set("Authorization", "Bearer "+credential)
	req.Header().Set("Galactic-VPC", cfg.VPC)

	// DialTimeout bounds the request too: waiting for the provider's
	// settings and response. Only the dial's deadline ends it, not the
	// session's lifetime, so the hook is stopped once the response is in.
	stopBound := context.AfterFunc(dialCtx, func() {
		cancel(dialCtx.Err())
		_ = qconn.CloseWithError(0, "")
	})
	conn, rsp, err := cc.Dial(req)
	timedOut := !stopBound()
	if err == nil && timedOut {
		_ = conn.Close()
		err = dialCtx.Err()
	}
	if err != nil {
		cancel(err)
		_ = qconn.CloseWithError(0, "")
		if rsp != nil && rsp.StatusCode >= 300 {
			return nil, &StatusError{Transport: TransportH3, Code: rsp.StatusCode}
		}
		if timedOut && ctx.Err() == nil {
			return nil, fmt.Errorf("masque: CONNECT-IP over HTTP/3: no response within %s: %w", cfg.DialTimeout, dialCtx.Err())
		}
		return nil, fmt.Errorf("masque: CONNECT-IP over HTTP/3: %w", err)
	}

	s := &h3Session{conn: conn, qconn: qconn, ctx: sessCtx, cancel: cancel, lateRoutes: make(chan struct{})}
	if err := s.awaitNetwork(cfg.AssignmentPolicy); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// awaitNetwork waits for the address assignment, then briefly for the
// routes, which the provider sends right after it.
func (s *h3Session) awaitNetwork(policy *AssignmentPolicy) error {
	actx, cancel := context.WithTimeout(s.ctx, assignmentWait)
	defer cancel()
	assigned, err := s.conn.ReceiveAddressAssignment(actx)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNoAssignment, err)
	}
	var prefix netip.Prefix
	for _, a := range assigned {
		if !a.Rejected() && a.IPPrefix.Addr().Is6() && !a.IPPrefix.Addr().Is4In6() {
			prefix = a.IPPrefix
			break
		}
	}
	if !prefix.IsValid() {
		return ErrNoAssignment
	}
	s.network, err = networkFromAssignment(prefix, policy)
	if err != nil {
		return err
	}

	go s.watchAssignments(assigned)
	rctx, rcancel := context.WithTimeout(s.ctx, routeGrace)
	defer rcancel()
	got, err := s.conn.Routes(rctx)
	if cause := context.Cause(s.ctx); cause != nil {
		return cause
	}
	late := errors.Is(err, context.DeadlineExceeded)
	if err != nil && !late {
		return fmt.Errorf("masque: routes: %w", err)
	}
	if !late {
		// The initial advertisement arrived within the grace period.
		if err := s.acceptRoutes(got); err != nil {
			return err
		}
		s.network.Routes, _ = rangesToPrefixes(s.ranges)
	}
	// After the grace period the network starts with no routes. The first
	// advertisement that arrives later is still the initial one: watchRoutes
	// adds it to the network rather than ending the session.
	s.rmu.Lock()
	s.reported = true
	s.rmu.Unlock()
	go s.watchRoutes()
	return context.Cause(s.ctx)
}

// acceptRoutes records the first advertisement and compares each later one
// with it. A changed advertisement requires a new session. A first
// advertisement after the grace period is added to the reported network and
// announced on lateRoutes.
func (s *h3Session) acceptRoutes(got []connectip.IPRoute) error {
	if len(got) > maxRoutePrefixes {
		return errRouteBudget
	}
	ranges := make([]ipRange, 0, len(got))
	for _, r := range got {
		ranges = append(ranges, ipRange{start: r.StartIP, end: r.EndIP, proto: r.IPProtocol})
	}
	routes, err := rangesToPrefixes(ranges)
	if err != nil {
		return err
	}
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if s.routesSeen {
		if !slices.Equal(s.ranges, ranges) {
			return errNetworkChanged
		}
		return nil
	}
	s.routesSeen = true
	s.ranges = ranges
	if s.reported {
		s.network.Routes = routes
		close(s.lateRoutes)
	}
	return nil
}

func (s *h3Session) watchAssignments(initial []connectip.AssignedAddress) {
	for {
		assigned, err := s.conn.ReceiveAddressAssignment(s.ctx)
		if err != nil {
			_ = s.close(err)
			return
		}
		if !slices.Equal(initial, assigned) {
			_ = s.close(errNetworkChanged)
			return
		}
	}
}

func (s *h3Session) watchRoutes() {
	for {
		routes, err := s.conn.Routes(s.ctx)
		if err != nil {
			_ = s.close(err)
			return
		}
		if err := s.acceptRoutes(routes); err != nil {
			_ = s.close(err)
			return
		}
	}
}

func (s *h3Session) ReadPacket(b []byte) (int, error) {
	if err := context.Cause(s.ctx); err != nil {
		return 0, err
	}
	if len(b) < ipv6HeaderLen {
		return 0, io.ErrShortBuffer
	}
	for {
		n, err := s.conn.ReadPacket(b)
		if cause := context.Cause(s.ctx); cause != nil {
			return 0, cause
		}
		if err != nil {
			return 0, err
		}
		// The dependency validates against the latest assignment. Also enforce
		// the prefix advertised to the device until a watcher ends the session.
		if validInboundIPv6(b[:n], s.network.Prefix) {
			return n, nil
		}
		// The dependency can truncate a valid packet when copying into b.
		if n == len(b) && b[0]>>4 == 6 && ipv6HeaderLen+int(binary.BigEndian.Uint16(b[4:6])) > n &&
			s.network.Prefix.Contains(netip.AddrFrom16([16]byte(b[24:40]))) {
			return 0, io.ErrShortBuffer
		}
	}
}

func (s *h3Session) WritePacket(b []byte) ([]byte, error) {
	if err := context.Cause(s.ctx); err != nil {
		return nil, err
	}
	// The dependency enforces the latest route authorization. Also honor the
	// original route policy until the network change ends this session.
	s.rmu.RLock()
	ranges := s.ranges
	s.rmu.RUnlock()
	if !sourcedFrom(b, s.network.Prefix) || !allowedOutboundIPv6(b, ranges) {
		return nil, nil
	}
	return s.conn.WritePacket(b)
}

func (s *h3Session) Network() connect.Network {
	s.rmu.RLock()
	defer s.rmu.RUnlock()
	return s.network
}

func (s *h3Session) networkUpdates() <-chan struct{} { return s.lateRoutes }

func (s *h3Session) Transport() Transport { return TransportH3 }

func (s *h3Session) Close() error {
	return s.close(net.ErrClosed)
}

func (s *h3Session) close(cause error) error {
	s.closeOnce.Do(func() {
		s.cancel(cause)
		s.closeErr = s.conn.Close()
		_ = s.qconn.CloseWithError(0, "")
	})
	return s.closeErr
}
