// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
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
	cancel  context.CancelFunc
	network connect.Network
}

func dialH3(ctx context.Context, cfg Config, credential string) (Session, error) {
	tmpl, err := cfg.template()
	if err != nil {
		return nil, fmt.Errorf("masque: URI template: %w", err)
	}
	dialCtx, cancelDial := context.WithTimeout(ctx, cfg.DialTimeout)
	defer cancelDial()
	qconn, err := quic.DialAddr(dialCtx, cfg.Endpoint, cfg.tlsConfig(http3.NextProtoH3), &quic.Config{
		EnableDatagrams:   true,
		InitialPacketSize: 1350,
		KeepAlivePeriod:   10 * time.Second,
		MaxIdleTimeout:    30 * time.Second,
	})
	if err != nil {
		return nil, fmt.Errorf("masque: QUIC dial %s: %w", cfg.Endpoint, err)
	}
	cc, err := (&connectip.Transport{}).NewClientConn(qconn)
	if err != nil {
		_ = qconn.CloseWithError(0, "")
		return nil, fmt.Errorf("masque: %w", err)
	}

	// The request context lives as long as the session, not the dial.
	sessCtx, cancel := context.WithCancel(ctx)
	req, err := connectip.NewRequest(sessCtx, tmpl)
	if err != nil {
		cancel()
		_ = qconn.CloseWithError(0, "")
		return nil, fmt.Errorf("masque: request: %w", err)
	}
	req.Header().Set("Authorization", "Bearer "+credential)
	req.Header().Set("Galactic-VPC", cfg.VPC)

	// DialTimeout bounds the request too: waiting for the provider's
	// settings and response. Only the dial's deadline ends it, not the
	// session's lifetime, so the hook is stopped once the response is in.
	stopBound := context.AfterFunc(dialCtx, func() {
		cancel()
		_ = qconn.CloseWithError(0, "")
	})
	conn, rsp, err := cc.Dial(req)
	timedOut := !stopBound()
	if err == nil && timedOut {
		_ = conn.Close()
		err = dialCtx.Err()
	}
	if err != nil {
		cancel()
		_ = qconn.CloseWithError(0, "")
		if rsp != nil && rsp.StatusCode >= 300 {
			return nil, &StatusError{Transport: TransportH3, Code: rsp.StatusCode}
		}
		if timedOut && ctx.Err() == nil {
			return nil, fmt.Errorf("masque: CONNECT-IP over HTTP/3: no response within %s: %w", cfg.DialTimeout, dialCtx.Err())
		}
		return nil, fmt.Errorf("masque: CONNECT-IP over HTTP/3: %w", err)
	}

	s := &h3Session{conn: conn, qconn: qconn, cancel: cancel}
	if err := s.awaitNetwork(ctx); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// awaitNetwork waits for the address assignment, then briefly for the
// routes, which the provider sends right after it.
func (s *h3Session) awaitNetwork(ctx context.Context) error {
	actx, cancel := context.WithTimeout(ctx, assignmentWait)
	defer cancel()
	assigned, err := s.conn.ReceiveAddressAssignment(actx)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNoAssignment, err)
	}
	var prefix netip.Prefix
	for _, a := range assigned {
		if a.IPPrefix.Addr().Is6() {
			prefix = a.IPPrefix
			break
		}
	}
	if !prefix.IsValid() {
		return fmt.Errorf("%w: got %v", ErrNoAssignment, assigned)
	}

	rctx, rcancel := context.WithTimeout(ctx, routeGrace)
	defer rcancel()
	var routes []netip.Prefix
	if got, err := s.conn.Routes(rctx); err == nil {
		ranges := make([]ipRange, 0, len(got))
		for _, r := range got {
			ranges = append(ranges, ipRange{start: r.StartIP, end: r.EndIP, proto: r.IPProtocol})
		}
		routes = rangesToPrefixes(ranges)
	} else if !errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("masque: routes: %w", err)
	}

	s.network, err = networkFrom(prefix, routes, InnerMTU)
	return err
}

func (s *h3Session) ReadPacket(b []byte) (int, error) { return s.conn.ReadPacket(b) }

func (s *h3Session) WritePacket(b []byte) ([]byte, error) { return s.conn.WritePacket(b) }

func (s *h3Session) Network() connect.Network { return s.network }

func (s *h3Session) Transport() Transport { return TransportH3 }

func (s *h3Session) Close() error {
	s.cancel()
	err := s.conn.Close()
	_ = s.qconn.CloseWithError(0, "")
	return err
}
