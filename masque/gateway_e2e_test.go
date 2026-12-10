// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque_test

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/credential"
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/masque/masquetest"
)

// A client whose HTTP/3 request is refused with 503 after the QUIC handshake
// falls back to HTTP/2 on the address HTTP/3 reached, and reconnects to it,
// although the resolver lists the other family first and that family
// accepts TCP connections: the provider sees one client address.
func TestFallbackAndReconnectKeepGatewayAddress(t *testing.T) {
	defer masque.SetGatewayAttemptDelay(300 * time.Millisecond)()
	p := masquetest.New(t, masquetest.Options{})
	p.RefuseHTTP3(http.StatusServiceUnavailable)
	_, port, err := net.SplitHostPort(p.Authority())
	if err != nil {
		t.Fatal(err)
	}

	// The provider listens on IPv4 loopback. On IPv6 loopback the same port
	// takes datagrams and TCP connections and never answers.
	udp, err := net.ListenPacket("udp", net.JoinHostPort("::1", port))
	if err != nil {
		t.Skipf("no IPv6 loopback on the provider's port: %v", err)
	}
	defer udp.Close()
	tcp, err := net.Listen("tcp", net.JoinHostPort("::1", port))
	if err != nil {
		t.Skipf("no IPv6 loopback on the provider's port: %v", err)
	}
	defer tcp.Close()
	var swallowed atomic.Int32
	go func() {
		var held []net.Conn
		defer func() {
			for _, c := range held {
				c.Close()
			}
		}()
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			held = append(held, c)
			swallowed.Add(1)
		}
	}()

	cfg := p.Config()
	cfg.Endpoint = net.JoinHostPort("gateway.test", port)
	cfg.DialTimeout = 5 * time.Second
	cfg = masque.WithGatewayLookup(cfg, func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")}, nil
	})
	h := start(t, cfg, credential.Static(p.Token()))

	_, next := h.wait(t, 0, isState(connect.StateFallback))
	if n := swallowed.Load(); n != 0 {
		t.Errorf("HTTP/2 opened %d TCP connections to the other family after HTTP/3 reached IPv4", n)
	}

	// A reconnect skips HTTP/3 while it backs off, and HTTP/2 goes straight
	// to the address that answered.
	p.EndSession()
	h.wait(t, next, isState(connect.StateFallback))
	if n := swallowed.Load(); n != 0 {
		t.Errorf("the reconnect opened %d TCP connections to the other family", n)
	}
	var h3, h2 int
	for _, r := range p.Requests() {
		switch r.HTTP {
		case "h3":
			h3++
		case "h2":
			h2++
		}
	}
	if h3 == 0 || h2 < 2 {
		t.Errorf("provider got %d HTTP/3 and %d HTTP/2 requests, want at least 1 and 2", h3, h2)
	}
}
