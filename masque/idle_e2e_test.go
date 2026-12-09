// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque_test

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/credential"
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/masque/masquetest"
)

// The tests in this file cover the HTTP/3 half of MASQUE-14 on the wire,
// with the QUIC timers shortened: keep-alives hold an idle session open
// while the provider answers, and a provider that goes silent ends the
// session, which the client then reconnects. TestH3IdleSessionSettings
// checks the production timers.

// Shortened HTTP/3 timers. The idle timeout is long enough that a loaded CI
// runner's scheduling delays don't end a session whose provider answers.
const (
	testKeepAlive = 100 * time.Millisecond
	testIdle      = 600 * time.Millisecond
)

// udpProxy relays UDP between QUIC clients and a provider, and can drop
// every datagram in both directions, so the provider goes silent at the
// transport level without closing anything.
type udpProxy struct {
	ln     *net.UDPConn
	target *net.UDPAddr

	blackhole            atomic.Bool
	toProvider, toClient atomic.Int64 // datagrams relayed

	mu    sync.Mutex
	flows map[string]*net.UDPConn // by client address
}

// newUDPProxy relays to target, a UDP host:port, until t's test ends.
func newUDPProxy(t *testing.T, target string) *udpProxy {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	p := &udpProxy{ln: ln, target: addr, flows: map[string]*net.UDPConn{}}
	done := make(chan struct{})
	go func() { defer close(done); p.serve() }()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, c := range p.flows {
			_ = c.Close()
		}
	})
	return p
}

// Addr is the host:port clients dial.
func (p *udpProxy) Addr() string { return p.ln.LocalAddr().String() }

func (p *udpProxy) serve() {
	buf := make([]byte, 65536)
	for {
		n, client, err := p.ln.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if p.blackhole.Load() {
			continue
		}
		up, err := p.flow(client)
		if err != nil {
			continue
		}
		if _, err := up.Write(buf[:n]); err == nil {
			p.toProvider.Add(1)
		}
	}
}

// flow returns the upstream socket for client, opening it, and its relay
// back, on the client's first datagram.
func (p *udpProxy) flow(client *net.UDPAddr) (*net.UDPConn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if up, ok := p.flows[client.String()]; ok {
		return up, nil
	}
	up, err := net.DialUDP("udp", nil, p.target)
	if err != nil {
		return nil, err
	}
	p.flows[client.String()] = up
	go func() {
		buf := make([]byte, 65536)
		for {
			n, err := up.Read(buf)
			if err != nil {
				return
			}
			if p.blackhole.Load() {
				continue
			}
			if _, err := p.ln.WriteToUDP(buf[:n], client); err == nil {
				p.toClient.Add(1)
			}
		}
	}()
	return up, nil
}

// startIdleH3 runs a client over HTTP/3 only, through a UDP proxy in front
// of a new provider, with the shortened timers, and waits for it to come up.
func startIdleH3(t *testing.T, keepAlive time.Duration) (*harness, *udpProxy, connect.Event, int) {
	t.Helper()
	restore := masque.ShortenH3Timing(keepAlive, testIdle)
	t.Cleanup(restore)
	p := masquetest.New(t, masquetest.Options{})
	proxy := newUDPProxy(t, p.Authority())
	cfg := p.Config()
	cfg.HTTP = masque.HTTPH3
	cfg.Endpoint = proxy.Addr()
	h := start(t, cfg, credential.Static(p.Token()))
	up, next := h.wait(t, 0, isState(connect.StateUp))
	if up.Path.Transport != "h3" {
		t.Fatalf("Up path = %+v, want h3", up.Path)
	}
	return h, proxy, up, next
}

// TestH3KeepAliveHoldsIdleSession covers MASQUE-14 over HTTP/3: a session
// that carries no packets for several idle timeouts stays up while the
// provider answers the client's keep-alives, and still carries packets
// afterwards, with no reconnect.
func TestH3KeepAliveHoldsIdleSession(t *testing.T) {
	h, proxy, up, next := startIdleH3(t, testKeepAlive)
	h.ping(t, up.Network.Address, 1)

	toProvider, toClient := proxy.toProvider.Load(), proxy.toClient.Load()
	// Idling is what this test checks, so it waits out a span of time
	// rather than a condition: three idle timeouts without a packet.
	idle := time.NewTimer(3 * testIdle)
	defer idle.Stop()
	select {
	case <-idle.C:
	case <-h.done:
		t.Fatal("Run returned while the session idled")
	}

	// Keep-alives and their acknowledgements crossed the proxy while the
	// tunnel carried nothing.
	if got := proxy.toProvider.Load() - toProvider; got < 3 {
		t.Errorf("%d datagrams went to the provider while idle, want keep-alives", got)
	}
	if got := proxy.toClient.Load() - toClient; got < 3 {
		t.Errorf("%d datagrams came from the provider while idle, want acknowledgements", got)
	}
	h.ping(t, up.Network.Address, 2)
	if evs := h.snapshot()[next:]; len(evs) != 0 {
		t.Errorf("events while idle: %v, want none", states(evs))
	}
	if got := h.client.Stats().Reconnects; got != 0 {
		t.Errorf("Reconnects = %d, want 0", got)
	}
}

// TestH3IdleSessionWithoutKeepAlivesEnds is the control for
// TestH3KeepAliveHoldsIdleSession: with keep-alives off, the same idle
// session ends at the idle timeout and the client reconnects.
func TestH3IdleSessionWithoutKeepAlivesEnds(t *testing.T) {
	h, _, _, next := startIdleH3(t, 0)
	down, next := h.wait(t, next, isState(connect.StateDown))
	if _, ok := errors.AsType[*quic.IdleTimeoutError](down.Err); !ok {
		t.Errorf("down error = %v, want the QUIC idle timeout", down.Err)
	}
	h.wait(t, next, isState(connect.StateUp))
}

// TestH3SilentProviderEndsSessionAndReconnects covers MASQUE-14 over
// HTTP/3: when the provider stops answering at the transport level, with no
// close of any kind, the session ends at the idle timeout and the client
// reports down and reconnects.
func TestH3SilentProviderEndsSessionAndReconnects(t *testing.T) {
	h, proxy, _, next := startIdleH3(t, testKeepAlive)

	proxy.blackhole.Store(true)
	down, next := h.wait(t, next, isState(connect.StateDown))
	if _, ok := errors.AsType[*quic.IdleTimeoutError](down.Err); !ok {
		t.Errorf("down error = %v, want the QUIC idle timeout", down.Err)
	}
	if errors.Is(down.Err, connect.ErrReplaced) {
		t.Errorf("down error = %v; the session wasn't replaced", down.Err)
	}

	// The provider answers again, and the client's next try comes up.
	proxy.blackhole.Store(false)
	_, next = h.wait(t, next, isState(connect.StateConnecting))
	up, _ := h.wait(t, next, isState(connect.StateUp))
	if got := h.client.Stats().Reconnects; got < 1 {
		t.Errorf("Reconnects = %d, want at least 1", got)
	}
	h.ping(t, up.Network.Address, 1)
}
