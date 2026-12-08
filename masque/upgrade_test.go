// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"

	connect "go.datum.net/connect-go/internal/core"
)

var testPrefix = netip.MustParsePrefix("fd00:0:1::/96")

// fakeSession is a Session whose packets travel through channels.
type fakeSession struct {
	transport HTTP
	toClient  chan []byte // what the provider sends
	toServer  chan []byte // what the client sent
	done      chan struct{}
	once      sync.Once
	mu        sync.Mutex
	err       error // why the session ended, when it wasn't Close
}

func newFakeSession(t HTTP) *fakeSession {
	return &fakeSession{
		transport: t,
		toClient:  make(chan []byte, 16),
		toServer:  make(chan []byte, 16),
		done:      make(chan struct{}),
	}
}

func (s *fakeSession) ReadPacket(b []byte) (int, error) {
	select {
	case p := <-s.toClient:
		return copy(b, p), nil
	case <-s.done:
		return 0, s.endErr()
	}
}

// endWith ends the session with err, as the provider's SESSION_END or a
// reset would; the session's reads then fail with it.
func (s *fakeSession) endWith(err error) {
	s.once.Do(func() {
		s.mu.Lock()
		s.err = err
		s.mu.Unlock()
		close(s.done)
	})
}

func (s *fakeSession) endErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	return net.ErrClosed
}

func (s *fakeSession) WritePacket(b []byte) (bool, []byte, error) {
	select {
	case <-s.done:
		return false, nil, net.ErrClosed
	default:
	}
	// A real session sends only packets from its prefix, and drops the rest.
	if !sourcedFrom(b, testPrefix) {
		return false, nil, nil
	}
	s.toServer <- append([]byte(nil), b...)
	return true, nil, nil
}

func (s *fakeSession) Network() connect.Network {
	return connect.Network{Prefix: testPrefix, Address: testPrefix.Addr().Next(), MTU: InnerMTU}
}

func (s *fakeSession) HTTP() HTTP { return s.transport }

// Close ends the session, as the client closing it or the provider ending
// it would.
func (s *fakeSession) Close() error {
	s.once.Do(func() { close(s.done) })
	return nil
}

func (s *fakeSession) closed() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

// fakeDevice is a connect.Device whose packets travel through channels.
// Once closed, its reads fail with os.ErrClosed.
type fakeDevice struct {
	fromHost chan []byte // what the host sends into the tunnel
	toHost   chan []byte // what the tunnel delivered
	closed   chan struct{}
	once     sync.Once
}

func newFakeDevice() *fakeDevice {
	return &fakeDevice{fromHost: make(chan []byte, 16), toHost: make(chan []byte, 16), closed: make(chan struct{})}
}

func (d *fakeDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p := <-d.fromHost:
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case <-d.closed:
		return 0, os.ErrClosed
	}
}

func (d *fakeDevice) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		d.toHost <- append([]byte(nil), b[offset:]...)
	}
	return len(bufs), nil
}

func (d *fakeDevice) File() *os.File             { return nil }
func (d *fakeDevice) MTU() (int, error)          { return InnerMTU, nil }
func (d *fakeDevice) Name() (string, error)      { return "fake0", nil }
func (d *fakeDevice) Events() <-chan wgtun.Event { return nil }
func (d *fakeDevice) Close() error               { d.once.Do(func() { close(d.closed) }); return nil }
func (d *fakeDevice) BatchSize() int             { return 1 }
func (d *fakeDevice) send(p []byte)              { d.fromHost <- p }
func (d *fakeDevice) recv(t *testing.T) []byte   { return recv(t, d.toHost) }
func (s *fakeSession) sent(t *testing.T) []byte  { return recv(t, s.toServer) }
func (s *fakeSession) deliver(p []byte)          { s.toClient <- p }

var _ connect.Device = (*fakeDevice)(nil)

func recv(t *testing.T, ch chan []byte) []byte {
	t.Helper()
	select {
	case p := <-ch:
		return p
	case <-time.After(5 * time.Second):
		t.Fatal("no packet")
		return nil
	}
}

// packet is an IPv6 header from src, enough for sourcedFrom.
func packet(src string, tag byte) []byte {
	p := make([]byte, 41)
	p[0] = 6 << 4
	a := netip.MustParseAddr(src).As16()
	copy(p[8:24], a[:])
	p[40] = tag
	return p
}

// recorder is a connect.Reporter that records Up calls.
type recorder struct {
	mu  sync.Mutex
	ups []connect.Path
	got chan connect.Path
}

func newRecorder() *recorder { return &recorder{got: make(chan connect.Path, 8)} }

func (r *recorder) Up(_ connect.Network, p connect.Path) {
	r.mu.Lock()
	r.ups = append(r.ups, p)
	r.mu.Unlock()
	r.got <- p
}
func (r *recorder) Sent(int)             {}
func (r *recorder) Received(int)         {}
func (r *recorder) Dropped()             {}
func (r *recorder) Logger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func (r *recorder) waitUp(t *testing.T) connect.Path {
	t.Helper()
	select {
	case p := <-r.got:
		return p
	case <-time.After(5 * time.Second):
		t.Fatal("no Up")
		return connect.Path{}
	}
}

// script answers dial calls in order; calls past its end block until ctx
// ends.
type script struct {
	mu    sync.Mutex
	steps []func(HTTP) (Session, error)
	calls []HTTP
}

func (s *script) dial(ctx context.Context, _ Config, t HTTP, _ string) (Session, error) {
	s.mu.Lock()
	s.calls = append(s.calls, t)
	var step func(HTTP) (Session, error)
	if len(s.steps) > 0 {
		step, s.steps = s.steps[0], s.steps[1:]
	}
	s.mu.Unlock()
	if step == nil {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return step(t)
}

func (s *script) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

func returns(sess Session, err error) func(HTTP) (Session, error) {
	return func(HTTP) (Session, error) { return sess, err }
}

var errUDPBlocked = errors.New("QUIC handshake timed out")

func newTestDriver(t *testing.T, cfg Config, s *script) *driver {
	t.Helper()
	cfg.Authority, cfg.VPC = "192.0.2.10", "ns/net"
	d, err := newDriver(cfg)
	if err != nil {
		t.Fatal(err)
	}
	d.dial = s.dial
	return d
}

// runDriver starts d.Run and returns a channel with its result.
func runDriver(ctx context.Context, d *driver, dev connect.Device, r connect.Reporter) <-chan error {
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx, dev, connect.BearerToken("t"), "", r) }()
	return done
}

func TestMovesBackToHTTP3WithoutReconnect(t *testing.T) {
	h2, h3 := newFakeSession(HTTPH2), newFakeSession(HTTPH3)
	s := &script{steps: []func(HTTP) (Session, error){
		returns(nil, errUDPBlocked), // the first HTTP/3 attempt
		returns(h2, nil),            // the fallback
		returns(h3, nil),            // the move back
	}}
	d := newTestDriver(t, Config{H3Retry: 10 * time.Millisecond}, s)
	dev, rec := newFakeDevice(), newRecorder()
	done := runDriver(t.Context(), d, dev, rec)

	if p := rec.waitUp(t); p.Transport != "h2" || !p.Fallback {
		t.Fatalf("first Up = %+v, want h2 fallback", p)
	}
	if p := rec.waitUp(t); p.Transport != "h3" || p.Fallback {
		t.Fatalf("second Up = %+v, want h3 on the preferred path", p)
	}
	if !h2.closed() {
		t.Error("the HTTP/2 session is still open after moving to HTTP/3")
	}

	// Packets now go both ways through the HTTP/3 session.
	dev.send(packet("fd00:0:1::1", 1))
	if got := h3.sent(t); got[40] != 1 {
		t.Errorf("HTTP/3 session got %v", got)
	}
	h3.deliver([]byte{6 << 4, 2})
	if got := dev.recv(t); got[1] != 2 {
		t.Errorf("device got %v", got)
	}
	select {
	case err := <-done:
		t.Fatalf("Run returned %v; the move must not end the tunnel", err)
	default:
	}
}

func TestFailedMoveKeepsHTTP2AndBacksOff(t *testing.T) {
	h2 := newFakeSession(HTTPH2)
	s := &script{steps: []func(HTTP) (Session, error){
		returns(nil, errUDPBlocked),
		returns(h2, nil),
		returns(nil, errUDPBlocked), // the move back fails before admission
		returns(nil, errUDPBlocked),
	}}
	d := newTestDriver(t, Config{H3Retry: 5 * time.Millisecond}, s)
	dev, rec := newFakeDevice(), newRecorder()
	runDriver(t.Context(), d, dev, rec)

	rec.waitUp(t)
	deadline := time.Now().Add(5 * time.Second)
	for s.count() < 5 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if s.count() < 5 {
		t.Fatalf("only %d dials; the move back wasn't retried", s.count())
	}
	if h2.closed() {
		t.Error("a failed move closed the HTTP/2 session")
	}
	if w := d.nextH3Wait(); w < 20*time.Millisecond {
		t.Errorf("retry wait = %v after two failures, want it doubled twice from 5ms", w)
	}
	dev.send(packet("fd00:0:1::1", 7))
	if got := h2.sent(t); got[40] != 7 {
		t.Errorf("HTTP/2 session got %v", got)
	}
}

func TestProviderEndsHTTP2DuringSuccessfulMove(t *testing.T) {
	h2, h3 := newFakeSession(HTTPH2), newFakeSession(HTTPH3)
	s := &script{steps: []func(HTTP) (Session, error){
		returns(nil, errUDPBlocked),
		returns(h2, nil),
		func(HTTP) (Session, error) {
			// The provider ends the old session as it admits the new one.
			h2.Close()
			time.Sleep(10 * time.Millisecond)
			return h3, nil
		},
	}}
	d := newTestDriver(t, Config{H3Retry: 5 * time.Millisecond}, s)
	dev, rec := newFakeDevice(), newRecorder()
	done := runDriver(t.Context(), d, dev, rec)

	rec.waitUp(t)
	if p := rec.waitUp(t); p.Transport != "h3" {
		t.Fatalf("second Up = %+v, want h3", p)
	}
	select {
	case err := <-done:
		t.Fatalf("Run returned %v; the HTTP/2 end was the handoff, not a failure", err)
	case <-time.After(20 * time.Millisecond):
	}
}

func TestProviderEndsHTTP2AndMoveFails(t *testing.T) {
	h2 := newFakeSession(HTTPH2)
	s := &script{steps: []func(HTTP) (Session, error){
		returns(nil, errUDPBlocked),
		returns(h2, nil),
		func(HTTP) (Session, error) {
			// Admitted, which ended HTTP/2, then the MTU probe failed.
			h2.Close()
			return nil, &StatusError{HTTP: HTTPH3, Code: http.StatusServiceUnavailable}
		},
	}}
	d := newTestDriver(t, Config{H3Retry: 5 * time.Millisecond}, s)
	dev, rec := newFakeDevice(), newRecorder()
	done := runDriver(t.Context(), d, dev, rec)

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Run returned nil; the tunnel is gone and the Client must reconnect")
		}
		// Both causes stay inspectable.
		if se, ok := errors.AsType[*StatusError](err); !ok || se.Code != http.StatusServiceUnavailable {
			t.Errorf("Run = %v, want it to wrap the HTTP/3 503", err)
		}
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("Run = %v, want it to wrap the HTTP/2 session's end", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run didn't return after losing both sessions")
	}
	if w := d.nextH3Wait(); w != 10*time.Millisecond {
		t.Errorf("retry wait = %v, want 10ms: the backoff must survive the reconnect", w)
	}
}

func TestNoMoveBackWhenForcedOrDisabled(t *testing.T) {
	tests := []struct {
		name      string
		cfg       Config
		steps     []func(HTTP) (Session, error)
		wantDials int
	}{
		{
			name:      "HTTP/2 forced",
			cfg:       Config{HTTP: HTTPH2, H3Retry: time.Millisecond},
			steps:     []func(HTTP) (Session, error){returns(newFakeSession(HTTPH2), nil)},
			wantDials: 1,
		},
		{
			name:      "moving back off",
			cfg:       Config{H3Retry: -1},
			steps:     []func(HTTP) (Session, error){returns(nil, errUDPBlocked), returns(newFakeSession(HTTPH2), nil)},
			wantDials: 2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &script{steps: tt.steps}
			d := newTestDriver(t, tt.cfg, s)
			rec := newRecorder()
			runDriver(t.Context(), d, newFakeDevice(), rec)
			rec.waitUp(t)
			time.Sleep(30 * time.Millisecond)
			if n := s.count(); n != tt.wantDials {
				t.Errorf("%d dials, want %d", n, tt.wantDials)
			}
		})
	}
}

func TestSessionEndWithoutMoveEndsRun(t *testing.T) {
	h3 := newFakeSession(HTTPH3)
	s := &script{steps: []func(HTTP) (Session, error){returns(h3, nil)}}
	d := newTestDriver(t, Config{}, s)
	rec := newRecorder()
	done := runDriver(t.Context(), d, newFakeDevice(), rec)

	rec.waitUp(t)
	h3.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("Run = %v, want the session's end", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run didn't return after the session ended")
	}
}

func TestH3RetryDefault(t *testing.T) {
	cfg, err := Config{Authority: "a", VPC: "ns/net"}.withDefaults()
	if err != nil || cfg.H3Retry != defaultH3Retry {
		t.Errorf("H3Retry = %v, %v; want %v", cfg.H3Retry, err, defaultH3Retry)
	}
}
