// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/credential"
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/masque/masquetest"
)

// TestMain enables HTTP/2 Extended CONNECT for masquetest's HTTP/2 side. It
// covers the internal tests in package masque too, which share this binary.
func TestMain(m *testing.M) { masquetest.Main(m) }

// workload is an address inside masquetest's default routes.
var workload = netip.MustParseAddr("fd20:0:ff::10")

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// pingSession sends one echo request through sess and waits for the reply.
func pingSession(t *testing.T, sess masque.Session, seq int) {
	t.Helper()
	src := sess.Network().Address
	if _, _, err := sess.WritePacket(masquetest.EchoRequest(src, workload, 1, seq)); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	buf := make([]byte, 65535)
	for {
		n, err := sess.ReadPacket(buf)
		if err != nil {
			t.Fatalf("ReadPacket: %v", err)
		}
		if got, ok := masquetest.EchoReply(buf[:n], 1); ok && got == seq {
			return
		}
	}
}

func TestDialAssignsNetworkAndForwards(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	for _, transport := range []masque.HTTP{masque.HTTPH3, masque.HTTPH2} {
		t.Run(string(transport), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			sess, err := masque.Dial(ctx, p.Config(), transport, p.Token())
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer sess.Close()

			nw := sess.Network()
			if nw.Prefix != masquetest.DefaultPrefix || nw.Address != masquetest.DefaultPrefix.Addr().Next() {
				t.Errorf("network = %s, want prefix %s", nw, masquetest.DefaultPrefix)
			}
			if !slices.Equal(nw.Routes, masquetest.DefaultRoutes) {
				t.Errorf("routes = %v, want %v", nw.Routes, masquetest.DefaultRoutes)
			}
			if sess.HTTP() != transport {
				t.Errorf("transport = %s, want %s", sess.HTTP(), transport)
			}
			pingSession(t, sess, 1)
		})
	}
}

func TestDialAssignmentPolicy(t *testing.T) {
	assigned := netip.MustParsePrefix("2001:db8:1::/96")
	p := masquetest.New(t, masquetest.Options{Prefix: assigned})
	tests := []struct {
		name    string
		allowed netip.Prefix
		ready   bool
	}{
		{"containing prefix", netip.MustParsePrefix("2001:db8:1::/64"), true},
		{"matching prefix", assigned, true},
		{"assigned address only", netip.MustParsePrefix("2001:db8:1::1/128"), false},
		{"different prefix", netip.MustParsePrefix("2001:db8:2::/64"), false},
	}
	for _, transport := range []masque.HTTP{masque.HTTPH3, masque.HTTPH2} {
		for _, tt := range tests {
			t.Run(string(transport)+"/"+tt.name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				cfg := p.Config()
				cfg.AssignmentPolicy = &masque.AssignmentPolicy{AllowedPrefixes: []netip.Prefix{tt.allowed}}
				sess, err := masque.Dial(ctx, cfg, transport, p.Token())
				if sess != nil {
					defer sess.Close()
				}
				if !tt.ready {
					if sess != nil || err == nil || !strings.Contains(err.Error(), "outside the assignment policy") {
						t.Fatalf("Dial = (%v, %v), want assignment policy rejection", sess, err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if got := sess.Network().Prefix; got != assigned {
					t.Errorf("prefix = %s, want %s", got, assigned)
				}
			})
		}
	}
}

func TestDialRefusals(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	tests := []struct {
		name  string
		cfg   func(masque.Config) masque.Config
		token string
		want  int
	}{
		{"missing credential", nil, " ", http.StatusUnauthorized},
		{"wrong credential", nil, "not-the-token", http.StatusForbidden},
		{"wrong VPC", func(c masque.Config) masque.Config { c.VPC = "other-ns/other-vpc"; return c }, "", http.StatusForbidden},
		{"authority with a port the provider doesn't expect", func(c masque.Config) masque.Config {
			c.Endpoint = c.Authority
			c.Authority = "localhost:" + c.Authority[len("127.0.0.1:"):]
			c.ServerName = "localhost"
			return c
		}, "", http.StatusBadRequest},
	}
	for _, tt := range tests {
		for _, transport := range []masque.HTTP{masque.HTTPH3, masque.HTTPH2} {
			t.Run(tt.name+"/"+string(transport), func(t *testing.T) {
				cfg := p.Config()
				if tt.cfg != nil {
					cfg = tt.cfg(cfg)
				}
				token := tt.token
				if token == "" {
					token = p.Token()
				}
				_, err := masque.Dial(t.Context(), cfg, transport, token)
				se, ok := errors.AsType[*masque.StatusError](err)
				if !ok || se.Code != tt.want {
					t.Errorf("Dial = %v, want status %d", err, tt.want)
				}
			})
		}
	}
}

// harness runs a connect.Client against a provider
// and collects its events.
type harness struct {
	client *connect.Client
	dev    *masquetest.Device
	done   chan error

	mu     sync.Mutex
	events []connect.Event
	notify chan struct{}
}

func start(t *testing.T, cfg masque.Config, src connect.CredentialSource) *harness {
	t.Helper()
	return startWithBackoff(t, cfg, src, connect.Backoff{Initial: 10 * time.Millisecond, Max: 50 * time.Millisecond})
}

// startWithBackoff is start with the client's reconnect backoff.
func startWithBackoff(t *testing.T, cfg masque.Config, src connect.CredentialSource, backoff connect.Backoff) *harness {
	t.Helper()
	return startClient(t, connect.Config{
		MASQUE:     cfg,
		Credential: src,
		Backoff:    backoff,
		Logger:     quietLogger(),
	})
}

// startClient runs a client built from ccfg on a test device.
func startClient(t *testing.T, ccfg connect.Config) *harness {
	t.Helper()
	client, err := connect.New(ccfg)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{client: client, dev: masquetest.NewDevice(), done: make(chan error, 1), notify: make(chan struct{}, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for {
			select {
			case ev := <-client.Events():
				h.mu.Lock()
				h.events = append(h.events, ev)
				h.mu.Unlock()
				select {
				case h.notify <- struct{}{}:
				default:
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { h.done <- client.Run(ctx, h.dev) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-h.done:
		case <-time.After(5 * time.Second):
			t.Error("Run didn't return after cancel")
		}
	})
	return h
}

// wait returns the first event since index from that matches, and the index
// after it.
func (h *harness) wait(t *testing.T, from int, match func(connect.Event) bool) (connect.Event, int) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		h.mu.Lock()
		for i := from; i < len(h.events); i++ {
			if match(h.events[i]) {
				ev := h.events[i]
				h.mu.Unlock()
				return ev, i + 1
			}
		}
		h.mu.Unlock()
		select {
		case <-h.notify:
		case <-deadline:
			h.mu.Lock()
			defer h.mu.Unlock()
			t.Fatalf("no matching event; got %v", states(h.events))
		}
	}
}

func (h *harness) snapshot() []connect.Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]connect.Event(nil), h.events...)
}

func states(evs []connect.Event) []connect.State {
	out := make([]connect.State, 0, len(evs))
	for _, ev := range evs {
		out = append(out, ev.State)
	}
	return out
}

func isState(s connect.State) func(connect.Event) bool {
	return func(ev connect.Event) bool { return ev.State == s }
}

// ping sends an echo request from the device and waits for the reply.
func (h *harness) ping(t *testing.T, src netip.Addr, seq int) {
	t.Helper()
	h.dev.Send(masquetest.EchoRequest(src, workload, 7, seq))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for {
		pkt, err := h.dev.Receive(ctx)
		if err != nil {
			t.Fatalf("no echo reply %d: %v", seq, err)
		}
		if got, ok := masquetest.EchoReply(pkt, 7); ok && got == seq {
			return
		}
	}
}

func TestClientOverHTTP3(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	h := start(t, p.Config(), credential.Static(p.Token()))

	up, _ := h.wait(t, 0, isState(connect.StateUp))
	if up.Path.Transport != "h3" || up.Path.Fallback {
		t.Errorf("Up path = %+v, want h3", up.Path)
	}
	h.ping(t, up.Network.Address, 1)
	if s := h.client.Stats(); s.PacketsOut == 0 || s.PacketsIn == 0 {
		t.Errorf("Stats = %+v, want traffic both ways", s)
	}
}

func TestFallbackToHTTP2(t *testing.T) {
	tests := []struct {
		name  string
		opts  masquetest.Options
		setup func(*masquetest.Provider)
	}{
		{"HTTP/3 refused with 503", masquetest.Options{}, func(p *masquetest.Provider) { p.RefuseHTTP3(http.StatusServiceUnavailable) }},
		{"UDP blocked", masquetest.Options{DisableHTTP3: true}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := masquetest.New(t, tt.opts)
			if tt.setup != nil {
				tt.setup(p)
			}
			cfg := p.Config()
			cfg.H3Retry = -1 // stay on HTTP/2 for this test
			h := start(t, cfg, credential.Static(p.Token()))

			fb, _ := h.wait(t, 0, isState(connect.StateFallback))
			if fb.Path.Transport != "h2" || !fb.Path.Fallback {
				t.Errorf("Fallback path = %+v, want h2", fb.Path)
			}
			h.ping(t, fb.Network.Address, 1)
		})
	}
}

// Routes the provider advertises after the route grace period reach the
// caller in a second Up event on the same session, and traffic to them
// flows without a reconnect.
func TestLateRoutesReachTheCaller(t *testing.T) {
	tests := []struct {
		name  string
		opts  masquetest.Options
		state connect.State
	}{
		{"HTTP/3", masquetest.Options{}, connect.StateUp},
		{"HTTP/2", masquetest.Options{DisableHTTP3: true}, connect.StateFallback},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.opts.RouteDelay = 3 * time.Second // past the 2s route grace period
			p := masquetest.New(t, tt.opts)
			cfg := p.Config()
			cfg.H3Retry = -1
			h := start(t, cfg, credential.Static(p.Token()))

			first, next := h.wait(t, 0, isState(tt.state))
			if len(first.Network.Routes) != 0 {
				t.Fatalf("first %s event has routes %v, want none before the advertisement", tt.state, first.Network.Routes)
			}
			late, _ := h.wait(t, next, isState(tt.state))
			if !slices.Equal(late.Network.Routes, masquetest.DefaultRoutes) {
				t.Fatalf("second %s event has routes %v, want %v", tt.state, late.Network.Routes, masquetest.DefaultRoutes)
			}
			if late.Network.Address != first.Network.Address {
				t.Errorf("address changed from %s to %s", first.Network.Address, late.Network.Address)
			}
			h.ping(t, late.Network.Address, 1)
			if s := h.client.Stats(); s.Reconnects != 0 {
				t.Errorf("Reconnects = %d, want 0: late routes must not end the session", s.Reconnects)
			}
		})
	}
}

func TestProviderSeesMoveBackToHTTP3(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	p.RefuseHTTP3(http.StatusServiceUnavailable)
	cfg := p.Config()
	cfg.H3Retry = 100 * time.Millisecond
	h := start(t, cfg, credential.Static(p.Token()))

	fb, next := h.wait(t, 0, isState(connect.StateFallback))
	h.ping(t, fb.Network.Address, 1)

	p.RefuseHTTP3(0)
	up, _ := h.wait(t, next, isState(connect.StateUp))
	if up.Path.Transport != "h3" || up.Path.Fallback {
		t.Errorf("Up path after the move = %+v, want h3", up.Path)
	}
	if up.Network.Prefix != fb.Network.Prefix {
		t.Errorf("prefix changed from %s to %s", fb.Network.Prefix, up.Network.Prefix)
	}
	for _, ev := range h.snapshot() {
		if ev.State == connect.StateDown {
			t.Fatalf("the move went through a reconnect: %v", states(h.snapshot()))
		}
	}
	if got := p.Admitted(); !slices.Equal(got, []string{"h2", "h3"}) {
		t.Errorf("provider admitted %v, want [h2 h3]", got)
	}
	h.ping(t, up.Network.Address, 2)
}

func TestReconnectsAfterProviderEndsSession(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	h := start(t, p.Config(), credential.Static(p.Token()))

	_, next := h.wait(t, 0, isState(connect.StateUp))
	p.EndSession()
	_, next = h.wait(t, next, isState(connect.StateDown))
	up, _ := h.wait(t, next, isState(connect.StateUp))
	if up.Network.Prefix != masquetest.DefaultPrefix {
		t.Errorf("prefix after reconnect = %s", up.Network.Prefix)
	}
	h.ping(t, up.Network.Address, 1)
}

// TestMalformedCapsuleReconnects covers MASQUE-18: a malformed capsule ends
// the session, and the client reports down and reconnects.
func TestMalformedCapsuleReconnects(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{DisableHTTP3: true})
	cfg := p.Config()
	cfg.H3Retry = -1 // stay on HTTP/2 for this test
	h := start(t, cfg, credential.Static(p.Token()))

	_, next := h.wait(t, 0, isState(connect.StateFallback))
	// A DATAGRAM capsule (type 0) with an empty value: no context ID.
	if err := p.SendCapsule([]byte{0x00, 0x00}); err != nil {
		t.Fatalf("SendCapsule: %v", err)
	}
	down, next := h.wait(t, next, isState(connect.StateDown))
	if down.Err == nil || !strings.Contains(down.Err.Error(), "malformed capsule") {
		t.Errorf("Down error = %v, want a malformed capsule", down.Err)
	}
	fb, _ := h.wait(t, next, isState(connect.StateFallback))
	if got := p.Admitted(); !slices.Equal(got, []string{"h2", "h2"}) {
		t.Errorf("provider admitted %v, want [h2 h2]", got)
	}
	if got := h.client.Stats().Reconnects; got != 1 {
		t.Errorf("Reconnects = %d, want 1", got)
	}
	h.ping(t, fb.Network.Address, 1)
}

func TestRotatedCredentialIsRefetched(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	p.SetToken("rotated")
	var mu sync.Mutex
	tokens := []string{"stale", "rotated"}
	src := credential.Func(func(context.Context) (connect.Credential, error) {
		mu.Lock()
		defer mu.Unlock()
		tok := tokens[0]
		if len(tokens) > 1 {
			tokens = tokens[1:]
		}
		return connect.BearerToken(tok), nil
	})
	h := start(t, p.Config(), src)

	up, _ := h.wait(t, 0, isState(connect.StateUp))
	h.ping(t, up.Network.Address, 1)
}

func TestRevokedCredentialStops(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	h := start(t, p.Config(), credential.Static("revoked"))

	h.wait(t, 0, isState(connect.StateRevoked))
	select {
	case err := <-h.done:
		if !errors.Is(err, connect.ErrRevoked) {
			t.Errorf("Run = %v, want ErrRevoked", err)
		}
		h.done <- err // for the cleanup
	case <-time.After(5 * time.Second):
		t.Fatal("Run didn't return after the credential was revoked")
	}
}

// certificateRejected reports whether err says the provider's certificate
// failed verification. HTTP/2 keeps the crypto/tls error type; QUIC reports
// the TLS alert in its own error type, so the text is matched too.
func certificateRejected(err error) bool {
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return true
	}
	return err != nil && strings.Contains(err.Error(), "certificate signed by unknown authority")
}

func TestUntrustedProviderCertificateFails(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	for _, transport := range []masque.HTTP{masque.HTTPH3, masque.HTTPH2} {
		t.Run(string(transport), func(t *testing.T) {
			cfg := p.Config()
			cfg.RootCAs = nil // the system roots, which don't hold the fixture's CA
			cfg.HTTP = transport
			h := start(t, cfg, credential.Static(p.Token()))

			down, _ := h.wait(t, 0, isState(connect.StateDown))
			if !certificateRejected(down.Err) {
				t.Errorf("Down error = %v, want a certificate verification failure", down.Err)
			}
			for _, ev := range h.snapshot() {
				if ev.State == connect.StateUp || ev.State == connect.StateFallback {
					t.Fatalf("the client came up with an untrusted certificate: %v", states(h.snapshot()))
				}
			}
		})
	}
}

func TestInsecureSkipVerifyForTestingConnects(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	for _, transport := range []masque.HTTP{masque.HTTPH3, masque.HTTPH2} {
		t.Run(string(transport), func(t *testing.T) {
			cfg := p.Config()
			cfg.RootCAs = nil
			cfg.HTTP = transport
			h := start(t, cfg.InsecureSkipVerifyForTesting(), credential.Static(p.Token()))
			h.wait(t, 0, isState(connect.StateUp))
		})
	}
}
