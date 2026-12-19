// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

const gatewayName = "gateway.test"

var (
	loop4 = netip.MustParseAddr("127.0.0.1")
	loop6 = netip.MustParseAddr("::1")
)

// shortenAttemptDelay sets gatewayAttemptDelay for one test.
func shortenAttemptDelay(t *testing.T, d time.Duration) {
	t.Helper()
	old := gatewayAttemptDelay
	gatewayAttemptDelay = d
	t.Cleanup(func() { gatewayAttemptDelay = old })
}

// fakeLookup answers lookups of gatewayName from a list the test changes,
// and counts them.
type fakeLookup struct {
	mu    sync.Mutex
	addrs []netip.Addr
	err   error
	calls int
}

func (f *fakeLookup) set(addrs []netip.Addr, err error) {
	f.mu.Lock()
	f.addrs, f.err = addrs, err
	f.mu.Unlock()
}

func (f *fakeLookup) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeLookup) lookup(_ context.Context, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if host != gatewayName {
		return nil, fmt.Errorf("lookup %s: no such host", host)
	}
	return slices.Clone(f.addrs), f.err
}

// gatewayCert returns a certificate for gatewayName only, without IP
// addresses, so a handshake verifies only when the client checks the name.
func gatewayCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: gatewayName},
		DNSNames:              []string{gatewayName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// mode is how one address family of a fakeGateway behaves.
type mode int

const (
	serve     mode = iota // complete handshakes
	blackHole             // take packets and connections, never answer
	closed                // nothing listens: TCP is refused
)

// handshake is one handshake a fakeGateway completed.
type handshake struct {
	proto string // "quic" or "tls"
	addr  netip.Addr
	sni   string
}

// fakeGateway listens on one port on both loopback addresses, over UDP for
// QUIC and over TCP for TLS, and records each handshake it completes and
// each TCP connection a black-holed family takes.
type fakeGateway struct {
	port uint16

	mu         sync.Mutex
	handshakes []handshake
	swallowed  map[netip.Addr]int // TCP connections taken and never answered
}

func newFakeGateway(t *testing.T, cert tls.Certificate, v6, v4 mode) *fakeGateway {
	t.Helper()
	probe, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	_ = probe.Close()
	g := &fakeGateway{swallowed: map[netip.Addr]int{}}
	var lastErr error
	for range 20 {
		var closers []func()
		ok := true
		port := 0
		for _, fam := range []struct {
			addr netip.Addr
			m    mode
		}{{loop6, v6}, {loop4, v4}} {
			if fam.m == closed {
				continue
			}
			// Pick a new port through UDP. Windows reserves port ranges per
			// protocol, so a port free for TCP is not necessarily free for UDP.
			udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(fam.addr, uint16(port))))
			if err != nil {
				lastErr, ok = err, false
				break
			}
			closers = append(closers, func() { _ = udp.Close() })
			if port == 0 {
				port = udp.LocalAddr().(*net.UDPAddr).Port
			}
			tcp, err := net.Listen("tcp", netip.AddrPortFrom(fam.addr, uint16(port)).String())
			if err != nil {
				lastErr, ok = err, false
				break
			}
			closers = append(closers, func() { _ = tcp.Close() })
			if fam.m == blackHole {
				go g.swallow(tcp, fam.addr)
				continue // the UDP socket takes datagrams and never reads them
			}
			ln, err := quic.Listen(udp, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{http3.NextProtoH3}, MinVersion: tls.VersionTLS13}, &quic.Config{EnableDatagrams: true})
			if err != nil {
				lastErr, ok = err, false
				break
			}
			closers = append(closers, func() { _ = ln.Close() })
			go g.acceptQUIC(ln, fam.addr)
			go g.acceptTLS(tls.NewListener(tcp, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{http2.NextProtoTLS}, MinVersion: tls.VersionTLS13}), fam.addr)
		}
		if !ok || port == 0 {
			for _, c := range closers {
				c()
			}
			if port == 0 && ok {
				t.Fatal("fakeGateway needs one family that listens")
			}
			continue
		}
		t.Cleanup(func() {
			for _, c := range closers {
				c()
			}
		})
		g.port = uint16(port)
		return g
	}
	t.Fatalf("no port free on both loopback addresses: %v", lastErr)
	return nil
}

func (g *fakeGateway) acceptQUIC(ln *quic.Listener, addr netip.Addr) {
	for {
		c, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		g.record(handshake{"quic", addr, c.ConnectionState().TLS.ServerName})
	}
}

func (g *fakeGateway) acceptTLS(ln net.Listener, addr netip.Addr) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			tc := c.(*tls.Conn)
			if tc.Handshake() == nil {
				g.record(handshake{"tls", addr, tc.ConnectionState().ServerName})
			}
			// Hold the connection until the client closes it.
			_, _ = tc.Read(make([]byte, 1))
			_ = tc.Close()
		}()
	}
}

// swallow takes TCP connections and never answers them, as a path that
// passes the TCP handshake and loses everything after it does.
func (g *fakeGateway) swallow(ln net.Listener, addr netip.Addr) {
	var held []net.Conn
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		held = append(held, c)
		g.mu.Lock()
		g.swallowed[addr]++
		g.mu.Unlock()
	}
}

func (g *fakeGateway) record(h handshake) {
	g.mu.Lock()
	g.handshakes = append(g.handshakes, h)
	g.mu.Unlock()
}

// seen returns the handshakes completed so far, waiting briefly until there
// are n, for the server side of ones the client already completed.
func (g *fakeGateway) seen(t *testing.T, n int) []handshake {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		g.mu.Lock()
		out := slices.Clone(g.handshakes)
		g.mu.Unlock()
		if len(out) >= n || time.Now().After(deadline) {
			return out
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (g *fakeGateway) swallowedBy(a netip.Addr) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.swallowed[a]
}

// gatewayConfig is a Config whose endpoint is gatewayName on g's port,
// resolved by lk and verified against roots, with a book as a driver has
// one.
func gatewayConfig(t *testing.T, g *fakeGateway, lk *fakeLookup, roots *x509.CertPool) Config {
	t.Helper()
	cfg, err := Config{
		Endpoint:    net.JoinHostPort(gatewayName, strconv.Itoa(int(g.port))),
		Authority:   gatewayName,
		VPC:         "ns/net",
		RootCAs:     roots,
		DialTimeout: 5 * time.Second,
	}.withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	cfg.gateway = &gatewayBook{}
	cfg.lookup = lk.lookup
	return cfg
}

// dialQUICFor dials QUIC as dialH3 does and returns the address the
// connection reached. The connection stays open until the test ends, so the
// fake gateway sees its handshake complete.
func dialQUICFor(t *testing.T, cfg Config) (netip.Addr, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), cfg.DialTimeout)
	defer cancel()
	qc, err := dialGatewayQUIC(ctx, cfg, cfg.tlsConfig(http3.NextProtoH3), h3QUICConfig())
	if err != nil {
		return netip.Addr{}, err
	}
	t.Cleanup(func() { _ = qc.CloseWithError(0, "") })
	return qc.RemoteAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(), nil
}

// dialTLSFor dials TLS as dialH2 does and returns the address the
// connection reached. The connection stays open until the test ends.
func dialTLSFor(t *testing.T, cfg Config) (netip.Addr, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), cfg.DialTimeout)
	defer cancel()
	tc, err := dialGatewayTLS(ctx, cfg, cfg.tlsConfig(http2.NextProtoTLS))
	if err != nil {
		return netip.Addr{}, err
	}
	t.Cleanup(func() { _ = tc.Close() })
	if tc.ConnectionState().ServerName != gatewayName && cfg.ServerName == gatewayName {
		t.Errorf("TLS sent server name %q", tc.ConnectionState().ServerName)
	}
	return tc.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap(), nil
}

// cycle dials QUIC and then TLS from one resolution, as a driver's
// connection attempt does when HTTP/3 is refused after its handshake, and
// returns the address each reached.
func cycle(t *testing.T, cfg Config) (h3, h2 netip.Addr) {
	t.Helper()
	cfg.gateway.newCycle()
	h3, err := dialQUICFor(t, cfg)
	if err != nil {
		t.Fatalf("QUIC dial: %v", err)
	}
	h2, err = dialTLSFor(t, cfg)
	if err != nil {
		t.Fatalf("TLS dial: %v", err)
	}
	return h3, h2
}

func TestOrderGateway(t *testing.T) {
	a4, b4 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	a6, b6 := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	for _, tt := range []struct {
		name  string
		addrs []netip.Addr
		first netip.Addr
		want  []netip.Addr
	}{
		{"IPv6 listed first", []netip.Addr{a6, b6, a4, b4}, netip.Addr{}, []netip.Addr{a6, a4, b6, b4}},
		{"IPv4 listed first", []netip.Addr{a4, a6, b4}, netip.Addr{}, []netip.Addr{a4, a6, b4}},
		{"remembered IPv4", []netip.Addr{a6, b6, a4, b4}, b4, []netip.Addr{b4, a6, a4, b6}},
		{"remembered gone", []netip.Addr{a6, a4}, b4, []netip.Addr{a6, a4}},
		{"one family", []netip.Addr{a4, b4}, b4, []netip.Addr{b4, a4}},
	} {
		got := orderGateway(tt.addrs, tt.first, 443)
		var addrs []netip.Addr
		for _, ap := range got {
			if ap.Port() != 443 {
				t.Errorf("%s: port %d", tt.name, ap.Port())
			}
			addrs = append(addrs, ap.Addr())
		}
		if !slices.Equal(addrs, tt.want) {
			t.Errorf("%s: order %v, want %v", tt.name, addrs, tt.want)
		}
	}
}

// For a dual-stack name, HTTP/3 and HTTP/2 reach the same address, the one
// the resolver lists first, as a plain TCP dial would pick; quic.DialAddr
// would have taken IPv4 for HTTP/3 whatever the order. TLS sends and
// verifies the name: the certificate has no IP address in it.
func TestBothVersionsDialOneGatewayAddress(t *testing.T) {
	cert, roots := gatewayCert(t)
	for _, first := range []netip.Addr{loop6, loop4} {
		t.Run(first.String(), func(t *testing.T) {
			g := newFakeGateway(t, cert, serve, serve)
			other := loop4
			if first == loop4 {
				other = loop6
			}
			lk := &fakeLookup{addrs: []netip.Addr{first, other}}
			cfg := gatewayConfig(t, g, lk, roots)
			if h3, h2 := cycle(t, cfg); h3 != first || h2 != first {
				t.Errorf("HTTP/3 reached %v and HTTP/2 %v, want both %v", h3, h2, first)
			}
			got := g.seen(t, 2)
			if len(got) != 2 {
				t.Fatalf("handshakes %v, want one QUIC and one TLS", got)
			}
			for _, h := range got {
				if h.addr != first {
					t.Errorf("%s handshake reached %v, want %v", h.proto, h.addr, first)
				}
				if h.sni != gatewayName {
					t.Errorf("%s handshake sent server name %q, want %q", h.proto, h.sni, gatewayName)
				}
			}
			if n := lk.count(); n != 1 {
				t.Errorf("resolved %d times in one cycle, want once", n)
			}
		})
	}
}

// The certificate is still verified against the name: a name it doesn't
// cover fails on both versions.
func TestGatewayVerifiesServerName(t *testing.T) {
	cert, roots := gatewayCert(t)
	g := newFakeGateway(t, cert, serve, serve)
	cfg := gatewayConfig(t, g, &fakeLookup{addrs: []netip.Addr{loop6, loop4}}, roots)
	cfg.ServerName = "other.test"
	cfg.DialTimeout = time.Second
	if _, err := dialQUICFor(t, cfg); err == nil {
		t.Error("QUIC dial verified a certificate for another name")
	}
	if _, err := dialTLSFor(t, cfg); err == nil {
		t.Error("TLS dial verified a certificate for another name")
	}
}

// When the preferred family refuses, the other is tried at once, and the
// address that answered goes first in the next cycles, on both versions,
// although the resolver still lists the other family first.
func TestGatewayFallsBackWhenRefusedAndRemembers(t *testing.T) {
	shortenAttemptDelay(t, 2*time.Second)
	cert, roots := gatewayCert(t)
	g := newFakeGateway(t, cert, closed, serve)
	lk := &fakeLookup{addrs: []netip.Addr{loop6, loop4}}
	cfg := gatewayConfig(t, g, lk, roots)

	start := time.Now()
	if _, err := dialTLSFor(t, cfg); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took >= gatewayAttemptDelay {
		t.Errorf("fell back after %v, want at once on a refusal", took)
	}
	if got := cfg.gateway.remembered(); got != loop4 {
		t.Fatalf("remembered %v, want %v", got, loop4)
	}
	if h3, h2 := cycle(t, cfg); h3 != loop4 || h2 != loop4 {
		t.Errorf("HTTP/3 reached %v and HTTP/2 %v, want both %v", h3, h2, loop4)
	}
}

// A black-holed preferred family costs the attempt delay, not the dial
// timeout, on both versions; the address that answered is remembered and
// the next cycle goes straight to it.
func TestGatewayFallsBackWhenBlackHoled(t *testing.T) {
	shortenAttemptDelay(t, 300*time.Millisecond)
	cert, roots := gatewayCert(t)
	g := newFakeGateway(t, cert, blackHole, serve)
	lk := &fakeLookup{addrs: []netip.Addr{loop6, loop4}}
	cfg := gatewayConfig(t, g, lk, roots)

	for _, dial := range []struct {
		name string
		fn   func(*testing.T, Config) (netip.Addr, error)
	}{{"QUIC", dialQUICFor}, {"TLS", dialTLSFor}} {
		cfg.gateway.forget()
		cfg.gateway.newCycle()
		start := time.Now()
		got, err := dial.fn(t, cfg)
		if err != nil {
			t.Fatalf("%s: %v", dial.name, err)
		}
		if got != loop4 {
			t.Errorf("%s reached %v, want %v", dial.name, got, loop4)
		}
		if took := time.Since(start); took < gatewayAttemptDelay || took > gatewayAttemptDelay+2*time.Second {
			t.Errorf("%s fell back after %v, want about %v", dial.name, took, gatewayAttemptDelay)
		}
		if got := cfg.gateway.remembered(); got != loop4 {
			t.Errorf("%s: remembered %v, want %v", dial.name, got, loop4)
		}
	}
	swallowed := g.swallowedBy(loop6)

	// A reconnect: both versions go to the remembered address first and
	// don't wait for the black-holed one.
	start := time.Now()
	h3, h2 := cycle(t, cfg)
	if took := time.Since(start); took >= gatewayAttemptDelay {
		t.Errorf("reconnect took %v, want under %v", took, gatewayAttemptDelay)
	}
	if h3 != loop4 || h2 != loop4 {
		t.Errorf("HTTP/3 reached %v and HTTP/2 %v, want both %v", h3, h2, loop4)
	}
	if got := g.swallowedBy(loop6); got != swallowed {
		t.Errorf("reconnect opened %d TCP connections to the black-holed address", got-swallowed)
	}
}

// Each cycle resolves again. The remembered address stays first while the
// name still resolves to it, whatever the order, and is dropped once it
// doesn't, so a moved gateway is followed. A failed lookup reuses the last
// resolution.
func TestGatewayFollowsResolution(t *testing.T) {
	cert, roots := gatewayCert(t)
	g := newFakeGateway(t, cert, serve, serve)
	lk := &fakeLookup{addrs: []netip.Addr{loop4, loop6}}
	cfg := gatewayConfig(t, g, lk, roots)

	var addrs []netip.Addr
	step := func() {
		h3, h2 := cycle(t, cfg)
		addrs = append(addrs, h3, h2)
	}
	step() // remembers IPv4, which the resolver listed first
	lk.set([]netip.Addr{loop6, loop4}, nil)
	step() // still IPv4: it's remembered and still listed
	lk.set(nil, errors.New("resolver down"))
	step() // the last resolution serves
	lk.set([]netip.Addr{loop6}, nil)
	step() // IPv4 left the resolution: IPv6

	want := []netip.Addr{loop4, loop4, loop4, loop4, loop4, loop4, loop6, loop6}
	if !slices.Equal(addrs, want) {
		t.Errorf("cycles reached %v, want %v", addrs, want)
	}
	if n := lk.count(); n != 4 {
		t.Errorf("resolved %d times in 4 cycles, want once per cycle", n)
	}

	// Without a last resolution, a failed lookup fails the dial.
	lk.set(nil, errors.New("resolver down"))
	cfg.gateway.forget()
	if _, err := dialTLSFor(t, cfg); err == nil {
		t.Error("dialed with no resolution")
	}
}

// An endpoint that is an IP address is dialed as it is, without a lookup.
func TestGatewayIPLiteral(t *testing.T) {
	for _, ep := range []string{"192.0.2.1:443", "[2001:db8::1]:8443", "[::ffff:192.0.2.1]:443"} {
		cfg, err := Config{Endpoint: ep, Authority: gatewayName, VPC: "ns/net"}.withDefaults()
		if err != nil {
			t.Fatal(err)
		}
		cfg.gateway = &gatewayBook{}
		cfg.lookup = func(context.Context, string) ([]netip.Addr, error) {
			t.Errorf("%s: looked up an IP address", ep)
			return nil, errors.New("no lookup")
		}
		got, _, err := cfg.gatewayAddrs(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		want := netip.MustParseAddrPort(ep)
		want = netip.AddrPortFrom(want.Addr().Unmap(), want.Port())
		if len(got) != 1 || got[0] != want {
			t.Errorf("%s: addresses %v, want [%v]", ep, got, want)
		}
	}
}

// A lookup and a handshake that began before a network change leave
// nothing in the book: what they learned may be the old network's.
func TestGatewayForgetDropsInFlight(t *testing.T) {
	a := netip.MustParseAddr("2001:db8::1")
	b := &gatewayBook{}
	entered, release := make(chan struct{}), make(chan struct{})
	slow := func(context.Context, string) ([]netip.Addr, error) {
		close(entered)
		<-release
		return []netip.Addr{a}, nil
	}
	done := make(chan uint64)
	go func() {
		addrs, _, epoch, err := b.resolve(t.Context(), gatewayName, slow)
		if err != nil || !slices.Equal(addrs, []netip.Addr{a}) {
			t.Errorf("resolve = %v, %v; want [%v]", addrs, err, a)
		}
		done <- epoch
	}()
	<-entered
	b.forget()
	close(release)
	epoch := <-done
	b.connected(a, epoch) // the handshake of the dial that used the lookup
	b.mu.Lock()
	addrs, fresh, last := b.addrs, b.fresh, b.last
	b.mu.Unlock()
	if addrs != nil || fresh || last.IsValid() {
		t.Errorf("after forget the book holds addrs %v, fresh %v, last %v from the old network", addrs, fresh, last)
	}

	// A lookup and a handshake on the new network are remembered.
	fast := func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{a}, nil }
	if _, _, epoch, err := b.resolve(t.Context(), gatewayName, fast); err != nil {
		t.Fatal(err)
	} else {
		b.connected(a, epoch)
	}
	if got := b.remembered(); got != a {
		t.Errorf("remembered %v after a handshake on the new network, want %v", got, a)
	}
}

// shortenAttemptLimit sets gatewayAttemptLimit for one test.
func shortenAttemptLimit(t *testing.T, d time.Duration) {
	t.Helper()
	old := gatewayAttemptLimit
	gatewayAttemptLimit = d
	t.Cleanup(func() { gatewayAttemptLimit = old })
}

// testGatewayAddrs returns n documentation addresses on port 443.
func testGatewayAddrs(n int) []netip.AddrPort {
	var addrs []netip.AddrPort
	for i := range n {
		addrs = append(addrs, netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), 443))
	}
	return addrs
}

// attemptTracker records what raceGateway's attempts do: the most that
// were live at once, a live attempt being one whose context is not yet
// cancelled, and how many dials have not returned.
type attemptTracker struct {
	mu       sync.Mutex
	ctxs     []context.Context
	peak     int
	inFlight atomic.Int32
}

// enter records the start of a dial; the caller defers the function it
// returns.
func (r *attemptTracker) enter(ctx context.Context) func() {
	r.inFlight.Add(1)
	r.mu.Lock()
	r.ctxs = append(r.ctxs, ctx)
	live := 0
	for _, c := range r.ctxs {
		if c.Err() == nil {
			live++
		}
	}
	r.peak = max(r.peak, live)
	r.mu.Unlock()
	return func() { r.inFlight.Add(-1) }
}

func (r *attemptTracker) check(t *testing.T) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.peak > gatewayMaxAttempts {
		t.Errorf("%d attempts were live at once, want at most %d", r.peak, gatewayMaxAttempts)
	}
	if n := r.inFlight.Load(); n != 0 {
		t.Errorf("%d dials still running after the race returned", n)
	}
}

// Attempts that hang start one delay apart, up to gatewayMaxAttempts at
// once; the next address starts when one of them fails.
func TestRaceGatewayBoundsAttempts(t *testing.T) {
	shortenAttemptDelay(t, time.Millisecond)
	shortenAttemptLimit(t, time.Hour)
	addrs := testGatewayAddrs(6)
	var tr attemptTracker
	started := make(chan netip.AddrPort, len(addrs))
	fail := make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	var raceErr error
	// The race reads the shortened durations until it returns, so it ends
	// before they are restored, even when the test fails early.
	t.Cleanup(func() { cancel(); <-done })
	go func() {
		defer close(done)
		_, _, raceErr = raceGateway(ctx, addrs, func(ctx context.Context, a netip.AddrPort) (string, error) {
			defer tr.enter(ctx)()
			started <- a
			if a == addrs[0] {
				select {
				case <-fail:
					return "", errors.New("refused")
				case <-ctx.Done():
					return "", ctx.Err()
				}
			}
			<-ctx.Done()
			return "", ctx.Err()
		}, func(string) {})
	}()
	// Each attempt runs in its own goroutine, so with a 1 ms delay a busy
	// host can report them out of order. Check which addresses started,
	// not the order their reports arrived in.
	first := map[netip.AddrPort]bool{}
	for range gatewayMaxAttempts {
		first[<-started] = true
	}
	for i := range gatewayMaxAttempts {
		if !first[addrs[i]] {
			t.Fatalf("the first %d attempts dialed %v, want %v", gatewayMaxAttempts, first, addrs[:gatewayMaxAttempts])
		}
	}
	select {
	case a := <-started:
		t.Fatalf("%v started with %d attempts running", a, gatewayMaxAttempts)
	case <-time.After(50 * time.Millisecond):
	}
	close(fail)
	if a := <-started; a != addrs[gatewayMaxAttempts] {
		t.Errorf("after a failure %v started, want %v", a, addrs[gatewayMaxAttempts])
	}
	cancel()
	<-done
	if raceErr == nil {
		t.Error("race succeeded with every attempt failing")
	}
	tr.check(t)
}

// When the first addresses hang, as HTTP/2 to a black-holed address does
// until the dial timeout, each gives way after gatewayAttemptLimit, so a
// reachable address further down the list is still tried. Each attempt
// given up is cancelled before the next starts, and a connection it
// established anyway is closed before the race returns.
func TestRaceGatewayGivesUpHungAttempts(t *testing.T) {
	shortenAttemptDelay(t, time.Millisecond)
	shortenAttemptLimit(t, 20*time.Millisecond)
	addrs := testGatewayAddrs(5)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var tr attemptTracker
	var discarded atomic.Int32
	start := time.Now()
	got, addr, err := raceGateway(ctx, addrs, func(ctx context.Context, a netip.AddrPort) (string, error) {
		defer tr.enter(ctx)()
		if a == addrs[3] {
			// Late enough that the attempts given up first have
			// reported back.
			time.Sleep(100 * time.Millisecond)
			return a.String(), nil
		}
		<-ctx.Done()
		// A handshake that finished as the cancel arrived, after a
		// moment to close down.
		time.Sleep(5 * time.Millisecond)
		return a.String(), nil
	}, func(string) { discarded.Add(1) })
	if err != nil || addr != addrs[3] || got != addrs[3].String() {
		t.Fatalf("race = %q, %v, %v after %v; want the fourth address", got, addr, err, time.Since(start))
	}
	if n := discarded.Load(); n != int32(len(addrs)-1) {
		t.Errorf("closed %d connections of the other attempts by return, want %d", n, len(addrs)-1)
	}
	tr.check(t)
}

// Once no address is left untried, the attempts still running are not cut
// off: a slow handshake that is the only one to succeed still wins.
func TestRaceGatewaySlowSoleAddress(t *testing.T) {
	shortenAttemptDelay(t, time.Millisecond)
	shortenAttemptLimit(t, 20*time.Millisecond)
	for _, tc := range []struct {
		name string
		slow int
		// others is what the addresses other than the slow one do.
		others func(ctx context.Context) error
	}{
		{"others hang", 4, func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }},
		{"others refuse", 0, func(context.Context) error { return errors.New("refused") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addrs := testGatewayAddrs(5)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			var tr attemptTracker
			got, addr, err := raceGateway(ctx, addrs, func(ctx context.Context, a netip.AddrPort) (string, error) {
				defer tr.enter(ctx)()
				if a != addrs[tc.slow] {
					return "", tc.others(ctx)
				}
				select {
				case <-time.After(5 * gatewayAttemptLimit):
					return a.String(), nil
				case <-ctx.Done():
					return "", ctx.Err()
				}
			}, func(string) {})
			if err != nil || addr != addrs[tc.slow] || got != addrs[tc.slow].String() {
				t.Fatalf("race = %q, %v, %v; want %v", got, addr, err, addrs[tc.slow])
			}
			tr.check(t)
		})
	}
}

// A connection established after another won the race is closed before the
// race returns.
func TestRaceGatewayClosesLateWinners(t *testing.T) {
	shortenAttemptDelay(t, 10*time.Millisecond)
	addrs := []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1]:443"), netip.MustParseAddrPort("192.0.2.1:443")}
	var discarded atomic.Int32
	got, addr, err := raceGateway(t.Context(), addrs, func(ctx context.Context, a netip.AddrPort) (string, error) {
		if a == addrs[0] {
			// A handshake that finished as the cancel arrived.
			<-ctx.Done()
		}
		return a.String(), nil
	}, func(string) { discarded.Add(1) })
	if err != nil || addr != addrs[1] || got != addrs[1].String() {
		t.Fatalf("race = %q, %v, %v; want the second address", got, addr, err)
	}
	if n := discarded.Load(); n != 1 {
		t.Errorf("closed %d late connections by return, want 1", n)
	}
}
