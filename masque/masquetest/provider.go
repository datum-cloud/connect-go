// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Package masquetest runs an in-process MASQUE CONNECT-IP provider for
// tests, so the masque driver and anything built on it can be tested end to
// end without a real provider.
//
// A [Provider] serves CONNECT-IP over HTTP/3 with HTTP Datagrams and over
// HTTP/2 Extended CONNECT with DATAGRAM capsules, on the same localhost port,
// as Datum's provider does. It follows the provider's rules that a client
// can observe: the :authority must match exactly, a missing credential gets
// 401 and a wrong credential or VPC 403, and a connector has one session at
// a time, so admitting a new session ends the previous one. It assigns the
// configured prefix, advertises the configured routes, and hands every
// packet a client sends to a handler, by default [EchoResponder].
//
// The HTTP/2 server needs Extended CONNECT, which Go enables only when the
// process starts with GODEBUG=http2xconnect=1. Call [Main] from TestMain to
// get it.
package masquetest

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
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"

	"go.datum.net/connect-go/masque"
)

// templatePath is the provider's scope-free URI template path.
const templatePath = "/.well-known/masque/ip/*/*/"

// Defaults for Options.
var (
	DefaultToken  = "masquetest-token"
	DefaultVPC    = "masquetest-ns/masquetest-vpc"
	DefaultPrefix = netip.MustParsePrefix("fd00:0:1::/96")
	DefaultRoutes = []netip.Prefix{netip.MustParsePrefix("fd20:0:ff::/48")}
)

// Options configures a Provider. Zero values take the defaults above.
type Options struct {
	// Token is the bearer credential the provider accepts.
	Token string
	// VPC is the Galactic-VPC selector the provider accepts.
	VPC string
	// Prefix is the connector prefix it assigns.
	Prefix netip.Prefix
	// Routes are the destinations it advertises.
	Routes []netip.Prefix
	// RouteDelay holds the route advertisement back this long after the
	// address assignment, while the session forwards packets.
	RouteDelay time.Duration
	// DisableHTTP3 leaves the UDP port unanswered, as if UDP were blocked,
	// so only HTTP/2 works.
	DisableHTTP3 bool
	// Handler answers each packet a client sends, returning the packets
	// to send back. Nil means EchoResponder.
	Handler func(pkt []byte) [][]byte
}

// Provider is an in-process MASQUE CONNECT-IP provider.
type Provider struct {
	opts      Options
	authority string
	roots     *x509.CertPool
	template  *uritemplate.Template

	udp net.PacketConn
	tcp net.Listener
	h3  *http3.Server
	h2  *http2.Server

	mu       sync.Mutex
	token    string
	h3Status int
	current  *session
	admitted []string
	h2Conns  map[net.Conn]struct{}
}

// delayed runs advertise now, or after RouteDelay in the background, where a
// failure is ignored: the session's own reads and writes see the same end.
func (p *Provider) delayed(ctx context.Context, advertise func() error) error {
	if p.opts.RouteDelay <= 0 {
		return advertise()
	}
	go func() {
		t := time.NewTimer(p.opts.RouteDelay)
		defer t.Stop()
		select {
		case <-t.C:
			_ = advertise()
		case <-ctx.Done():
		}
	}()
	return nil
}

// session is one admitted CONNECT-IP request.
type session struct {
	end  func()
	send func([]byte) error // writes raw capsule bytes; nil over HTTP/3
}

// New starts a provider on a localhost port and stops it when tb's test
// ends.
func New(tb testing.TB, opts Options) *Provider {
	tb.Helper()
	if opts.Token == "" {
		opts.Token = DefaultToken
	}
	if opts.VPC == "" {
		opts.VPC = DefaultVPC
	}
	if !opts.Prefix.IsValid() {
		opts.Prefix = DefaultPrefix
	}
	if opts.Routes == nil {
		opts.Routes = DefaultRoutes
	}
	if opts.Handler == nil {
		opts.Handler = EchoResponder
	}

	cert, roots, err := selfSigned()
	if err != nil {
		tb.Fatalf("masquetest: certificate: %v", err)
	}
	tcp, udp, err := listen(opts.DisableHTTP3)
	if err != nil {
		tb.Fatalf("masquetest: listen: %v", err)
	}
	p := &Provider{
		opts:      opts,
		authority: tcp.Addr().String(),
		roots:     roots,
		tcp:       tcp,
		udp:       udp,
		token:     opts.Token,
		h2Conns:   map[net.Conn]struct{}{},
	}
	p.template = uritemplate.MustNew("https://" + p.authority + templatePath)

	if udp != nil {
		p.h3 = &http3.Server{
			Handler:         http.HandlerFunc(p.serveH3),
			EnableDatagrams: true,
			TLSConfig:       tlsConfig(cert, http3.NextProtoH3),
			QUICConfig:      &quic.Config{EnableDatagrams: true},
		}
		go func() { _ = p.h3.Serve(udp) }()
	}
	p.h2 = &http2.Server{}
	go p.acceptH2(tls.NewListener(tcp, tlsConfig(cert, http2.NextProtoTLS)))

	tb.Cleanup(p.Close)
	return p
}

// Config is a masque.Config that reaches this provider. Its DialTimeout is
// one second, so a test with DisableHTTP3 falls back quickly.
func (p *Provider) Config() masque.Config {
	return masque.Config{
		Authority:   p.authority,
		RootCAs:     p.roots,
		VPC:         p.opts.VPC,
		DialTimeout: time.Second,
	}
}

// Authority is the provider's host:port, which it expects as :authority.
func (p *Provider) Authority() string { return p.authority }

// RootCAs verifies the provider's certificate, issued for 127.0.0.1 and
// localhost.
func (p *Provider) RootCAs() *x509.CertPool { return p.roots }

// Token is the credential the provider accepts now.
func (p *Provider) Token() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.token
}

// SetToken rotates the accepted credential. Requests with the old one get
// 403, as a stale credential revision does. Open sessions stay open.
func (p *Provider) SetToken(token string) {
	p.mu.Lock()
	p.token = token
	p.mu.Unlock()
}

// RefuseHTTP3 makes the provider answer every HTTP/3 request with code,
// before admitting it, as the provider does with 503 when the path can't
// carry its MTU probe. Zero admits HTTP/3 again.
func (p *Provider) RefuseHTTP3(code int) {
	p.mu.Lock()
	p.h3Status = code
	p.mu.Unlock()
}

// Admitted lists the transport, "h3" or "h2", of every session the
// provider admitted, oldest first.
func (p *Provider) Admitted() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.admitted...)
}

// EndSession ends the open session, if any, as the provider does when a
// grant expires or a lease is lost.
func (p *Provider) EndSession() {
	p.mu.Lock()
	s := p.current
	p.current = nil
	p.mu.Unlock()
	if s != nil {
		s.end()
	}
}

// SendCapsule writes raw, which may be any bytes, unmodified to the open
// HTTP/2 session's stream. It is a test fixture hook for sending capsules
// the provider never would, such as malformed or oversized ones.
// It fails when no session is open or the session uses HTTP/3.
func (p *Provider) SendCapsule(raw []byte) error {
	p.mu.Lock()
	s := p.current
	p.mu.Unlock()
	if s == nil {
		return errors.New("masquetest: no open session")
	}
	if s.send == nil {
		return errors.New("masquetest: SendCapsule needs an HTTP/2 session")
	}
	return s.send(raw)
}

// Close stops the provider and ends every session.
func (p *Provider) Close() {
	p.EndSession()
	if p.h3 != nil {
		_ = p.h3.Close()
		_ = p.udp.Close()
	}
	_ = p.tcp.Close()
	p.mu.Lock()
	for c := range p.h2Conns {
		_ = c.Close()
	}
	p.mu.Unlock()
}

// admit applies the provider's request checks and returns the status to
// refuse with, or zero.
func (p *Provider) admit(r *http.Request) int {
	if r.Host != p.authority {
		return http.StatusBadRequest
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	token = strings.TrimSpace(token)
	if !ok || token == "" {
		return http.StatusUnauthorized
	}
	if token != p.Token() || r.Header.Get("Galactic-VPC") != p.opts.VPC {
		return http.StatusForbidden
	}
	return 0
}

// register makes s the connector's session and ends the one it replaces.
func (p *Provider) register(transport string, end func(), send func([]byte) error) *session {
	s := &session{end: end, send: send}
	p.mu.Lock()
	old := p.current
	p.current = s
	p.admitted = append(p.admitted, transport)
	p.mu.Unlock()
	if old != nil {
		old.end()
	}
	return s
}

func (p *Provider) unregister(s *session) {
	p.mu.Lock()
	if p.current == s {
		p.current = nil
	}
	p.mu.Unlock()
}

// serveH3 serves CONNECT-IP over HTTP/3.
func (p *Provider) serveH3(w http.ResponseWriter, r *http.Request) {
	req, err := connectip.ParseProxyRequest(r, p.template)
	if err != nil {
		code := http.StatusBadRequest
		if pe, ok := errors.AsType[*connectip.ProxyRequestParseError](err); ok {
			code = pe.HTTPStatus
		}
		w.WriteHeader(code)
		return
	}
	if code := p.admit(r); code != 0 {
		w.WriteHeader(code)
		return
	}
	p.mu.Lock()
	refuse := p.h3Status
	p.mu.Unlock()
	if refuse != 0 {
		w.WriteHeader(refuse)
		return
	}
	conn, err := (&connectip.Proxy{}).Proxy(w, req)
	if err != nil {
		return
	}
	s := p.register("h3", func() { _ = conn.Close() }, nil)
	defer p.unregister(s)
	defer conn.Close()

	if err := conn.AssignAddresses([]netip.Prefix{p.opts.Prefix}); err != nil {
		return
	}
	routes := make([]connectip.IPRoute, 0, len(p.opts.Routes))
	for _, rt := range p.opts.Routes {
		routes = append(routes, connectip.IPRoute{StartIP: rt.Masked().Addr(), EndIP: lastAddr(rt)})
	}
	advertise := func() error { return conn.AdvertiseRoute(routes) }
	if p.delayed(r.Context(), advertise) != nil {
		return
	}
	buf := make([]byte, 65535)
	for {
		n, err := conn.ReadPacket(buf)
		if err != nil {
			return
		}
		for _, reply := range p.opts.Handler(buf[:n]) {
			if _, err := conn.WritePacket(reply); err != nil {
				return
			}
		}
	}
}

// acceptH2 serves HTTP/2 on every TLS connection ln accepts.
func (p *Provider) acceptH2(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		p.h2Conns[c] = struct{}{}
		p.mu.Unlock()
		go func() {
			// ServeConn checks the TLS version, which is only known once
			// the handshake is done.
			if tc, ok := c.(*tls.Conn); ok {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				err := tc.HandshakeContext(ctx)
				cancel()
				if err != nil {
					_ = c.Close()
					return
				}
			}
			p.h2.ServeConn(c, &http2.ServeConnOpts{Handler: http.HandlerFunc(p.serveH2)})
			p.mu.Lock()
			delete(p.h2Conns, c)
			p.mu.Unlock()
		}()
	}
}

// serveH2 serves CONNECT-IP over HTTP/2 Extended CONNECT, carrying packets
// in DATAGRAM capsules on the request stream.
func (p *Provider) serveH2(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect || r.Header.Get(":protocol") != "connect-ip" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if r.URL.Path != templatePath {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if code := p.admit(r); code != 0 {
		w.WriteHeader(code)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Capsule-Protocol", "?1")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	// write fails once the handler is returning, as w must not be used
	// after it returns.
	var (
		wmu   sync.Mutex
		ended bool
	)
	defer func() {
		wmu.Lock()
		ended = true
		wmu.Unlock()
	}()
	write := func(b []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		if ended {
			return net.ErrClosed
		}
		if _, err := w.Write(b); err != nil {
			return err
		}
		flusher.Flush()
		return nil
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	s := p.register("h2", cancel, write)
	defer p.unregister(s)

	if write(addressAssignCapsule(p.opts.Prefix)) != nil {
		return
	}
	if p.delayed(ctx, func() error { return write(routeAdvertisementCapsule(p.opts.Routes)) }) != nil {
		return
	}

	// The reader writes replies through w, so the handler waits for it
	// before returning: w must not be used after the handler returns, nor
	// r.Body read. Closing r.Body ends a read the reader is blocked in.
	readerDone := make(chan struct{})
	defer func() {
		cancel()
		_ = r.Body.Close()
		<-readerDone
	}()
	go func() {
		defer close(readerDone)
		defer cancel()
		capsules := newCapsuleReader(r.Body)
		for {
			typ, v, err := capsules.next()
			if err != nil {
				return
			}
			if typ != capsuleDatagram {
				continue
			}
			pkt, ok := datagramPayload(v)
			if !ok {
				continue
			}
			for _, reply := range p.opts.Handler(pkt) {
				if write(datagramCapsule(reply)) != nil {
					return
				}
			}
		}
	}()
	<-ctx.Done()
}

// listen opens a TCP listener on a free localhost port and, unless
// disableUDP, a UDP socket on the same port number.
func listen(disableUDP bool) (net.Listener, net.PacketConn, error) {
	var lastErr error
	for range 20 {
		tcp, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, nil, err
		}
		if disableUDP {
			return tcp, nil, nil
		}
		port := tcp.Addr().(*net.TCPAddr).Port
		udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err == nil {
			return tcp, udp, nil
		}
		_ = tcp.Close()
		lastErr = err
	}
	return nil, nil, fmt.Errorf("no port free for both TCP and UDP: %w", lastErr)
}

func tlsConfig(cert tls.Certificate, alpn string) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{alpn},
		MinVersion:   tls.VersionTLS13,
	}
}

// selfSigned makes a certificate for 127.0.0.1, ::1 and localhost, and a
// pool that trusts it.
func selfSigned() (tls.Certificate, *x509.CertPool, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "masquetest"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, roots, nil
}

// lastAddr is the last address in p.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}
