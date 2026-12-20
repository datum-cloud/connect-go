// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Package masquetest runs an in-process MASQUE CONNECT-IP provider for
// tests, so a connect.Client and anything built on it can be tested end to
// end without a real provider.
//
// A [Provider] serves CONNECT-IP over HTTP/3 with HTTP Datagrams and over
// HTTP/2 Extended CONNECT with DATAGRAM capsules, on the same localhost port,
// as Datum's provider does. It follows the provider's rules that a client
// can observe: the :authority must match exactly, a missing credential gets
// 401 and a wrong credential or VPC 403, and a connector has one session at
// a time, so admitting a new session ends the previous one. With
// [Options.AuthorizedKey] it also verifies Connector key tokens as the
// provider does. It assigns the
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
	"crypto/ed25519"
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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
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
	// DefaultContractVersions is the contract version the provider
	// supports unless Options says otherwise.
	DefaultContractVersions = []string{"0.3"}
)

// Reasons the provider gives with SESSION_END, as the contract defines them.
const (
	ReasonNone         uint64 = 0 // no reason given
	ReasonReplaced     uint64 = 1 // another client took over the connector
	ReasonCredential   uint64 = 2 // the credential expired or was retired
	ReasonNewerSession uint64 = 3 // a newer session of the same client took over
)

// sessionEndVersion is the first contract version whose sessions get a
// SESSION_END capsule when the provider ends them on purpose.
const sessionEndVersion = "0.2"

// Request is one request the provider received.
type Request struct {
	// HTTP is "h3" or "h2".
	HTTP string
	// Status is what the provider answered: 200 for an admitted session.
	Status int
	// Header holds the request's headers, with canonical names.
	Header http.Header
	// Time is when the request arrived.
	Time time.Time
}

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
	// ContractVersions are the contract versions the provider supports.
	// Nil means DefaultContractVersions. A request whose
	// galactic-contract-version header is missing, or names another
	// version, is refused with a 400 and a galactic-contract-versions
	// header listing these.
	ContractVersions []string
	// NoAssignment makes the provider admit a session and send no address
	// assignment, so the client's wait for one runs out.
	NoAssignment bool
	// Handler answers each packet a client sends, returning the packets
	// to send back. Nil means EchoResponder.
	Handler func(pkt []byte) [][]byte
	// Host is the host name the provider expects in :authority, with its
	// port, in place of its address. It lets a test use a credential that
	// names the gateway host, such as a Connector key's. Config then
	// dials the provider's address and verifies its certificate, which is
	// issued for localhost, as localhost.
	Host string
	// AuthorizedKey is an Ed25519 public key whose Connector key tokens
	// (dck1.<payload>.<signature>) the provider accepts for VPC, as the
	// provider does: the token must be signed by the key and name the
	// key, the request's Galactic-VPC and the host of :authority, and the
	// request must arrive between 60 s before its iat and 60 s after its
	// exp, which is at most 300 s after iat. A token that fails those
	// checks gets 401, and a valid one for another VPC 403. Nil accepts
	// Token only.
	AuthorizedKey ed25519.PublicKey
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
	prefix   netip.Prefix   // what the provider assigns to a session
	routes   []netip.Prefix // what it advertises
	h3Status int
	status   int         // refuse every request with it, after the checks
	header   http.Header // headers to refuse with status
	keyCode  int         // refuse valid key tokens with it, until keyUntil
	keyUntil time.Time   // zero refuses with keyCode for good
	current  *session
	admitted []string
	requests []Request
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
	version  string // the contract version its request carried
	clientID string // the client ID its request carried

	// end closes the session cleanly. A non-nil value is sent first, in a
	// SESSION_END capsule.
	end func(value []byte)
	// reset aborts the session's stream without a clean close.
	reset func()
	// send writes raw capsule bytes to the session.
	send func([]byte) error
	// deliver sends one IP packet to the session's client, as the
	// provider sends a Handler's replies.
	deliver func(pkt []byte) error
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
	if opts.ContractVersions == nil {
		opts.ContractVersions = DefaultContractVersions
	}

	cert, roots, err := selfSigned()
	if err != nil {
		tb.Fatalf("masquetest: certificate: %v", err)
	}
	tcp, udp, err := listen(opts.DisableHTTP3)
	if err != nil {
		tb.Fatalf("masquetest: listen: %v", err)
	}
	authority := tcp.Addr().String()
	if opts.Host != "" {
		_, port, _ := net.SplitHostPort(authority)
		authority = net.JoinHostPort(opts.Host, port)
	}
	p := &Provider{
		opts:      opts,
		authority: authority,
		roots:     roots,
		tcp:       tcp,
		udp:       udp,
		token:     opts.Token,
		prefix:    opts.Prefix,
		routes:    opts.Routes,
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
// one second, so a test with DisableHTTP3 falls back quickly. With
// Options.Host, its Authority names that host, and its Endpoint and
// ServerName are the provider's address and localhost.
func (p *Provider) Config() masque.Config {
	cfg := masque.Config{
		Authority:   p.authority,
		RootCAs:     p.roots,
		VPC:         p.opts.VPC,
		DialTimeout: time.Second,
	}
	if p.opts.Host != "" {
		cfg.Endpoint = p.tcp.Addr().String()
		cfg.ServerName = "localhost"
	}
	return cfg
}

// Authority is the provider's host:port, which it expects as :authority.
func (p *Provider) Authority() string { return p.authority }

// RefuseKey makes the provider answer every request whose Connector key
// token passes its checks with code until until, as the provider answers
// 401 for a key it doesn't know of yet and 403 for a key authorized for
// another VPC. A zero until refuses until the next call; a zero code
// admits valid key tokens again.
func (p *Provider) RefuseKey(code int, until time.Time) {
	p.mu.Lock()
	p.keyCode, p.keyUntil = code, until
	p.mu.Unlock()
}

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

// Refuse makes the provider answer every request, over HTTP/3 and HTTP/2,
// with code and header once it passes the request checks, as the provider
// does with a 503 and a Retry-After while a connector's previous session is
// still being released. Zero admits requests again. RefuseHTTP3 takes
// precedence for HTTP/3 requests.
func (p *Provider) Refuse(code int, header http.Header) {
	p.mu.Lock()
	p.status = code
	p.header = header.Clone()
	p.mu.Unlock()
}

// refusal is the status and headers that Refuse set, or zero.
func (p *Provider) refusal() (int, http.Header) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.status, p.header.Clone()
}

// Admitted lists the transport, "h3" or "h2", of every session the
// provider admitted, oldest first.
func (p *Provider) Admitted() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.admitted...)
}

// Requests lists every request the provider received, admitted or refused,
// oldest first.
func (p *Provider) Requests() []Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Request, len(p.requests))
	for i, r := range p.requests {
		out[i] = Request{HTTP: r.HTTP, Status: r.Status, Header: r.Header.Clone(), Time: r.Time}
	}
	return out
}

// takeSession returns the open session and forgets it, or nil.
func (p *Provider) takeSession() *session {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.current
	p.current = nil
	return s
}

// EndSession ends the open session, if any, with a clean close and no
// SESSION_END capsule, as a provider does that gives no reason.
func (p *Provider) EndSession() {
	if s := p.takeSession(); s != nil {
		s.end(nil)
	}
}

// EndSessionWithReason ends the open session, if any, as the provider does
// on purpose: a SESSION_END capsule with reason, then a clean close of the
// request stream.
func (p *Provider) EndSessionWithReason(reason uint64) {
	p.EndSessionWithValue(quicvarint.Append(nil, reason))
}

// EndSessionWithValue is [Provider.EndSessionWithReason] with a raw
// SESSION_END value, which may carry bytes after the reason, or none.
func (p *Provider) EndSessionWithValue(value []byte) {
	if s := p.takeSession(); s != nil {
		s.end(append([]byte{}, value...))
	}
}

// ResetSession aborts the open session's stream, if any, without a
// SESSION_END capsule and without a clean close.
func (p *Provider) ResetSession() {
	if s := p.takeSession(); s != nil {
		s.reset()
	}
}

// SendCapsule writes raw, which may be any bytes, unmodified to the open
// session's stream. It is a test fixture hook for sending capsules the
// provider never would, such as malformed or oversized ones. It fails when
// no session is open.
func (p *Provider) SendCapsule(raw []byte) error {
	p.mu.Lock()
	s := p.current
	p.mu.Unlock()
	if s == nil {
		return errors.New("masquetest: no open session")
	}
	return s.send(raw)
}

// SendPacket sends pkt to the client of the open session, as if a peer
// on the VPC had sent it, the way the provider sends a Handler's replies.
// It lets a test serve the client from a peer that answers on its own
// time, such as a network stack, rather than only in reply to a packet.
// It fails when no session is open.
func (p *Provider) SendPacket(pkt []byte) error {
	p.mu.Lock()
	s := p.current
	p.mu.Unlock()
	if s == nil {
		return errors.New("masquetest: no open session")
	}
	return s.deliver(pkt)
}

// SetNetwork changes the prefix and routes the provider assigns and
// advertises to the sessions it admits from now on, and tells the open
// session nothing.
func (p *Provider) SetNetwork(prefix netip.Prefix, routes []netip.Prefix) {
	p.mu.Lock()
	p.prefix, p.routes = prefix, routes
	p.mu.Unlock()
}

// Assign changes the prefix the provider assigns, and sends the new
// assignment to the open session, if any.
func (p *Provider) Assign(prefix netip.Prefix) error {
	p.mu.Lock()
	p.prefix = prefix
	s := p.current
	p.mu.Unlock()
	if s == nil {
		return nil
	}
	return s.send(addressAssignCapsule(prefix))
}

// AssignIPv4 sends the open session an assignment of an IPv4 prefix only, so
// it assigns no IPv6 prefix. It fails when no session is open.
func (p *Provider) AssignIPv4(prefix netip.Prefix) error {
	p.mu.Lock()
	s := p.current
	p.mu.Unlock()
	if s == nil {
		return errors.New("masquetest: no open session")
	}
	return s.send(addressAssignCapsule(prefix))
}

// Advertise changes the routes the provider advertises, and sends the new
// advertisement to the open session, if any.
func (p *Provider) Advertise(routes []netip.Prefix) error {
	p.mu.Lock()
	p.routes = routes
	s := p.current
	p.mu.Unlock()
	if s == nil {
		return nil
	}
	return s.send(routeAdvertisementCapsule(routes))
}

// Close stops the provider and ends every session.
func (p *Provider) Close() {
	p.ResetSession()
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
// refuse with, or zero, and the headers to refuse with.
func (p *Provider) admit(r *http.Request) (int, http.Header) {
	if r.Host != p.authority {
		return http.StatusBadRequest, nil
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	token = strings.TrimSpace(token)
	if !ok || token == "" {
		return http.StatusUnauthorized, nil
	}
	if p.opts.AuthorizedKey != nil && strings.HasPrefix(token, keyTokenPrefix) {
		if code := p.admitKey(r, token); code != 0 {
			return code, nil
		}
	} else if token != p.Token() || r.Header.Get("Galactic-VPC") != p.opts.VPC {
		return http.StatusForbidden, nil
	}
	if !slices.Contains(p.opts.ContractVersions, r.Header.Get("Galactic-Contract-Version")) {
		return http.StatusBadRequest, http.Header{
			"Galactic-Contract-Versions": {strings.Join(p.opts.ContractVersions, ", ")},
		}
	}
	return 0, nil
}

// record keeps the request and the status it got.
func (p *Provider) record(transport string, r *http.Request, status int) {
	p.mu.Lock()
	p.requests = append(p.requests, Request{HTTP: transport, Status: status, Header: r.Header.Clone(), Time: time.Now()})
	p.mu.Unlock()
}

// refuse answers r with status and header, and records it.
func (p *Provider) refuse(w http.ResponseWriter, transport string, r *http.Request, status int, header http.Header) {
	p.record(transport, r, status)
	for k, v := range header {
		w.Header()[k] = v
	}
	w.WriteHeader(status)
}

// register makes s the connector's session and ends the one it replaces, as
// the provider does: a SESSION_END capsule with reason 3 when both requests
// carry the same client ID, and reason 1 when they don't, to a session
// whose request carried a contract version that has SESSION_END, and no
// capsule to an older one.
func (p *Provider) register(transport string, r *http.Request, s *session) *session {
	s.version = r.Header.Get("Galactic-Contract-Version")
	s.clientID = r.Header.Get("Galactic-Client-Id")
	p.mu.Lock()
	old := p.current
	p.current = s
	p.admitted = append(p.admitted, transport)
	p.requests = append(p.requests, Request{HTTP: transport, Status: http.StatusOK, Header: r.Header.Clone(), Time: time.Now()})
	p.mu.Unlock()
	if old != nil {
		var value []byte
		if old.version >= sessionEndVersion {
			reason := ReasonReplaced
			if s.clientID != "" && s.clientID == old.clientID {
				reason = ReasonNewerSession
			}
			value = quicvarint.Append([]byte{}, reason)
		}
		old.end(value)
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

// network is what the provider assigns and advertises now.
func (p *Provider) network() (netip.Prefix, []netip.Prefix) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.prefix, p.routes
}

// serveH3 serves CONNECT-IP over HTTP/3: capsules on the request stream and
// packets in HTTP Datagrams. It speaks the stream itself, not through
// connect-ip-go, so that it can send any capsule.
func (p *Provider) serveH3(w http.ResponseWriter, r *http.Request) {
	if _, err := connectip.ParseProxyRequest(r, p.template); err != nil {
		code := http.StatusBadRequest
		if pe, ok := errors.AsType[*connectip.ProxyRequestParseError](err); ok {
			code = pe.HTTPStatus
		}
		p.refuse(w, "h3", r, code, nil)
		return
	}
	if code, header := p.admit(r); code != 0 {
		p.refuse(w, "h3", r, code, header)
		return
	}
	p.mu.Lock()
	refuse := p.h3Status
	p.mu.Unlock()
	if refuse != 0 {
		p.refuse(w, "h3", r, refuse, nil)
		return
	}
	if code, header := p.refusal(); code != 0 {
		p.refuse(w, "h3", r, code, header)
		return
	}
	w.Header().Set("Capsule-Protocol", "?1")
	w.WriteHeader(http.StatusOK)
	// HTTPStream doesn't send the response header; the flush does.
	w.(http.Flusher).Flush()
	str := w.(http3.HTTPStreamer).HTTPStream()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	var wmu sync.Mutex
	write := func(b []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		_, err := str.Write(b)
		return err
	}
	s := p.register("h3", r, &session{
		send: write,
		deliver: func(pkt []byte) error {
			return str.SendDatagram(append([]byte{0}, pkt...))
		},
		end: func(value []byte) {
			if value != nil {
				_ = write(capsule(capsuleSessionEnd, value))
			}
			wmu.Lock()
			_ = str.Close() // a clean close of the stream's send side
			wmu.Unlock()
			// Let the client read what was sent before the handler returns.
			time.AfterFunc(50*time.Millisecond, cancel)
		},
		reset: func() {
			str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeInternalError))
			str.CancelRead(quic.StreamErrorCode(http3.ErrCodeInternalError))
			cancel()
		},
	})
	defer p.unregister(s)

	prefix, routes := p.network()
	if !p.opts.NoAssignment {
		if write(addressAssignCapsule(prefix)) != nil {
			return
		}
		if p.delayed(ctx, func() error { return write(routeAdvertisementCapsule(routes)) }) != nil {
			return
		}
	}

	// Capsules from the client end the session when its stream closes.
	go func() {
		defer cancel()
		capsules := newCapsuleReader(str)
		for {
			if _, _, err := capsules.next(); err != nil {
				return
			}
		}
	}()
	go func() {
		for {
			data, err := str.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			pkt, ok := datagramPayload(data)
			if !ok {
				continue
			}
			for _, reply := range p.opts.Handler(pkt) {
				// A reply too large for a datagram is dropped.
				_ = str.SendDatagram(append([]byte{0}, reply...))
			}
		}
	}()
	<-ctx.Done()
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
		p.refuse(w, "h2", r, http.StatusBadRequest, nil)
		return
	}
	if r.URL.Path != templatePath {
		p.refuse(w, "h2", r, http.StatusNotFound, nil)
		return
	}
	if code, header := p.admit(r); code != 0 {
		p.refuse(w, "h2", r, code, header)
		return
	}
	if code, header := p.refusal(); code != 0 {
		p.refuse(w, "h2", r, code, header)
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
	var aborted atomic.Bool
	s := p.register("h2", r, &session{
		send:    write,
		deliver: func(pkt []byte) error { return write(datagramCapsule(pkt)) },
		end: func(value []byte) {
			if value != nil {
				_ = write(capsule(capsuleSessionEnd, value))
			}
			cancel() // returning from the handler closes the stream cleanly
		},
		reset: func() {
			aborted.Store(true)
			cancel()
		},
	})
	defer p.unregister(s)

	prefix, routes := p.network()
	if !p.opts.NoAssignment {
		if write(addressAssignCapsule(prefix)) != nil {
			return
		}
		if p.delayed(ctx, func() error { return write(routeAdvertisementCapsule(routes)) }) != nil {
			return
		}
	}

	// The reader writes replies through w, so the handler waits for it
	// before returning: w must not be used after the handler returns, nor
	// r.Body read. Closing r.Body ends a read the reader is blocked in.
	readerDone := make(chan struct{})
	defer func() {
		cancel()
		_ = r.Body.Close()
		<-readerDone
		if aborted.Load() {
			panic(http.ErrAbortHandler) // resets the stream
		}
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
		if disableUDP {
			tcp, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return nil, nil, err
			}
			return tcp, nil, nil
		}
		// Pick the port through UDP. Windows reserves port ranges per
		// protocol, so a port free for TCP is not necessarily free for UDP.
		udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			lastErr = err
			continue
		}
		port := udp.LocalAddr().(*net.UDPAddr).Port
		tcp, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			return tcp, udp, nil
		}
		_ = udp.Close()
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
