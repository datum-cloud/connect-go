// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"github.com/yosida95/uritemplate/v3"

	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/masque/masquetest"
)

// silentH3 starts an HTTP/3 server that completes QUIC and reads every
// request but never answers, and returns a Config that reaches it. reached
// gets a value for every request the handler sees.
func silentH3(t *testing.T) (masque.Config, <-chan struct{}) {
	t.Helper()
	reached := make(chan struct{}, 4)
	cfg := h3Fixture(t, func(_ http.ResponseWriter, _ *http.Request, release <-chan struct{}) {
		reached <- struct{}{}
		<-release
	})
	return cfg, reached
}

// h3Fixture starts an HTTP/3 server whose handler is h, and returns a Config
// that reaches it. release closes when the test ends.
func h3Fixture(t *testing.T, h func(w http.ResponseWriter, r *http.Request, release <-chan struct{})) masque.Config {
	t.Helper()
	cert, roots := testCert(t)
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	srv := &http3.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h(w, r, release)
		}),
		EnableDatagrams: true,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{http3.NextProtoH3},
			MinVersion:   tls.VersionTLS13,
		},
		QUICConfig: &quic.Config{EnableDatagrams: true},
	}
	go func() { _ = srv.Serve(udp) }()
	t.Cleanup(func() {
		close(release)
		_ = srv.Close()
		_ = udp.Close()
	})
	return masque.Config{
		Authority:   udp.LocalAddr().String(),
		RootCAs:     roots,
		VPC:         "ns/vpc",
		DialTimeout: 500 * time.Millisecond,
	}
}

// startH3 starts an HTTP/3 server that serves handler, and returns a Config
// that reaches it with the default dial timeout.
func startH3(t *testing.T, handler http.Handler) masque.Config {
	t.Helper()
	cfg := h3Fixture(t, func(w http.ResponseWriter, r *http.Request, _ <-chan struct{}) {
		handler.ServeHTTP(w, r)
	})
	cfg.DialTimeout = 0
	return cfg
}

// rawCapsule encodes a capsule: Type (i), Length (i), Value.
func rawCapsule(typ uint64, value []byte) []byte {
	b := quicvarint.Append(nil, typ)
	b = quicvarint.Append(b, uint64(len(value)))
	return append(b, value...)
}

// versioned appends an IP Version byte and a's bytes to b.
func versioned(b []byte, a netip.Addr) []byte {
	return append(append(b, 6), a.AsSlice()...)
}

func TestH3MalformedControlCapsuleEndsSession(t *testing.T) {
	inject := make(chan struct{})
	cfg := h3Fixture(t, func(w http.ResponseWriter, _ *http.Request, release <-chan struct{}) {
		send := func(b []byte) {
			_, _ = w.Write(b)
			w.(http.Flusher).Flush()
		}
		w.Header().Set("Capsule-Protocol", "?1")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()

		assign := versioned(quicvarint.Append(nil, 0), netip.MustParseAddr("fd00:0:1::"))
		assign = append(assign, 96)
		route := versioned(nil, netip.MustParseAddr("fd20:0:ff::"))
		route = append(route, netip.MustParseAddr("fd20:0:ff:ffff:ffff:ffff:ffff:ffff").AsSlice()...)
		route = append(route, 0) // any IP protocol
		send(append(rawCapsule(0x01, assign), rawCapsule(0x03, route)...))

		select {
		case <-inject:
		case <-release:
			return
		}
		send(rawCapsule(0x01, []byte{0, 6, 0xfd})) // ADDRESS_ASSIGN with a short IPv6 address
		<-release
	})
	cfg.DialTimeout = 2 * time.Second

	sess, err := masque.Dial(t.Context(), cfg, masque.HTTPH3, "token")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer sess.Close()
	if got := sess.Network().Prefix; got != netip.MustParsePrefix("fd00:0:1::/96") {
		t.Fatalf("prefix = %s before the malformed capsule", got)
	}

	read := make(chan error, 1)
	go func() {
		_, err := sess.ReadPacket(make([]byte, 2000))
		read <- err
	}()
	close(inject)
	select {
	case err := <-read:
		if err == nil {
			t.Error("ReadPacket returned a packet, want the session's end")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the session is still open after a malformed ADDRESS_ASSIGN")
	}
}

func TestH3DialTimeoutBoundsRequest(t *testing.T) {
	cfg, reached := silentH3(t)
	start := time.Now()
	_, err := masque.Dial(t.Context(), cfg, masque.HTTPH3, "token")
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Dial: %v, want a deadline error", err)
	}
	if elapsed > cfg.DialTimeout+time.Second {
		t.Errorf("Dial took %s with DialTimeout %s", elapsed, cfg.DialTimeout)
	}
	select {
	case <-reached:
	default:
		t.Error("the request never reached the handler; the test didn't wait on the response")
	}
}

func TestH3SessionOutlivesDialTimeout(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	cfg := p.Config()
	cfg.DialTimeout = 500 * time.Millisecond
	sess, err := masque.Dial(t.Context(), cfg, masque.HTTPH3, p.Token())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer sess.Close()
	time.Sleep(2 * cfg.DialTimeout)
	pingSession(t, sess, 7)
}

func TestH3PacketShortBuffer(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sess, err := masque.Dial(ctx, p.Config(), masque.HTTPH3, p.Token())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	if n, err := sess.ReadPacket(make([]byte, 20)); n != 0 || !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("ReadPacket with a buffer shorter than the IPv6 header = %d, %v", n, err)
	}
	if _, _, err := sess.WritePacket(masquetest.EchoRequest(sess.Network().Address, workload, 1, 1)); err != nil {
		t.Fatal(err)
	}
	if n, err := sess.ReadPacket(make([]byte, 40)); n != 0 || !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("ReadPacket with a buffer shorter than the IPv6 packet = %d, %v", n, err)
	}
	pingSession(t, sess, 2)
}

// TestH3WithdrawalOfTheAssignmentEndsSessionAndOfRoutesDoesNot covers the
// contract's Network updates: an update that assigns no IPv6 prefix ends the
// session, with NoAssignment, while an update that withdraws the routes is
// only an update, and the session stays up with no routes.
func TestH3WithdrawalOfTheAssignmentEndsSessionAndOfRoutesDoesNot(t *testing.T) {
	for _, test := range []struct {
		name     string
		withdraw func(*connectip.Conn) error
		ends     bool
	}{
		{"assignment", func(c *connectip.Conn) error { return c.AssignAddresses(nil) }, true},
		{"route", func(c *connectip.Conn) error { return c.AdvertiseRoute(nil) }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ready := make(chan *connectip.Conn, 1)
			assigned := netip.MustParsePrefix("2001:db8:1::/96")
			destination := netip.MustParseAddr("2001:db8:2::1")
			cfg := startH3(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tmpl, err := uritemplate.New("https://" + r.Host + "/.well-known/masque/ip/*/*/")
				if err != nil {
					t.Error(err)
					return
				}
				req, err := connectip.ParseProxyRequest(r, tmpl)
				if err != nil {
					t.Error(err)
					return
				}
				c, err := (&connectip.Proxy{}).Proxy(w, req)
				if err != nil {
					t.Error(err)
					return
				}
				defer c.Close()
				if err := c.AssignAddresses([]netip.Prefix{assigned}); err != nil {
					t.Error(err)
					return
				}
				if err := c.AdvertiseRoute([]connectip.IPRoute{{StartIP: destination, EndIP: destination}}); err != nil {
					t.Error(err)
					return
				}
				ready <- c
				_, _ = c.ReadPacket(make([]byte, masque.InnerMTU))
			}))
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			s, err := masque.Dial(ctx, cfg, masque.HTTPH3, "test-credential")
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			nw := s.Network()
			if nw.Prefix != assigned || len(nw.Routes) != 1 || nw.Routes[0].Addr() != destination {
				t.Fatalf("unexpected initial network: %v", nw)
			}
			if err := test.withdraw(<-ready); err != nil {
				t.Fatal(err)
			}
			if test.ends {
				if _, err := s.ReadPacket(make([]byte, masque.InnerMTU)); !errors.Is(err, masque.ErrNoAssignment) {
					t.Fatalf("ReadPacket after the assignment was withdrawn: %v, want NoAssignment", err)
				}
				return
			}
			for deadline := time.Now().Add(3 * time.Second); len(s.Network().Routes) != 0; time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("the withdrawn routes are still in the network: %v", s.Network())
				}
			}
			if s.Network().Prefix != assigned {
				t.Errorf("the update changed the prefix to %s", s.Network().Prefix)
			}
		})
	}
}

// testCert makes a self-signed certificate for 127.0.0.1 and a pool that
// trusts it.
func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "h3-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, roots
}
