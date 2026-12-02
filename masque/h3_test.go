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
	"strings"
	"testing"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"

	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/masque/masquetest"
)

// silentH3 starts an HTTP/3 server that completes QUIC and reads every
// request but never answers, and returns a Config that reaches it. reached
// gets a value for every request the handler sees.
func silentH3(t *testing.T) (masque.Config, <-chan struct{}) {
	t.Helper()
	release := make(chan struct{})
	reached := make(chan struct{}, 4)
	cfg := startH3(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		reached <- struct{}{}
		<-release
	}))
	t.Cleanup(func() { close(release) })
	cfg.DialTimeout = 500 * time.Millisecond
	return cfg, reached
}

func startH3(t *testing.T, handler http.Handler) masque.Config {
	t.Helper()
	cert, roots := testCert(t)
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http3.Server{
		Handler:         handler,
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
		_ = srv.Close()
		_ = udp.Close()
	})
	return masque.Config{
		Authority: udp.LocalAddr().String(),
		RootCAs:   roots,
		VPC:       "ns/vpc",
	}
}

func TestH3DialTimeoutBoundsRequest(t *testing.T) {
	cfg, reached := silentH3(t)
	start := time.Now()
	_, err := masque.Dial(t.Context(), cfg, masque.TransportH3, "token")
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
	sess, err := masque.Dial(t.Context(), cfg, masque.TransportH3, p.Token())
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
	sess, err := masque.Dial(ctx, p.Config(), masque.TransportH3, p.Token())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	if n, err := sess.ReadPacket(make([]byte, 20)); n != 0 || !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("ReadPacket with a buffer shorter than the IPv6 header = %d, %v", n, err)
	}
	if _, err := sess.WritePacket(masquetest.EchoRequest(sess.Network().Address, workload, 1, 1)); err != nil {
		t.Fatal(err)
	}
	if n, err := sess.ReadPacket(make([]byte, 40)); n != 0 || !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("ReadPacket with a buffer shorter than the IPv6 packet = %d, %v", n, err)
	}
	pingSession(t, sess, 2)
}

func TestH3WithdrawalEndsSession(t *testing.T) {
	for _, test := range []struct {
		name     string
		withdraw func(*connectip.Conn) error
	}{
		{"assignment", func(c *connectip.Conn) error { return c.AssignAddresses(nil) }},
		{"route", func(c *connectip.Conn) error { return c.AdvertiseRoute(nil) }},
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
			s, err := masque.Dial(ctx, cfg, masque.TransportH3, "test-credential")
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
			if _, err := s.ReadPacket(make([]byte, masque.InnerMTU)); err == nil || !strings.Contains(err.Error(), "provider changed the tunnel") {
				t.Fatalf("ReadPacket after withdrawal: %v", err)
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
