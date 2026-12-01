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
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/masque/masquetest"
)

// silentH3 starts an HTTP/3 server that completes QUIC and reads every
// request but never answers, and returns a Config that reaches it. reached
// gets a value for every request the handler sees.
func silentH3(t *testing.T) (masque.Config, <-chan struct{}) {
	t.Helper()
	cert, roots := testCert(t)
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	reached := make(chan struct{}, 4)
	srv := &http3.Server{
		Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			reached <- struct{}{}
			<-release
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
	}, reached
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
