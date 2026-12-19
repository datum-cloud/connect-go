// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/credential"
	"go.datum.net/connect-go/examples/internal/cli"
	"go.datum.net/connect-go/masque/masquetest"
	"go.datum.net/connect-go/netstack"
)

func TestMain(m *testing.M) { masquetest.Main(m) }

// Synthetic values: the client's assignment, the VPC's routes, a workload
// in them, the gateway host and the VPC.
var (
	clientPrefix = netip.MustParsePrefix("2001:db8:1::/96")
	vpcRoutes    = []netip.Prefix{netip.MustParsePrefix("2001:db8:ff::/48")}
	workload     = netip.MustParseAddr("2001:db8:ff::10")
)

const (
	gateway = "gateway.example.com"
	vpc     = "tenant/vpc"
)

// testKey is a synthetic Connector key seed.
var testKey = bytes.Repeat([]byte{7}, ed25519.SeedSize)

// newProvider starts a provider that accepts testKey's tokens for vpc at
// gateway, with a workload in its VPC: a netstack device that answers
// pings and serves HTTP on port 80.
func newProvider(t *testing.T) *masquetest.Provider {
	t.Helper()
	peer, err := netstack.New(netstack.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	if err := peer.Apply(connect.Network{Address: workload, Routes: []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}}); err != nil {
		t.Fatal(err)
	}
	p := masquetest.New(t, masquetest.Options{
		VPC:           vpc,
		Host:          gateway,
		AuthorizedKey: ed25519.NewKeyFromSeed(testKey).Public().(ed25519.PublicKey),
		Prefix:        clientPrefix,
		Routes:        vpcRoutes,
		Handler: func(pkt []byte) [][]byte {
			_, _ = peer.Write([][]byte{pkt}, 0)
			return nil
		},
	})

	// Send what the workload's stack sends to the client's session.
	ctx, cancel := context.WithCancel(context.Background())
	pumped := make(chan struct{})
	go func() {
		defer close(pumped)
		buf := make([]byte, 65535)
		sizes := []int{0}
		for {
			if _, err := peer.ReadContext(ctx, [][]byte{buf}, sizes, 0); err != nil {
				return
			}
			_ = p.SendPacket(buf[:sizes[0]])
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-pumped
	})

	ln, err := peer.ListenTCP(netip.AddrPortFrom(workload, 80))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "hello from the VPC")
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return p
}

// newClient builds the client the way run does, from a Connector key.
func newClient(t *testing.T, p *masquetest.Provider) *connect.Client {
	t.Helper()
	key, err := credential.NewConnectorKey(credential.ConnectorKeyConfig{Seed: testKey, KeyID: cli.KeyID(testKey), VPC: vpc})
	if err != nil {
		t.Fatal(err)
	}
	client, err := connect.New(connect.Config{
		MASQUE:     p.Config(),
		Credential: cli.Tag(key),
		Backoff:    connect.Backoff{Initial: 10 * time.Millisecond, Max: 50 * time.Millisecond},
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func newDevice(t *testing.T) *netstack.Device {
	t.Helper()
	dev, err := netstack.New(netstack.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dev.Close() })
	return dev
}

// TestSessionChecksPass runs the example's session with a Connector key
// over a userspace device: it pings the workload, opens a TCP connection
// to it and fetches a page from it, and exits 0.
func TestSessionChecksPass(t *testing.T) {
	p := newProvider(t)
	var out bytes.Buffer
	c := checks{
		to:      workload,
		count:   2,
		dial:    net.JoinHostPort(workload.String(), "80"),
		url:     "http://[" + workload.String() + "]/",
		timeout: 10 * time.Second,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	code := session(ctx, newClient(t, p), newDevice(t), c, slog.New(slog.NewTextHandler(io.Discard, nil)), &out)
	if code != 0 {
		t.Fatalf("session exit code = %d, want 0; output:\n%s", code, out.String())
	}
	for _, want := range []string{
		"ping " + workload.String() + ": 2 of 2 replies",
		"dial [" + workload.String() + "]:80: connected",
		"GET http://[" + workload.String() + "]/: 200 OK, 18 bytes",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if len(p.Admitted()) == 0 {
		t.Error("the provider admitted no session")
	}
}

// TestSessionRevokedKey checks that a key the provider refuses with 403
// ends the example with exit code 3, as the tunnel example's table says.
// The timeout leaves a slow host time to fall back to HTTP/2 and get the
// 403 before the wait for the tunnel runs out.
func TestSessionRevokedKey(t *testing.T) {
	p := newProvider(t)
	p.RefuseKey(http.StatusForbidden, time.Time{})
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	code := session(ctx, newClient(t, p), newDevice(t), checks{to: workload, count: 1, timeout: 10 * time.Second},
		slog.New(slog.NewTextHandler(io.Discard, nil)), &out)
	if code != exitRevoked {
		t.Fatalf("session exit code = %d, want %d; output:\n%s", code, exitRevoked, out.String())
	}
}

// TestSessionFailedCheck checks that an unanswered check exits 1.
func TestSessionFailedCheck(t *testing.T) {
	p := newProvider(t)
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	// Nothing listens on port 81.
	c := checks{dial: net.JoinHostPort(workload.String(), "81"), timeout: 5 * time.Second}
	code := session(ctx, newClient(t, p), newDevice(t), c, slog.New(slog.NewTextHandler(io.Discard, nil)), &out)
	if code != exitFailed {
		t.Fatalf("session exit code = %d, want %d; output:\n%s", code, exitFailed, out.String())
	}
}

// TestSessionTunnelNeverUp checks that the example gives up with exit
// code 1 when the tunnel isn't up within -timeout, rather than waiting
// while the client retries.
func TestSessionTunnelNeverUp(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{
		VPC:           vpc,
		Host:          gateway,
		AuthorizedKey: ed25519.NewKeyFromSeed(testKey).Public().(ed25519.PublicKey),
		NoAssignment:  true,
	})
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	start := time.Now()
	code := session(ctx, newClient(t, p), newDevice(t), checks{to: workload, count: 1, timeout: 2 * time.Second},
		slog.New(slog.NewTextHandler(io.Discard, nil)), &out)
	if code != exitFailed {
		t.Fatalf("session exit code = %d, want %d; output:\n%s", code, exitFailed, out.String())
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Errorf("session took %v to give up, want about the 2s timeout", elapsed)
	}
}
