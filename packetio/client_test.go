// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package packetio_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/credential"
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/masque/masquetest"
	"go.datum.net/connect-go/packetio"
)

func TestMain(m *testing.M) { masquetest.Main(m) }

// workload is an address inside masquetest's default routes.
var workload = netip.MustParseAddr("fd20:0:ff::10")

// echoID is the ICMPv6 echo identifier the tests use.
const echoID = 7

// harness runs one Client with a packet I/O device against a provider.
type harness struct {
	client *connect.Client
	driver *masque.Driver
	cancel context.CancelFunc
	done   chan error

	mu     sync.Mutex
	events []connect.Event
	notify chan struct{}
}

// start runs a Client over dev until the test ends or stop is called.
func start(t *testing.T, p *masquetest.Provider, dev *packetio.Device, src connect.CredentialSource) *harness {
	t.Helper()
	driver, err := masque.New(p.Config())
	if err != nil {
		t.Fatal(err)
	}
	client, err := connect.New(connect.Config{
		Driver:     driver,
		Credential: src,
		Backoff:    connect.Backoff{Initial: 10 * time.Millisecond, Max: 50 * time.Millisecond},
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &harness{client: client, driver: driver, cancel: cancel, done: make(chan error, 1), notify: make(chan struct{}, 1)}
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
	go func() { h.done <- client.Run(ctx, dev) }()
	t.Cleanup(func() { h.stop(t) })
	return h
}

// stop stops the client, waits for Run to return, then closes the driver,
// as the masque.Driver documentation requires. It returns Run's result.
func (h *harness) stop(t *testing.T) error {
	t.Helper()
	h.cancel()
	var err error
	select {
	case err = <-h.done:
		h.done <- err // for a later stop
	case <-time.After(2 * time.Second):
		t.Fatal("Run didn't return promptly after the client was stopped")
	}
	_ = h.driver.Close()
	return err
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
			t.Fatal("no matching event")
		}
	}
}

func isState(s connect.State) func(connect.Event) bool {
	return func(ev connect.Event) bool { return ev.State == s }
}

// send hands an echo request from src to the tunnel.
func send(t *testing.T, dev *packetio.Device, src netip.Addr, seq int) {
	t.Helper()
	if err := dev.SendPacket(t.Context(), masquetest.EchoRequest(src, workload, echoID, seq)); err != nil {
		t.Fatalf("SendPacket: %v", err)
	}
}

// awaitReply reads packets until the echo reply for seq arrives.
func awaitReply(t *testing.T, dev *packetio.Device, seq int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for {
		pkt, err := dev.ReceivePacket(ctx)
		if err != nil {
			t.Fatalf("no echo reply %d: %v", seq, err)
		}
		if got, ok := masquetest.EchoReply(pkt, echoID); ok && got == seq {
			return
		}
	}
}

func TestRoundTripThroughProvider(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	dev := packetio.New()
	h := start(t, p, dev, credential.Static(p.Token()))

	up, _ := h.wait(t, 0, isState(connect.StateUp))
	pkt := masquetest.EchoRequest(up.Network.Address, workload, echoID, 1)
	if err := dev.SendPacket(t.Context(), pkt); err != nil {
		t.Fatal(err)
	}
	clear(pkt) // the application reuses its buffer at once
	awaitReply(t, dev, 1)
	if s := h.client.Stats(); s.PacketsOut == 0 || s.PacketsIn == 0 {
		t.Errorf("Stats = %+v, want traffic both ways", s)
	}
}

// DEV-01
func TestPacketSentDuringReconnectReachesNextTunnel(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	dev := packetio.New()
	fetching, release := make(chan struct{}, 1), make(chan struct{})
	var mu sync.Mutex
	calls := 0
	src := credential.Func(func(ctx context.Context) (connect.Credential, error) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n > 1 {
			// Hold the next attempt until the test has sent its packet.
			select {
			case fetching <- struct{}{}:
			default:
			}
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return connect.BearerToken(p.Token()), nil
	})
	h := start(t, p, dev, src)

	up, next := h.wait(t, 0, isState(connect.StateUp))
	p.EndSession()
	_, next = h.wait(t, next, isState(connect.StateDown))
	select {
	case <-fetching:
	case <-time.After(10 * time.Second):
		t.Fatal("the client didn't start its next attempt")
	}
	// No tunnel exists now.
	send(t, dev, up.Network.Address, 2)
	close(release)
	h.wait(t, next, isState(connect.StateUp))
	awaitReply(t, dev, 2)
}

func TestStopReturnsPromptlyWhileAppNotReading(t *testing.T) {
	const replies = 20
	p := masquetest.New(t, masquetest.Options{Handler: func(pkt []byte) [][]byte {
		var out [][]byte
		for range replies {
			out = append(out, masquetest.EchoResponder(pkt)...)
		}
		return out
	}})
	dev := packetio.New()
	h := start(t, p, dev, credential.Static(p.Token()))

	up, _ := h.wait(t, 0, isState(connect.StateUp))
	// Ask for far more replies than the device queues, and read none.
	for seq := range 50 {
		send(t, dev, up.Network.Address, seq)
	}
	deadline := time.Now().Add(10 * time.Second)
	for h.client.Stats().PacketsIn < 300 {
		if time.Now().After(deadline) {
			t.Fatalf("only %d packets delivered", h.client.Stats().PacketsIn)
		}
		time.Sleep(time.Millisecond)
	}
	if err := h.stop(t); err != nil {
		t.Errorf("Run = %v, want nil", err)
	}
}

// DEV-02
func TestDeviceCloseEndsAttempt(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	dev := packetio.New()
	h := start(t, p, dev, credential.Static(p.Token()))

	_, next := h.wait(t, 0, isState(connect.StateUp))
	dev.Close()
	down, next := h.wait(t, next, isState(connect.StateDown))
	if !errors.Is(down.Err, os.ErrClosed) {
		t.Errorf("Down error = %v, want the device's os.ErrClosed", down.Err)
	}
	// Run goes on: the client tries again.
	h.wait(t, next, isState(connect.StateConnecting))
	select {
	case err := <-h.done:
		h.done <- err
		t.Errorf("Run returned %v; a device failure must end only the attempt", err)
	default:
	}
}

// DEV-03
func TestStoppedClientLeavesDeviceUsable(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{})
	dev := packetio.New()
	first := start(t, p, dev, credential.Static(p.Token()))

	up, _ := first.wait(t, 0, isState(connect.StateUp))
	send(t, dev, up.Network.Address, 1)
	awaitReply(t, dev, 1)
	if err := first.stop(t); err != nil {
		t.Fatalf("Run = %v, want nil", err)
	}

	// The device is open: the application can still receive, and a packet
	// it sends now waits for the next client rather than the stopped one.
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := dev.ReceivePacket(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ReceivePacket after stop = %v, want an open, empty device", err)
	}
	send(t, dev, up.Network.Address, 2)

	second := start(t, p, dev, credential.Static(p.Token()))
	second.wait(t, 0, isState(connect.StateUp))
	awaitReply(t, dev, 2)
}
