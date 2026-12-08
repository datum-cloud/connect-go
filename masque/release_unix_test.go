// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package masque_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/credential"
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/masque/masquetest"
)

// socketDevice is a connect.Device on one end of a datagram socket pair,
// which stands in for a TUN descriptor: Read blocks in the kernel until the
// host end sends a packet, and the descriptor is non-blocking, so Go's
// runtime polls it and its read deadline can be set, as for a device from
// tun.Create or tun.FromFD. File returns that end.
type socketDevice struct {
	file   *os.File // the device's end
	host   *os.File // the host's end: what it sends, and what it receives
	closed atomic.Bool
}

func newSocketDevice(t *testing.T) *socketDevice {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		if err := syscall.SetNonblock(fd, true); err != nil {
			t.Fatal(err)
		}
	}
	d := &socketDevice{file: os.NewFile(uintptr(fds[0]), "device"), host: os.NewFile(uintptr(fds[1]), "host")}
	t.Cleanup(func() {
		d.file.Close()
		d.host.Close()
	})
	return d
}

func (d *socketDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := d.file.Read(bufs[0][offset:])
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	return 1, nil
}

func (d *socketDevice) Write(bufs [][]byte, offset int) (int, error) {
	for i, b := range bufs {
		if _, err := d.file.Write(b[offset:]); err != nil {
			return i, err
		}
	}
	return len(bufs), nil
}

func (d *socketDevice) File() *os.File             { return d.file }
func (d *socketDevice) MTU() (int, error)          { return masque.InnerMTU, nil }
func (d *socketDevice) Name() (string, error)      { return "sock0", nil }
func (d *socketDevice) Events() <-chan wgtun.Event { return nil }
func (d *socketDevice) BatchSize() int             { return 1 }

// Close only records the call: the device is the caller's, and the test
// fails if the client closes it.
func (d *socketDevice) Close() error {
	d.closed.Store(true)
	return nil
}

// send sends pkt from the host into the device.
func (d *socketDevice) send(t *testing.T, pkt []byte) {
	t.Helper()
	if _, err := d.host.Write(pkt); err != nil {
		t.Fatal(err)
	}
}

// awaitReply waits for the echo reply seq to reach the host.
func (d *socketDevice) awaitReply(t *testing.T, seq int) {
	t.Helper()
	if err := d.host.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65535)
	for {
		n, err := d.host.Read(buf)
		if err != nil {
			t.Fatalf("no echo reply %d: %v", seq, err)
		}
		if got, ok := masquetest.EchoReply(buf[:n], 7); ok && got == seq {
			return
		}
	}
}

// deadlineDevice is a socketDevice that has no File but a SetReadDeadline
// method of its own, as a device that isn't a descriptor can.
type deadlineDevice struct{ *socketDevice }

func (d deadlineDevice) File() *os.File { return nil }

func (d deadlineDevice) SetReadDeadline(t time.Time) error { return d.file.SetReadDeadline(t) }

// runningClient is a Client running over a device until stop.
type runningClient struct {
	cancel  context.CancelFunc
	done    chan error
	up      chan connect.Network
	stopped bool
}

func runClient(t *testing.T, p *masquetest.Provider, dev connect.Device) *runningClient {
	t.Helper()
	client, err := connect.New(connect.Config{
		MASQUE:     p.Config(),
		Credential: credential.Static(p.Token()),
		Backoff:    connect.Backoff{Initial: 10 * time.Millisecond, Max: 50 * time.Millisecond},
		Logger:     quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &runningClient{cancel: cancel, done: make(chan error, 1), up: make(chan connect.Network, 1)}
	go func() {
		for {
			select {
			case ev := <-client.Events():
				if ev.State == connect.StateUp {
					select {
					case c.up <- ev.Network:
					default:
					}
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { c.done <- client.Run(ctx, dev) }()
	t.Cleanup(func() { c.stop(t) })
	return c
}

func (c *runningClient) waitUp(t *testing.T) netip.Addr {
	t.Helper()
	select {
	case nw := <-c.up:
		return nw.Address
	case <-time.After(10 * time.Second):
		t.Fatal("the tunnel didn't come up")
		return netip.Addr{}
	}
}

// stop cancels Run and waits for it to return.
func (c *runningClient) stop(t *testing.T) {
	t.Helper()
	if c.stopped {
		return
	}
	c.stopped = true
	c.cancel()
	select {
	case err := <-c.done:
		if err != nil {
			t.Errorf("Run = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run didn't return promptly after cancel")
	}
}

// TestStoppedRunReleasesDeviceRead stops a client whose reader is blocked
// in a device Read and reuses the open device at once. The stopped client
// must have ended that Read before Run returned, so the first packet the
// host sends next reaches the next client rather than the old reader, and
// must leave the device open and its read deadline cleared.
func TestStoppedRunReleasesDeviceRead(t *testing.T) {
	// A reader whose Read isn't ended would hold up Run for a minute,
	// which fails the test instead of falling back to the old behavior.
	defer masque.LengthenReleaseWait(time.Minute)()

	tests := []struct {
		name string
		dev  func(*socketDevice) connect.Device
	}{
		{"File", func(d *socketDevice) connect.Device { return d }},
		{"SetReadDeadline", func(d *socketDevice) connect.Device { return deadlineDevice{d} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := masquetest.New(t, masquetest.Options{})
			sd := newSocketDevice(t)
			dev := tt.dev(sd)

			first := runClient(t, p, dev)
			src := first.waitUp(t)
			sd.send(t, masquetest.EchoRequest(src, workload, 7, 1))
			sd.awaitReply(t, 1)
			// The reader is now blocked in Read, waiting for the host.
			first.stop(t)

			// No reader is left: this packet waits in the device for the
			// next client.
			sd.send(t, masquetest.EchoRequest(src, workload, 7, 2))
			second := runClient(t, p, dev)
			second.waitUp(t)
			sd.awaitReply(t, 2)
			second.stop(t)
			if sd.closed.Load() {
				t.Fatal("the client closed the caller's device")
			}

			// The device is still open, with no read deadline left on it:
			// a packet the host sends now can be read from it.
			sd.send(t, []byte{6 << 4})
			buf := make([]byte, 16)
			readDone := make(chan error, 1)
			go func() {
				_, err := sd.file.Read(buf)
				readDone <- err
			}()
			select {
			case err := <-readDone:
				if errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal("the client left a read deadline on the device")
				}
				if err != nil {
					t.Fatalf("reading the device after the client stopped: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("reading the device after the client stopped didn't return")
			}
		})
	}
}
