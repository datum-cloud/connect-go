// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Package packetio provides a connect.Device that the application feeds
// with packets itself, without a virtual network interface. It suits a
// mobile VPN extension that receives a packet flow rather than an
// interface, and an application that embeds the client.
//
// The application creates a [Device] with [New], passes it to the client's
// Run, hands packets to the tunnel with [Device.SendPacket] and takes the
// tunnel's packets with [Device.ReceivePacket]. The device carries whole
// IPv6 packets. The client sends only packets whose source is inside the
// assigned prefix and counts the rest as dropped, as it does for a TUN
// device.
//
// The device belongs to the application. The client never closes it: when
// the client stops, the device stays open and can be passed to the next
// Run. Only [Device.Close] ends it.
//
// The client's driver reads the device ahead of the tunnel, so packets
// sent during a reconnect wait for the next tunnel. It keeps reading after
// the client's Run returns, until the driver is closed or runs again;
// closing it releases the device at once. Packets the driver already read
// by then, up to 65, are discarded. Packets still in the device's queue
// stay there for the next reader.
package packetio

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"

	wgtun "golang.zx2c4.com/wireguard/tun"

	connect "go.datum.net/connect-go/internal/core"
)

// MaxPacketSize is the largest packet a Device carries, in bytes.
const MaxPacketSize = 65535

// queueLen is how many packets each direction holds.
const queueLen = 256

// Device is a connect.Device that moves packets through queues instead of a
// virtual network interface. Its zero value is not usable; call [New].
//
// SendPacket, ReceivePacket and Close are the application's. The other
// methods implement connect.Device for the client. Every method is safe
// for concurrent use.
type Device struct {
	toTunnel chan []byte // packets the application sent
	toApp    chan []byte // packets the tunnel delivered
	closed   chan struct{}
	once     sync.Once

	// held is a packet a canceled ReadContext took from toTunnel and
	// gave back, for the next read to return first.
	mu   sync.Mutex
	held []byte
}

var _ connect.Device = (*Device)(nil)

// errClosed is what every method returns once Close was called.
var errClosed = fmt.Errorf("packetio: device closed: %w", os.ErrClosed)

// New returns an open Device. Each direction queues up to 256 packets.
func New() *Device {
	return &Device{
		toTunnel: make(chan []byte, queueLen),
		toApp:    make(chan []byte, queueLen),
		closed:   make(chan struct{}),
	}
}

// SendPacket hands one IPv6 packet to the tunnel. It copies pkt, so the
// caller may reuse pkt once SendPacket returns.
//
// SendPacket queues the packet whether or not a tunnel is up: a packet sent
// while the client reconnects goes through the next tunnel. When the queue
// is full it blocks until there is room, ctx ends or the device closes.
//
// It returns ctx's error when ctx ends first, and an error wrapping
// os.ErrClosed once the device is closed; in both cases the packet is not
// queued. It rejects an empty packet and one longer than MaxPacketSize.
func (d *Device) SendPacket(ctx context.Context, pkt []byte) error {
	if len(pkt) == 0 || len(pkt) > MaxPacketSize {
		return fmt.Errorf("packetio: packet of %d bytes; want 1 to %d", len(pkt), MaxPacketSize)
	}
	if d.isClosed() {
		return errClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p := append([]byte(nil), pkt...)
	select {
	case d.toTunnel <- p:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-d.closed:
		return errClosed
	}
}

// ReceivePacket returns the next packet the tunnel delivered. The returned
// slice belongs to the caller. It blocks until a packet arrives, ctx ends
// or the device closes, returning ctx's error or an error wrapping
// os.ErrClosed in the latter cases without taking a packet.
//
// The device holds up to 256 delivered packets. While that many wait, it
// drops newer ones, as a TUN interface's full queue does, so the client
// never waits for the application. The client still counts a dropped
// packet in its Stats.PacketsIn.
func (d *Device) ReceivePacket(ctx context.Context) ([]byte, error) {
	if d.isClosed() {
		return nil, errClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case p := <-d.toApp:
		return p, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-d.closed:
		return nil, errClosed
	}
}

// Close closes the device; packets it still holds are never delivered.
// Calls blocked in any method return an error wrapping os.ErrClosed, as do
// later calls, and the client reports that as a device failure, which ends
// its current attempt. A client keeps retrying with a closed device, so
// stop the client too. Close is idempotent and always returns nil.
func (d *Device) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

func (d *Device) isClosed() bool {
	select {
	case <-d.closed:
		return true
	default:
		return false
	}
}

// Read implements connect.Device for the client: it waits for a packet the
// application sent and copies it to bufs[0][offset:]. A packet that doesn't
// fit there is discarded without notice; the client's driver always reads
// with room for MaxPacketSize.
func (d *Device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	return d.ReadContext(context.Background(), bufs, sizes, offset)
}

// ReadContext is Read that also returns ctx's error, without taking a
// packet, when ctx ends first. The client's driver reads through it, from
// one goroutine, so stopping the client releases its read at once and
// leaves later packets for the next reader.
func (d *Device) ReadContext(ctx context.Context, bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	for {
		if d.isClosed() {
			return 0, errClosed
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		p, ok := d.takeHeld()
		if !ok {
			select {
			case p = <-d.toTunnel:
			case <-ctx.Done():
				return 0, ctx.Err()
			case <-d.closed:
				return 0, errClosed
			}
			if ctx.Err() != nil {
				// ctx ended while a packet was ready, and select took
				// the packet; keep it for the next read.
				d.hold(p)
				return 0, ctx.Err()
			}
		}
		if len(p) > len(bufs[0])-offset {
			continue
		}
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	}
}

func (d *Device) takeHeld() ([]byte, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.held
	d.held = nil
	return p, p != nil
}

func (d *Device) hold(p []byte) {
	d.mu.Lock()
	d.held = p
	d.mu.Unlock()
}

// Write implements connect.Device for the client: it queues each packet in
// bufs, from offset on, for ReceivePacket. It never blocks. When the queue
// is full it drops the packet and still reports it written, so the
// client's Stats.PacketsIn counts it, as ReceivePacket notes.
func (d *Device) Write(bufs [][]byte, offset int) (int, error) {
	if d.isClosed() {
		return 0, errClosed
	}
	for _, b := range bufs {
		select {
		case d.toApp <- append([]byte(nil), b[offset:]...):
		default: // the application isn't keeping up; drop
		}
	}
	return len(bufs), nil
}

// BatchSize implements connect.Device: Read returns one packet at a time.
func (d *Device) BatchSize() int { return 1 }

// MTU implements connect.Device. The device itself carries packets up to
// MaxPacketSize; the application applies the MTU of the network the client
// reports.
func (d *Device) MTU() (int, error) { return MaxPacketSize, nil }

// Name implements connect.Device. A Device is not an interface, so it has
// no name, and Name returns an error wrapping errors.ErrUnsupported.
func (d *Device) Name() (string, error) {
	return "", fmt.Errorf("packetio: a packet I/O device has no interface name: %w", errors.ErrUnsupported)
}

// File implements connect.Device. A Device has no file and returns nil.
func (d *Device) File() *os.File { return nil }

// Events implements connect.Device. A Device sends no events and returns
// nil.
func (d *Device) Events() <-chan wgtun.Event { return nil }
