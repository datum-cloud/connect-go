// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"errors"
	"reflect"
	"sync"

	connect "go.datum.net/connect-go/internal/core"
)

// pumpQueue is how many read packets wait for a Run, such as during a
// reconnect, before the pump stops reading and the device's own queue
// takes over.
const pumpQueue = 64

// errDriverClosed is what Run returns once Close was called.
var errDriverClosed = errors.New("masque: the driver is closed")

// devicePump reads one device for as long as it stays open and hands each
// packet to whichever Run is current.
//
// A device read can't be interrupted, so a reader per Run would outlive its
// Run blocked in Read, and take and drop the first packet the host sends
// after a reconnect. One reader per device, kept by the driver across
// Runs, loses nothing: packets read between Runs wait for the next one.
//
// The reader stops when the device fails or the pump is stopped. A stopped
// pump that is blocked in Read exits once that Read returns, which closing
// the device makes it do. A device with a ReadContext method, such as a
// packetio.Device, is read through it instead, and stopping the pump ends
// that read at once, leaving the device open and its next packet unread.
type devicePump struct {
	dev     connect.Device
	ctx     context.Context    // ends when the pump stops
	cancel  context.CancelFunc // stop calls it
	packets chan []byte
	// requeued holds a packet a Run took but could not send, for the next
	// Run to send first. Runs on one driver don't overlap, so one slot is
	// enough.
	requeued chan []byte
	stopped  chan struct{} // closed by stop
	stopOnce sync.Once
	done     chan struct{} // closed once the device fails; err is set first
	exited   chan struct{} // closed once the reader goroutine returned
	err      error
}

// contextReader is a device whose read can be ended: ReadContext is Read
// that returns ctx's error, without taking a packet, once ctx ends.
type contextReader interface {
	ReadContext(ctx context.Context, bufs [][]byte, sizes []int, offset int) (int, error)
}

func newDevicePump(dev connect.Device) *devicePump {
	ctx, cancel := context.WithCancel(context.Background())
	p := &devicePump{
		dev:      dev,
		ctx:      ctx,
		cancel:   cancel,
		packets:  make(chan []byte, pumpQueue),
		requeued: make(chan []byte, 1),
		stopped:  make(chan struct{}),
		done:     make(chan struct{}),
		exited:   make(chan struct{}),
	}
	go p.run()
	return p
}

func (p *devicePump) run() {
	defer close(p.exited)
	n := p.dev.BatchSize()
	bufs := make([][]byte, n)
	for i := range bufs {
		bufs[i] = make([]byte, deviceOffset+maxPacket)
	}
	sizes := make([]int, n)
	read := p.dev.Read
	if cr, ok := p.dev.(contextReader); ok {
		read = func(bufs [][]byte, sizes []int, offset int) (int, error) {
			return cr.ReadContext(p.ctx, bufs, sizes, offset)
		}
	}
	for {
		count, err := read(bufs, sizes, deviceOffset)
		if err != nil && p.ctx.Err() != nil {
			// The pump was stopped, which isn't a device failure.
			return
		}
		for i := range count {
			pkt := append([]byte(nil), bufs[i][deviceOffset:deviceOffset+sizes[i]]...)
			if err != nil {
				// The device failed: hand over what fits and exit rather
				// than wait for a Run that may never come.
				select {
				case p.packets <- pkt:
				default:
				}
				continue
			}
			select {
			case p.packets <- pkt:
			case <-p.stopped:
				return
			}
		}
		if err != nil {
			p.err = err
			close(p.done)
			return
		}
		select {
		case <-p.stopped:
			return
		default:
		}
	}
}

// stop makes the reader exit after its current Read, or at once when it
// waits to hand over a packet or reads a contextReader. It is the pump's
// single release point and is idempotent. Packets the pump already holds
// are discarded.
func (p *devicePump) stop() {
	p.stopOnce.Do(func() {
		close(p.stopped)
		p.cancel()
	})
}

// unread gives back a packet that a Run took but could not send.
func (p *devicePump) unread(pkt []byte) {
	select {
	case p.requeued <- pkt:
	default: // can't happen while Runs don't overlap
	}
}

// failed reports whether the device has failed.
func (p *devicePump) failed() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// pumpFor returns the pump reading dev, starting one for a new device or
// after the last one failed, and stopping the one it replaces.
func (d *driver) pumpFor(dev connect.Device) (*devicePump, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, errDriverClosed
	}
	if d.pump != nil && sameDevice(d.pump.dev, dev) && !d.pump.failed() {
		return d.pump, nil
	}
	if d.pump != nil {
		d.pump.stop()
	}
	d.pump = newDevicePump(dev)
	return d.pump, nil
}

// sameDevice reports whether a and b are the same device. A device whose
// dynamic value isn't comparable, such as a struct holding a slice, is
// never the same as another, so comparing it can't panic.
func sameDevice(a, b connect.Device) bool {
	if !reflect.ValueOf(a).Comparable() {
		return false
	}
	return a == b
}
