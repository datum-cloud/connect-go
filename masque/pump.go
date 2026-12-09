// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"time"

	connect "go.datum.net/connect-go/internal/core"
)

// pumpQueue is how many read packets wait for a Run, such as during a
// reconnect, before the pump stops reading and the device's own queue
// takes over.
const pumpQueue = 64

// releaseWait bounds how long stop waits for an interrupted Read to
// return. An interruptible device's Read returns at once; the bound only
// keeps a device that doesn't honor its interrupt, such as one whose File
// isn't the one its Read reads from, from holding up the end of a Run.
// connect.Device documents what a caller does then. A variable so tests
// can lengthen it.
var releaseWait = time.Second

// errDriverClosed is what Run returns once Close was called.
var errDriverClosed = errors.New("masque: the driver is closed")

// devicePump reads one device for as long as it stays open and hands each
// packet to whichever Run is current.
//
// One reader per device, kept by the driver across Runs, loses nothing:
// packets read during a reconnect wait for the next Run instead of being
// read and dropped by a reader left over from the last one.
//
// The reader stops when the device fails or the pump is stopped. Stopping
// the pump interrupts a Read in progress, and returns once the reader has
// exited, when the device offers a way to do that; see [interruptFor]. The
// device stays open and its next packet stays unread, for whoever reads it
// next. A Read that took packets as it was interrupted, which a ReadContext
// or a read deadline can't rule out, keeps them in leftover, and the
// driver hands them to the next pump on the same device; see [carry]. A
// device that offers none can't have its Read interrupted: the stopped
// reader exits once that Read returns, which closing the device makes it
// do, and drops the packets the Read returned.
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
	// leftover holds the packets of a Read that returned once the pump was
	// stopped, from an interruptible device. The reader sets it before
	// closing exited.
	leftover [][]byte
	// interrupt ends a Read in progress, and reset undoes what interrupt
	// did to the device; both are nil for a device that can't be
	// interrupted.
	interrupt func()
	reset     func()
}

// contextReader is a device whose read can be ended: ReadContext is Read
// that returns ctx's error, without taking a packet, once ctx ends.
type contextReader interface {
	ReadContext(ctx context.Context, bufs [][]byte, sizes []int, offset int) (int, error)
}

// deadlineReader is a device whose blocked Read returns, with an error,
// once the read deadline passes, as a net.Conn's does.
type deadlineReader interface {
	SetReadDeadline(t time.Time) error
}

// interruptFor returns how to end a Read of dev in progress, and how to put
// dev back as it was afterwards, or ok false when dev offers no way to end
// one. In order of preference, dev may:
//
//   - have a ReadContext method (a [contextReader]), such as a
//     packetio.Device or the Wintun device from tun.Create on Windows:
//     canceling the pump's context ends the Read;
//   - have a SetReadDeadline method (a [deadlineReader]); or
//   - return from File an *os.File whose read deadline can be set, which is
//     a non-blocking descriptor in Go's poller, as every device from
//     tun.Create or tun.FromFD on Linux, macOS and the BSDs returns.
//
// For the last two, a read deadline in the past ends the Read, and the
// deadline is cleared once the reader has exited. Checking that a deadline
// can be set clears any deadline the caller left on dev.
func interruptFor(dev connect.Device, cancel context.CancelFunc) (interrupt, reset func(), ok bool) {
	if _, ok := dev.(contextReader); ok {
		return cancel, func() {}, true
	}
	var set func(time.Time) error
	if dr, ok := dev.(deadlineReader); ok && dr.SetReadDeadline(time.Time{}) == nil {
		set = dr.SetReadDeadline
	} else if f := dev.File(); f != nil && f.SetReadDeadline(time.Time{}) == nil {
		set = f.SetReadDeadline
	} else {
		return nil, nil, false
	}
	return func() { _ = set(time.Unix(1, 0)) }, func() { _ = set(time.Time{}) }, true
}

// newDevicePump starts a pump reading dev. The carried packets, which a
// stopped pump of the same device read, are the first the next Run sends.
func newDevicePump(dev connect.Device, carried [][]byte) *devicePump {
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
	for _, pkt := range carried[:min(len(carried), pumpQueue)] {
		p.packets <- pkt
	}
	if interrupt, reset, ok := interruptFor(dev, cancel); ok {
		p.interrupt, p.reset = interrupt, reset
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
		if p.ctx.Err() != nil {
			// The pump was stopped, which isn't a device failure. Packets
			// the Read took as it was interrupted go to the next pump.
			p.keep(bufs[:count], sizes)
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
				p.keep(bufs[i:count], sizes[i:])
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

// stop makes the reader exit. It is the pump's single release point and is
// idempotent. Packets the pump already holds are discarded, except those a
// Read took as stop interrupted it, which carry returns.
//
// For a device that can be interrupted, stop ends the Read in progress and
// returns once the reader has exited, so nothing the host sends afterwards
// is read by this pump; it waits up to releaseWait for that. For any other
// device the reader exits after its current Read returns, or at once when
// it waits to hand over a packet.
func (p *devicePump) stop() {
	p.stopOnce.Do(func() {
		close(p.stopped)
		p.cancel()
		if p.interrupt == nil {
			return
		}
		p.interrupt()
		select {
		case <-p.exited:
			// Only now is no Read left for a cleared deadline to
			// leave blocked.
			p.reset()
		case <-time.After(releaseWait):
			// The Read didn't end. Leave the deadline for the next
			// pump to clear.
		}
	})
}

// keep copies the packets in bufs, which a Read took as the pump was
// stopped, into leftover for the next pump. A device that can't be
// interrupted gets none: its Read may return long after the stop, and the
// stopped reader drops what it returns.
func (p *devicePump) keep(bufs [][]byte, sizes []int) {
	if p.interrupt == nil {
		return
	}
	for i, b := range bufs {
		p.leftover = append(p.leftover, append([]byte(nil), b[deviceOffset:deviceOffset+sizes[i]]...))
	}
}

// carry returns the packets a stopped pump's last Read took as it was
// interrupted, for the next pump of the same device, or nil. It returns
// nil while the reader hasn't exited, when stop gave up waiting for it.
func (p *devicePump) carry() [][]byte {
	select {
	case <-p.exited:
		return p.leftover
	default:
		return nil
	}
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
// after the last one failed, and stopping the one it replaces. A new pump
// for the device that the replaced or released pump read starts with the
// packets that pump's last Read took as it was interrupted.
func (d *driver) pumpFor(dev connect.Device) (*devicePump, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, errDriverClosed
	}
	if d.pump != nil && sameDevice(d.pump.dev, dev) && !d.pump.failed() {
		return d.pump, nil
	}
	prev := d.released
	if d.pump != nil {
		d.pump.stop()
		prev = d.pump
	}
	d.released = nil
	var carried [][]byte
	if prev != nil && sameDevice(prev.dev, dev) {
		carried = prev.carry()
	}
	d.pump = newDevicePump(dev, carried)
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
