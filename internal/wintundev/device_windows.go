// Copyright 2026 Datum Cloud, Inc.
// Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
//
// SPDX-License-Identifier: Apache-2.0 AND MIT
//
// Adapted from wireguard-go's tun/tun_windows.go, which is under the MIT
// License:
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the
// "Software"), to deal in the Software without restriction, including
// without limitation the rights to use, copy, modify, merge, publish,
// distribute, sublicense, and/or sell copies of the Software, and to permit
// persons to whom the Software is furnished to do so, subject to the
// following conditions:
//
// The above copyright notice and this permission notice shall be included
// in all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
// MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN
// NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
// DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
// OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE
// USE OR OTHER DEALINGS IN THE SOFTWARE.

package wintundev

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
	_ "unsafe" // for go:linkname

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

const (
	rateMeasurementGranularity = uint64((time.Second / 2) / time.Nanosecond)
	spinloopRateThreshold      = 800000000 / 8                                   // 800mbps
	spinloopDuration           = uint64(time.Millisecond / 80 / time.Nanosecond) // ~1gbit/s
)

//go:linkname procyield runtime.procyield
func procyield(cycles uint32)

//go:linkname nanotime runtime.nanotime
func nanotime() int64

// Session is the part of a Wintun session the device uses. A
// wintun.Session is one.
type Session interface {
	ReadWaitEvent() windows.Handle
	ReceivePacket() ([]byte, error)
	ReleaseReceivePacket(packet []byte)
	AllocateSendPacket(packetSize int) ([]byte, error)
	SendPacket(packet []byte)
	End()
}

// Adapter is the part of a Wintun adapter the device uses. A
// *wintun.Adapter is one.
type Adapter interface {
	LUID() uint64
	Close() error
}

// Device is a TUN device over a Wintun session: a wireguard-go tun.Device
// with a ReadContext method.
//
// As for wireguard-go's device, Read, ReadContext and Write each assume one
// caller at a time.
type Device struct {
	adapter   Adapter
	name      string
	rate      rateJuggler
	session   Session
	readWait  windows.Handle
	events    chan wgtun.Event
	running   sync.WaitGroup
	closeOnce sync.Once
	close     atomic.Bool
	forcedMTU int
	// spare is a cancel event no ReadContext holds, kept for the next one
	// that has to wait, or 0. It is non-signaled.
	spare atomic.Uintptr
}

var _ wgtun.Device = (*Device)(nil)

// New returns a device over session, which belongs to adapter, named name
// with the given MTU (1420 when mtu isn't positive). Close ends the session
// and closes the adapter.
func New(adapter Adapter, session Session, name string, mtu int) *Device {
	forcedMTU := 1420
	if mtu > 0 {
		forcedMTU = mtu
	}
	return &Device{
		adapter:   adapter,
		name:      name,
		session:   session,
		readWait:  session.ReadWaitEvent(),
		events:    make(chan wgtun.Event, 10),
		forcedMTU: forcedMTU,
	}
}

// Name returns the interface name.
func (d *Device) Name() (string, error) { return d.name, nil }

// File returns nil: a Wintun device has no file descriptor.
func (d *Device) File() *os.File { return nil }

// Events returns the device's events.
func (d *Device) Events() <-chan wgtun.Event { return d.events }

// Close ends a Read in progress with os.ErrClosed, ends the session and
// closes the adapter.
func (d *Device) Close() error {
	d.closeOnce.Do(func() {
		d.close.Store(true)
		windows.SetEvent(d.readWait)
		d.running.Wait()
		d.session.End()
		if d.adapter != nil {
			d.adapter.Close()
		}
		if h := windows.Handle(d.spare.Swap(0)); h != 0 {
			windows.CloseHandle(h)
		}
		close(d.events)
	})
	return nil
}

// MTU returns the MTU the device was created with, or the last ForceMTU.
func (d *Device) MTU() (int, error) { return d.forcedMTU, nil }

// ForceMTU sets the MTU that MTU returns, sending EventMTUUpdate when it
// changes.
func (d *Device) ForceMTU(mtu int) {
	if d.close.Load() {
		return
	}
	update := d.forcedMTU != mtu
	d.forcedMTU = mtu
	if update {
		d.events <- wgtun.EventMTUUpdate
	}
}

// BatchSize returns 1: Wintun reads and writes one packet at a time.
func (d *Device) BatchSize() int { return 1 }

// Read reads one packet into bufs[0] at offset, waiting for one until the
// device is closed.
func (d *Device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	return d.ReadContext(context.Background(), bufs, sizes, offset)
}

// ReadContext is Read, except that once ctx ends it returns ctx's error
// without taking a packet. A packet already waiting is still read if ctx
// ends while ReadContext takes it.
func (d *Device) ReadContext(ctx context.Context, bufs [][]byte, sizes []int, offset int) (int, error) {
	d.running.Add(1)
	defer d.running.Done()
	var cancel *cancelEvent // armed on the first wait that ctx can end
	defer func() {
		if cancel != nil {
			d.disarm(cancel)
		}
	}()
retry:
	if d.close.Load() {
		return 0, os.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	start := nanotime()
	shouldSpin := d.rate.current.Load() >= spinloopRateThreshold && uint64(start-d.rate.nextStartTime.Load()) <= rateMeasurementGranularity*2
	for {
		if d.close.Load() {
			return 0, os.ErrClosed
		}
		packet, err := d.session.ReceivePacket()
		switch err {
		case nil:
			n := copy(bufs[0][offset:], packet)
			sizes[0] = n
			d.session.ReleaseReceivePacket(packet)
			d.rate.update(uint64(n))
			return 1, nil
		case windows.ERROR_NO_MORE_ITEMS:
			if !shouldSpin || uint64(nanotime()-start) >= spinloopDuration {
				if ctx.Done() == nil {
					windows.WaitForSingleObject(d.readWait, windows.INFINITE)
					goto retry
				}
				if cancel == nil {
					if cancel, err = d.arm(ctx); err != nil {
						return 0, err
					}
				}
				// Either event wakes the wait; retry then sees which:
				// a packet, a closed device or an ended ctx.
				if _, err := windows.WaitForMultipleObjects([]windows.Handle{d.readWait, cancel.h}, false, windows.INFINITE); err != nil {
					return 0, fmt.Errorf("Read wait failed: %w", err)
				}
				goto retry
			}
			procyield(1)
			continue
		case windows.ERROR_HANDLE_EOF:
			return 0, os.ErrClosed
		case windows.ERROR_INVALID_DATA:
			return 0, errors.New("Send ring corrupt")
		}
		return 0, fmt.Errorf("Read failed: %w", err)
	}
}

// cancelEvent is a manual-reset event that ctx's end signals while one
// ReadContext waits.
type cancelEvent struct {
	h     windows.Handle
	stop  func() bool   // unregisters the signal; false once it started
	fired chan struct{} // closed once the event is signaled
}

// arm returns an event, the spare one when there is one, that is signaled
// once ctx ends.
func (d *Device) arm(ctx context.Context) (*cancelEvent, error) {
	h := windows.Handle(d.spare.Swap(0))
	if h == 0 {
		var err error
		if h, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
			return nil, fmt.Errorf("Read cancel event: %w", err)
		}
	}
	c := &cancelEvent{h: h, fired: make(chan struct{})}
	c.stop = context.AfterFunc(ctx, func() {
		windows.SetEvent(h)
		close(c.fired)
	})
	return c, nil
}

// disarm unregisters c's signal, waits for a signal already started, and
// keeps the event, reset, as the spare, or closes it when there is one.
// After disarm, a later end of ctx touches no event, so the event can't
// wake another ReadContext.
func (d *Device) disarm(c *cancelEvent) {
	if !c.stop() {
		<-c.fired
	}
	windows.ResetEvent(c.h)
	if d.close.Load() || !d.spare.CompareAndSwap(0, uintptr(c.h)) {
		windows.CloseHandle(c.h)
	}
}

// Write writes each packet in bufs, from offset on, dropping any that
// don't fit in the send ring.
func (d *Device) Write(bufs [][]byte, offset int) (int, error) {
	d.running.Add(1)
	defer d.running.Done()
	if d.close.Load() {
		return 0, os.ErrClosed
	}

	for i, buf := range bufs {
		packetSize := len(buf) - offset
		d.rate.update(uint64(packetSize))

		packet, err := d.session.AllocateSendPacket(packetSize)
		switch err {
		case nil:
			copy(packet, buf[offset:])
			d.session.SendPacket(packet)
			continue
		case windows.ERROR_HANDLE_EOF:
			return i, os.ErrClosed
		case windows.ERROR_BUFFER_OVERFLOW:
			continue // Dropping when ring is full.
		default:
			return i, fmt.Errorf("Write failed: %w", err)
		}
	}
	return len(bufs), nil
}

// LUID returns the Windows interface's locally unique identifier, or 0
// once the device is closed.
func (d *Device) LUID() uint64 {
	d.running.Add(1)
	defer d.running.Done()
	if d.close.Load() || d.adapter == nil {
		return 0
	}
	return d.adapter.LUID()
}

// RunningVersion returns the running version of the Wintun driver.
func (d *Device) RunningVersion() (version uint32, err error) {
	return wintun.RunningVersion()
}

type rateJuggler struct {
	current       atomic.Uint64
	nextByteCount atomic.Uint64
	nextStartTime atomic.Int64
	changing      atomic.Bool
}

func (rate *rateJuggler) update(packetLen uint64) {
	now := nanotime()
	total := rate.nextByteCount.Add(packetLen)
	period := uint64(now - rate.nextStartTime.Load())
	if period >= rateMeasurementGranularity {
		if !rate.changing.CompareAndSwap(false, true) {
			return
		}
		rate.nextStartTime.Store(now)
		rate.current.Store(total * uint64(time.Second/time.Nanosecond) / period)
		rate.nextByteCount.Store(0)
		rate.changing.Store(false)
	}
}
