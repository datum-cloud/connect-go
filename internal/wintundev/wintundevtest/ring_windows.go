// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Package wintundevtest provides a fake Wintun session for tests on
// Windows, so they can run a wintundev.Device without the Wintun driver.
package wintundevtest

import (
	"sync"
	"testing"

	"golang.org/x/sys/windows"
)

// Ring is a fake Wintun session. Its receive side is a queue of packets the
// host sent, with a real manual-reset Windows event that is signaled while
// the queue holds a packet and reset once a receive finds it empty, as
// Wintun's read wait event is. A Read of the device waits on that event
// just as it waits on Wintun's. What the device writes goes to Sent.
type Ring struct {
	readWait windows.Handle
	mu       sync.Mutex
	queue    [][]byte
	ended    bool
	sent     chan []byte
}

// New returns an empty ring whose event is closed when t ends.
func New(t testing.TB) *Ring {
	t.Helper()
	h, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(h) })
	return &Ring{readWait: h, sent: make(chan []byte, 256)}
}

// Send queues pkt for the device to read, as the host sending it would.
func (r *Ring) Send(pkt []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queue = append(r.queue, append([]byte(nil), pkt...))
	// Under the lock, so a receive that finds the queue empty can't reset
	// the event after this sets it.
	windows.SetEvent(r.readWait)
}

// Len returns how many sent packets the device hasn't read.
func (r *Ring) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.queue)
}

// Sent returns the packets the device writes, for the host to receive.
func (r *Ring) Sent() <-chan []byte { return r.sent }

// ReadWaitEvent returns the event Send signals.
func (r *Ring) ReadWaitEvent() windows.Handle { return r.readWait }

// ReceivePacket takes the next queued packet, or returns
// ERROR_NO_MORE_ITEMS, resetting the read wait event, when there is none,
// or ERROR_HANDLE_EOF once the session ended.
func (r *Ring) ReceivePacket() ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ended {
		return nil, windows.ERROR_HANDLE_EOF
	}
	if len(r.queue) == 0 {
		windows.ResetEvent(r.readWait)
		return nil, windows.ERROR_NO_MORE_ITEMS
	}
	pkt := r.queue[0]
	r.queue = r.queue[1:]
	return pkt, nil
}

// ReleaseReceivePacket does nothing: ReceivePacket's packets are copies.
func (r *Ring) ReleaseReceivePacket([]byte) {}

// AllocateSendPacket returns a buffer of packetSize bytes.
func (r *Ring) AllocateSendPacket(packetSize int) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ended {
		return nil, windows.ERROR_HANDLE_EOF
	}
	return make([]byte, packetSize), nil
}

// SendPacket hands packet to Sent, dropping it when Sent is full, as Wintun
// drops a packet when its ring is full.
func (r *Ring) SendPacket(packet []byte) {
	select {
	case r.sent <- packet:
	default:
	}
}

// End ends the session: later receives return ERROR_HANDLE_EOF.
func (r *Ring) End() {
	r.mu.Lock()
	r.ended = true
	r.mu.Unlock()
}
